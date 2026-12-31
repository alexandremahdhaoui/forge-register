// Copyright 2026 Alexandre Mahdhaoui
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package registercontroller_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/alexandremahdhaoui/forge-register/internal/adapter/registryadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/controller/registercontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

var errRegistryIsDown = errors.New("status 503")

func TestARequestWithoutAnAnswerOfTheFeedIsRefusedAndStaysOpen(t *testing.T) {
	for name, request := range map[string]regtypes.Request{
		"a new package":    {Type: regtypes.RequestAdmission},
		"an exact version": {Type: regtypes.RequestAdmission, Version: "1.1.0"},
		"a new track":      {Type: regtypes.RequestOpenTrack, Track: "1.1"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)

			request.Package, request.Ecosystem, request.Reason, request.CreatedAt = "example-crate", "rust", "needed", now

			h.store.EXPECT().PendingRequests(mock.Anything).
				Return(map[string]regtypes.Request{registercontroller.RequestKey(request, now): request}, nil).Once()
			h.store.EXPECT().Tracks(mock.Anything).Return(nil, nil).Once()
			h.discovery.EXPECT().Discover(mock.Anything, "rust", "example-crate").Return([]regtypes.Candidate{{
				Version: "1.1.0", ReleasedAt: days(30), Outcome: regtypes.OutcomeUnreachable,
				Reason: "posting https://feed.example/v1/querybatch: no complete answer within 30s",
			}}, "sha256:nothing", nil).Once()

			_, err := h.c.Process(t.Context(), now)
			require.ErrorIs(t, err, registercontroller.ErrUnchecked)
			require.ErrorContains(t, err, "rust:example-crate")
			require.ErrorContains(t, err, "https://feed.example/v1/querybatch: no complete answer within 30s")
			require.ErrorContains(t, err, "The request stays open. Run the same command again")
		})
	}
}

func TestOneRequestWithoutAnAnswerOfTheFeedNeverStopsTheRequestsBehindIt(t *testing.T) {
	h := newHarness(t)

	pending := map[string]regtypes.Request{}
	for _, name := range []string{"a-crate", "b-crate"} {
		pending[name] = regtypes.Request{
			Type: regtypes.RequestAdmission, Package: name, Ecosystem: "rust", Reason: "needed", CreatedAt: now,
		}
	}

	h.store.EXPECT().PendingRequests(mock.Anything).Return(pending, nil).Once()
	h.store.EXPECT().Tracks(mock.Anything).Return(nil, nil).Once()
	h.discovery.EXPECT().Discover(mock.Anything, "rust", "a-crate").Return([]regtypes.Candidate{{
		Version: "1.0.0", ReleasedAt: days(30), Outcome: regtypes.OutcomeUnreachable, Reason: "the feed refused the request",
	}}, "sha256:nothing", nil).Once()
	h.discovery.EXPECT().Discover(mock.Anything, "rust", "b-crate").Return([]regtypes.Candidate{{
		Version: "1.0.0", ReleasedAt: days(30), Outcome: regtypes.OutcomeClean,
	}}, "sha256:snap", nil).Once()
	h.store.EXPECT().Track(mock.Anything, "rust", "b-crate", "1").Return(regtypes.Track{}, false, nil).Once()
	h.store.EXPECT().PutTrack(mock.Anything, mock.Anything).Return(nil).Once()
	h.store.EXPECT().PutVerdict(mock.Anything, "b-crate", mock.Anything).Return(nil).Once()

	report, err := h.c.Process(t.Context(), now)
	require.ErrorIs(t, err, registercontroller.ErrUnchecked)
	require.ErrorContains(t, err, "rust:a-crate")
	require.NotContains(t, err.Error(), "b-crate")
	require.Equal(t, 1, report.Adopted, "the run reports the version that entered, although it ends with an error")
}

func TestANewerVersionWithoutAnAnswerOfTheFeedWaitsForTheNextRun(t *testing.T) {
	for name, tc := range map[string]struct {
		current string
		stays   string
	}{
		"the package has a version": {current: "1.0.0", stays: "The package stays at 1.0.0, and the next run asks again"},
		"the package has none":      {current: "", stays: "The package stays without a version, and the next run asks again"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)

			track := regtypes.Track{Package: "example-crate", Ecosystem: "rust", Prefix: "1", Current: tc.current}
			reason := "posting https://feed.example/v1/querybatch: no complete answer within 30s"

			h.store.EXPECT().Tracks(mock.Anything).Return([]regtypes.Track{track}, nil).Once()
			h.discovery.EXPECT().Discover(mock.Anything, "rust", "example-crate").Return([]regtypes.Candidate{
				{Version: "1.0.0", ReleasedAt: days(5), Outcome: regtypes.OutcomeUnreachable, Reason: reason},
				{Version: "1.1.0", ReleasedAt: days(1), Outcome: regtypes.OutcomeUnreachable, Reason: reason},
			}, "sha256:nothing", nil).Once()

			var written regtypes.Track

			h.store.EXPECT().PutTrack(mock.Anything, mock.Anything).
				Run(func(_ context.Context, tr regtypes.Track) { written = tr }).Return(nil).Once()

			report, err := h.c.Evaluate(t.Context(), now)
			require.NoError(t, err)
			require.Equal(t, tc.current, written.Current)
			require.Zero(t, report.Adopted)
			require.Empty(t, report.Verdicts)
			require.Empty(t, report.Failed)
			require.Equal(t, []string{"rust:example-crate 1.1.0 unreachable: " + reason + ". " + tc.stays}, report.Unmeasured)
		})
	}
}

func TestAnOpenRequestSaysWhatHelpsAndTheNextRequestGetsItsAnswer(t *testing.T) {
	unreachable := func(refused bool) []regtypes.Candidate {
		return []regtypes.Candidate{{
			Version: "1.0.0", ReleasedAt: days(30), Outcome: regtypes.OutcomeUnreachable, Reason: "status", Refused: refused,
		}}
	}

	runAgain := "The request stays open. Run the same command again"
	removeTheFile := "The request stays open. The answer is the same each time, so remove the file request/rust/a-crate/1-admission.json"

	for name, tc := range map[string]struct {
		candidates []regtypes.Candidate
		err        error
		cause      error
		advice     string
	}{
		"the feed gives no answer":               {candidates: unreachable(false), cause: registercontroller.ErrUnchecked, advice: runAgain},
		"the feed refuses the request":           {candidates: unreachable(true), cause: registercontroller.ErrUnchecked, advice: removeTheFile},
		"the registry gives no answer":           {err: errRegistryIsDown, cause: errRegistryIsDown, advice: runAgain},
		"the registry does not know the package": {err: registryadapter.ErrUnknownPackage, cause: registryadapter.ErrUnknownPackage, advice: removeTheFile},
		"no registry exists for the ecosystem":   {err: registryadapter.ErrEcosystem, cause: registryadapter.ErrEcosystem, advice: removeTheFile},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)

			requestOf := func(pkg string) regtypes.Request {
				return regtypes.Request{Type: regtypes.RequestAdmission, Package: pkg, Ecosystem: "rust", Reason: "needed", CreatedAt: now}
			}

			h.store.EXPECT().PendingRequests(mock.Anything).Return(map[string]regtypes.Request{
				"rust/a-crate/1-admission": requestOf("a-crate"),
				"rust/b-crate/2-admission": requestOf("b-crate"),
			}, nil).Once()
			h.store.EXPECT().Tracks(mock.Anything).Return(nil, nil).Once()
			h.discovery.EXPECT().Discover(mock.Anything, "rust", "a-crate").Return(tc.candidates, "sha256:nothing", tc.err).Once()
			h.discovery.EXPECT().Discover(mock.Anything, "rust", "b-crate").Return(nil, "sha256:snap", nil).Once()
			h.store.EXPECT().PutVerdict(mock.Anything, "rust/b-crate/2-admission", mock.Anything).Return(nil).Once()

			report, err := h.c.Process(t.Context(), now)
			require.ErrorIs(t, err, registercontroller.ErrRequestOpen)
			require.ErrorIs(t, err, tc.cause)
			require.ErrorContains(t, err, "processing rust/a-crate/1-admission")
			require.True(t, strings.HasSuffix(err.Error(), tc.advice), err.Error())
			require.Len(t, report.Verdicts, 1)
		})
	}
}

func TestAnErrorOfTheStoreStillStopsTheRun(t *testing.T) {
	h := newHarness(t)

	h.store.EXPECT().PendingRequests(mock.Anything).Return(map[string]regtypes.Request{
		"rust/a-crate/1-admission": {Type: regtypes.RequestAdmission, Package: "a-crate", Ecosystem: "rust"},
		"rust/b-crate/2-admission": {Type: regtypes.RequestAdmission, Package: "b-crate", Ecosystem: "rust"},
	}, nil).Once()
	h.store.EXPECT().Tracks(mock.Anything).Return(nil, nil).Once()
	h.discovery.EXPECT().Discover(mock.Anything, "rust", "a-crate").Return(nil, "sha256:snap", nil).Once()
	h.store.EXPECT().PutVerdict(mock.Anything, "rust/a-crate/1-admission", mock.Anything).Return(errors.New("the disk is full")).Once()

	_, err := h.c.Process(t.Context(), now)
	require.ErrorContains(t, err, "the disk is full")
	require.NotErrorIs(t, err, registercontroller.ErrRequestOpen)
}

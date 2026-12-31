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

package catalogcontroller_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/alexandremahdhaoui/forge-register/internal/adapter/storeadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/controller/catalogcontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/controller/registercontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/mocks/discoverycontrollermock"
	"github.com/alexandremahdhaoui/forge-register/internal/mocks/storeadaptermock"
	"github.com/alexandremahdhaoui/forge-register/internal/types/failuretypes"
	"github.com/alexandremahdhaoui/forge-register/internal/types/forgeregistertypes"
	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
	"github.com/alexandremahdhaoui/forge-register/pkg/config"
)

const settings = `
name: test-register
state:
  engine: forge://example.com/state
  spec:
    path: .
params:
  quarantineDays: 0
  admissionMaxSeverity: critical
  deprecateAfterDays: 30
  staleAfterDays: 180
  deprecatedGraceDays: 30
  maxTracksPerPackage: 2
`

const newestCommit = "beefbeefbeefbeefbeefbeefbeefbeefbeefbeef"

var (
	now         = time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
	document    = forgeregistertypes.Document{Path: "forge-register.yaml", Content: []byte(settings)}
	call        = forgeregistertypes.Call{Config: document}
	errRefused  = errors.New("status 404: Not Found")
	errNoServer = errors.New("no network")
)

type harness struct {
	store     *storeadaptermock.MockStore
	discovery *discoverycontrollermock.MockDiscoverer
	catalog   catalogcontroller.Controller

	dispatched       regtypes.Request
	dispatchedTo     string
	errorOfDispatch  error
	askedRepository  []string
	errorOfTheRemote error
	errorOfOpen      error
}

func newHarness(t *testing.T) *harness {
	t.Helper()

	h := &harness{store: storeadaptermock.NewMockStore(t), discovery: discoverycontrollermock.NewMockDiscoverer(t)}
	h.catalog = catalogcontroller.New(catalogcontroller.Ports{
		Now: func() time.Time { return now },
		Open: func(given config.Register) (*registercontroller.Controller, storeadapter.Store, error) {
			params := regtypes.Params{
				AdmissionMaxSeverity: regtypes.Severity(given.Params.AdmissionMaxSeverity),
				DeprecateAfterDays:   given.Params.DeprecateAfterDays,
				StaleAfterDays:       given.Params.StaleAfterDays,
				DeprecatedGraceDays:  given.Params.DeprecatedGraceDays,
				MaxTracksPerPackage:  given.Params.MaxTracksPerPackage,
			}

			return registercontroller.New(h.store, h.discovery, params), h.store, h.errorOfOpen
		},
		Dispatch: func(_ context.Context, repository string, request regtypes.Request) error {
			h.dispatchedTo, h.dispatched = repository, request

			return h.errorOfDispatch
		},
		RemoteHead: func(_ context.Context, address string) (string, error) {
			h.askedRepository = append(h.askedRepository, address)

			return newestCommit, h.errorOfTheRemote
		},
	})

	return h
}

func textOf(lines []forgeregistertypes.Line) string {
	texts := make([]string, 0, len(lines))
	for _, line := range lines {
		texts = append(texts, line.Text)
	}

	return strings.Join(texts, "\n")
}

func (h *harness) status(t *testing.T, tracks []regtypes.Track, pending map[string]regtypes.Request) string {
	t.Helper()

	h.store.EXPECT().Tracks(mock.Anything).Return(tracks, nil).Once()
	h.store.EXPECT().PendingRequests(mock.Anything).Return(pending, nil).Once()

	failures := &failuretypes.Failures{}
	lines, err := h.catalog.Status(t.Context(), call, failures)
	require.NoError(t, err)
	require.Empty(t, failures.Texts)

	return textOf(lines)
}

func TestValidatePrintsTheSettings(t *testing.T) {
	lines, err := newHarness(t).catalog.Validate(t.Context(), call)
	require.NoError(t, err)
	require.Equal(t, "register test-register\n  state forge://example.com/state\n"+
		"  quarantine 0d, floor critical, deprecate 30d, stale 180d, grace 30d, tracks<=2", textOf(lines))
}

func TestEachCommandRefusesABrokenConfigAndARegisterThatDoesNotOpen(t *testing.T) {
	broken := forgeregistertypes.Document{Content: []byte("name: broken")}

	for name, run := range map[string]func(*harness, forgeregistertypes.Document) error{
		"add": func(h *harness, config forgeregistertypes.Document) error {
			_, err := h.catalog.Add(t.Context(), forgeregistertypes.NewRequest{Config: config})

			return err
		},
		"apply": func(h *harness, config forgeregistertypes.Document) error {
			_, err := h.catalog.Apply(t.Context(), forgeregistertypes.Call{Config: config}, &failuretypes.Failures{})

			return err
		},
		"evaluate": func(h *harness, config forgeregistertypes.Document) error {
			_, err := h.catalog.Evaluate(t.Context(), forgeregistertypes.Call{Config: config}, &failuretypes.Failures{})

			return err
		},
		"process": func(h *harness, config forgeregistertypes.Document) error {
			_, err := h.catalog.Process(t.Context(), forgeregistertypes.Call{Config: config}, &failuretypes.Failures{})

			return err
		},
		"publish": func(h *harness, config forgeregistertypes.Document) error {
			_, err := h.catalog.Publish(t.Context(), forgeregistertypes.Publication{Config: config})

			return err
		},
		"status": func(h *harness, config forgeregistertypes.Document) error {
			_, err := h.catalog.Status(t.Context(), forgeregistertypes.Call{Config: config}, &failuretypes.Failures{})

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			require.ErrorIs(t, run(h, broken), config.ErrInvalid)

			h.errorOfOpen = os.ErrPermission
			require.ErrorIs(t, run(h, document), os.ErrPermission)
			require.ErrorContains(t, run(h, document), "wiring test-register")
		})
	}

	_, err := newHarness(t).catalog.Validate(t.Context(), forgeregistertypes.Call{Config: broken})
	require.ErrorIs(t, err, config.ErrInvalid)
}

func TestAddFilesARequestAndNeverWritesTheIndex(t *testing.T) {
	h := newHarness(t)

	var filed regtypes.Request

	key := "rust/example-crate/1787313600-admission"
	h.store.EXPECT().PutRequest(mock.Anything, key, mock.Anything).
		Run(func(_ context.Context, _ string, request regtypes.Request) { filed = request }).Return(nil).Once()

	line, err := h.catalog.Add(t.Context(), forgeregistertypes.NewRequest{
		Config: document, Package: "rust:example-crate", Reason: "needed", Requester: "a team", Track: "1", Version: "1.0.0",
	})
	require.NoError(t, err)
	require.Equal(t, "filed "+key+". the pipeline answers it on its next run.", line.Text)
	require.Equal(t, regtypes.Request{
		Type: regtypes.RequestAdmission, Ecosystem: "rust", Package: "example-crate", Reason: "needed",
		Requester: "a team", Track: "1", Version: "1.0.0", CreatedAt: now,
	}, filed)
}

func TestAddReportsAStoreThatCannotTakeTheRequest(t *testing.T) {
	h := newHarness(t)
	h.store.EXPECT().PutRequest(mock.Anything, mock.Anything, mock.Anything).Return(os.ErrPermission).Once()

	_, err := h.catalog.Add(t.Context(), forgeregistertypes.NewRequest{Config: document, Package: "rust:example-crate", Reason: "r"})
	require.ErrorIs(t, err, os.ErrPermission)
}

func TestADispatchedRequestGoesToTheOtherRepositoryAndNotToTheStore(t *testing.T) {
	h := newHarness(t)
	request := forgeregistertypes.NewRequest{
		Config: document, Dispatch: "org/golden-register", Package: "go:github.com/x/pkg", Reason: "a consumer needs it",
	}

	line, err := h.catalog.Add(t.Context(), request)
	require.NoError(t, err)
	require.Equal(t, "dispatched go:github.com/x/pkg to org/golden-register. its request workflow files it and the pipeline answers.", line.Text)
	require.Equal(t, "org/golden-register", h.dispatchedTo)
	require.Equal(t, "github.com/x/pkg", h.dispatched.Package)
	require.Equal(t, regtypes.RequestAdmission, h.dispatched.Type)

	h.errorOfDispatch = errRefused
	_, err = h.catalog.Add(t.Context(), request)
	require.ErrorIs(t, err, errRefused)
}

func TestARequestWithAMissingPartIsRefused(t *testing.T) {
	h := newHarness(t)

	_, err := h.catalog.Add(t.Context(), forgeregistertypes.NewRequest{Config: document, Package: "no-colon", Reason: "r"})
	require.ErrorIs(t, err, catalogcontroller.ErrUsage)
	require.ErrorContains(t, err, `add needs <ecosystem>:<package>, got "no-colon"`)

	_, err = h.catalog.Add(t.Context(), forgeregistertypes.NewRequest{Config: document, Package: "rust:example-crate", Reason: " "})
	require.ErrorIs(t, err, catalogcontroller.ErrUsage)
	require.ErrorContains(t, err, "--reason")

	_, err = h.catalog.Publish(t.Context(), forgeregistertypes.Publication{Config: document, Package: "no-colon", Provenance: "r1"})
	require.ErrorIs(t, err, catalogcontroller.ErrUsage)
	require.ErrorContains(t, err, `publish needs <ecosystem>:<package>, got "no-colon"`)

	_, err = h.catalog.Publish(t.Context(), forgeregistertypes.Publication{Config: document, Package: "internal:example.com/spec", Version: "0.3.0"})
	require.ErrorIs(t, err, catalogcontroller.ErrUsage)
	require.ErrorContains(t, err, "--provenance")
}

func TestPublishRecordsTheProof(t *testing.T) {
	h := newHarness(t)
	publication := forgeregistertypes.Publication{
		Config: document, Package: "internal:example.com/spec", Provenance: "213ecaf37e78", Version: "0.3.0",
	}

	h.store.EXPECT().Track(mock.Anything, "internal", "example.com/spec", "0").Return(regtypes.Track{}, false, nil).Once()
	h.store.EXPECT().PutTrack(mock.Anything, mock.Anything).Return(nil).Once()

	line, err := h.catalog.Publish(t.Context(), publication)
	require.NoError(t, err)
	require.Equal(t, "adopted internal/example.com/spec/0/1787313600: published by proof: revision 213ecaf37e78", line.Text)

	h.store.EXPECT().Track(mock.Anything, "internal", "example.com/spec", "0").Return(regtypes.Track{}, false, os.ErrPermission).Once()

	_, err = h.catalog.Publish(t.Context(), publication)
	require.ErrorIs(t, err, os.ErrPermission)
}

func TestApplyAnswersRequestsThenEvaluates(t *testing.T) {
	h := newHarness(t)

	h.store.EXPECT().PendingRequests(mock.Anything).Return(map[string]regtypes.Request{
		"rust/example-crate/1-admission": {
			Type: regtypes.RequestAdmission, Package: "example-crate", Ecosystem: "rust", Reason: "needed", CreatedAt: now,
		},
	}, nil).Once()
	h.store.EXPECT().Tracks(mock.Anything).Return(nil, nil).Once()
	h.discovery.EXPECT().Discover(mock.Anything, "rust", "example-crate").
		Return([]regtypes.Candidate{{Version: "1.0.0", ReleasedAt: now.Add(-24 * time.Hour)}}, "sha256:s", nil).Twice()
	h.store.EXPECT().Track(mock.Anything, "rust", "example-crate", "1").Return(regtypes.Track{}, false, nil).Once()
	h.store.EXPECT().PutTrack(mock.Anything, mock.Anything).Return(nil).Twice()
	h.store.EXPECT().PutVerdict(mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	h.store.EXPECT().Tracks(mock.Anything).
		Return([]regtypes.Track{{Package: "example-crate", Ecosystem: "rust", Prefix: "1", Current: "1.0.0"}}, nil).Once()

	failures := &failuretypes.Failures{}
	lines, err := h.catalog.Apply(t.Context(), call, failures)
	require.NoError(t, err)
	require.Empty(t, failures.Texts)
	require.Contains(t, textOf(lines), "process: 1 verdicts, 1 adopted")
	require.Contains(t, textOf(lines), "evaluate: 1 verdicts, 0 adopted")
}

func TestApplyStillShowsTheAnsweredRequestsWhenTheEvaluationFails(t *testing.T) {
	h := newHarness(t)
	h.store.EXPECT().PendingRequests(mock.Anything).Return(nil, nil).Once()
	h.store.EXPECT().Tracks(mock.Anything).Return(nil, os.ErrPermission).Once()

	failures := &failuretypes.Failures{}
	lines, err := h.catalog.Apply(t.Context(), call, failures)
	require.NoError(t, err)
	require.Equal(t, "process: 0 verdicts, 0 adopted, 0 aborted, 0 unmeasured", textOf(lines))
	require.Equal(t, []string{"evaluating: permission denied"}, failures.Texts)
}

func TestApplyDoesNotEvaluateWhenNobodyCanReadTheRequests(t *testing.T) {
	h := newHarness(t)
	h.store.EXPECT().PendingRequests(mock.Anything).Return(nil, os.ErrPermission).Once()

	_, err := h.catalog.Apply(t.Context(), call, &failuretypes.Failures{})
	require.ErrorIs(t, err, os.ErrPermission)
}

func TestAnOpenRequestEndsWithAReportAndAFailure(t *testing.T) {
	h := newHarness(t)
	h.store.EXPECT().PendingRequests(mock.Anything).
		Return(map[string]regtypes.Request{"rust/own/1-admission": {Type: regtypes.RequestAdmission, Package: "own", Ecosystem: "rust"}}, nil).Once()
	h.store.EXPECT().Tracks(mock.Anything).Return([]regtypes.Track{{Ecosystem: "internal", Package: "own"}}, nil).Once()

	failures := &failuretypes.Failures{}
	lines, err := h.catalog.Process(t.Context(), call, failures)
	require.NoError(t, err)
	require.Equal(t, "process: 0 verdicts, 0 adopted, 0 aborted, 0 unmeasured", textOf(lines))
	require.Len(t, failures.Texts, 1)
	require.Contains(t, failures.Texts[0], "remove the file request/rust/own/1-admission.json")
}

func TestTheEvaluationCountsInternalPackagesAndNamesEachBrokenRegistry(t *testing.T) {
	h := newHarness(t)
	h.store.EXPECT().Tracks(mock.Anything).Return([]regtypes.Track{
		{Ecosystem: "internal", Package: "example.com/spec", Prefix: "0", Current: "0.1.0"},
		{Ecosystem: "rust", Package: "example-crate", Prefix: "1", Current: "1.0.0"},
	}, nil).Once()
	h.discovery.EXPECT().Discover(mock.Anything, "rust", "example-crate").Return(nil, "", errNoServer).Once()
	h.store.EXPECT().PutTrack(mock.Anything, mock.Anything).Return(nil).Once()

	lines, err := h.catalog.Evaluate(t.Context(), call, &failuretypes.Failures{})
	require.NoError(t, err)
	require.Contains(t, textOf(lines), "\nfeed-failure rust:example-crate: no network\n"+
		"internal packages that no public database was asked about: 1\n"+
		"evaluate: 1 verdicts, 0 adopted, 1 aborted, 0 unmeasured")
}

func TestStatusPrintsTheFactsOfEachTrackAndTheRequestsInAFixedOrder(t *testing.T) {
	h := newHarness(t)
	since := time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC)

	require.Equal(t, "rust:serde track 1 at 1.0.221  ADVISORY low since 2025-11-01: RUSTSEC-1, RUSTSEC-2  DEPRECATED (stale) since 2025-11-01\n"+
		"go:example.com/quiet track 2 at 2.4.0  QUIET since 2025-11-01 (no successor; stays current)\n"+
		"pending go/a/1-admission: admission go:a 1.0.0\n"+
		"pending go/b/1-admission: admission go:b \n"+
		"pending go/c/1-admission: admission go:c \n"+
		"2 tracks, 3 pending requests",
		h.status(t, []regtypes.Track{
			{
				Package: "serde", Ecosystem: "rust", Prefix: "1", Current: "1.0.221",
				Advisory:   &regtypes.Advisory{VulnIDs: []string{"RUSTSEC-1", "RUSTSEC-2"}, Severity: regtypes.SeverityLow, Since: since},
				Deprecated: &regtypes.Deprecation{Reason: regtypes.DeprecationStale, Since: since},
			},
			{Package: "example.com/quiet", Ecosystem: "go", Prefix: "2", Current: "2.4.0", QuietSince: &since},
		}, map[string]regtypes.Request{
			"go/c/1-admission": {Type: regtypes.RequestAdmission, Ecosystem: "go", Package: "c"},
			"go/a/1-admission": {Type: regtypes.RequestAdmission, Ecosystem: "go", Package: "a", Version: "1.0.0"},
			"go/b/1-admission": {Type: regtypes.RequestAdmission, Ecosystem: "go", Package: "b"},
		}))
}

func TestStatusReportsAStoreFailure(t *testing.T) {
	h := newHarness(t)
	h.store.EXPECT().Tracks(mock.Anything).Return(nil, os.ErrPermission).Once()

	_, err := h.catalog.Status(t.Context(), call, &failuretypes.Failures{})
	require.ErrorIs(t, err, os.ErrPermission)
}

func TestStatusShowsTheTracksWhenNobodyCanReadTheRequests(t *testing.T) {
	h := newHarness(t)
	h.store.EXPECT().Tracks(mock.Anything).Return([]regtypes.Track{{Ecosystem: "go", Package: "p", Prefix: "1", Current: "1.0.0"}}, nil).Once()
	h.store.EXPECT().PendingRequests(mock.Anything).Return(nil, os.ErrPermission).Once()

	failures := &failuretypes.Failures{}
	lines, err := h.catalog.Status(t.Context(), call, failures)
	require.NoError(t, err)
	require.Equal(t, "go:p track 1 at 1.0.0", textOf(lines))
	require.Equal(t, []string{os.ErrPermission.Error()}, failures.Texts)
}

func TestStatusMarksAnInternalPackageBehindItsRepositoryAndAsksEachRepositoryOnce(t *testing.T) {
	h := newHarness(t)
	tracks := []regtypes.Track{
		{Ecosystem: "internal", Package: "example.com/stale", Prefix: "0", Current: "v0.1.0-dev.r00000027.g954127a605c5", Source: "git@example.com:o/one.git"},
		{Ecosystem: "internal", Package: "example.com/fresh", Prefix: "0", Current: "v0.1.0-dev.r00000035.gbeefbeefbeef", Source: "git@example.com:o/one.git"},
		{Ecosystem: "internal", Package: "example.com/unknown", Prefix: "0", Current: "v0.1.0-dev.r00000035.g954127a605c5"},
		{Ecosystem: "go", Package: "example.com/tagged", Prefix: "1", Current: "1.2.3", Source: "https://example.com/x"},
	}

	report := h.status(t, tracks, nil)
	require.Equal(t, 1, strings.Count(report, "STALE"), report)
	require.Contains(t, report, "g954127a605c5  STALE (pinned 954127a605c5, repo at beefbeefbeef; a green workspace pipeline republishes)\n")
	require.Equal(t, []string{"git@example.com:o/one.git"}, h.askedRepository)

	h.errorOfTheRemote = errNoServer
	require.NotContains(t, h.status(t, tracks, nil), "STALE")
}

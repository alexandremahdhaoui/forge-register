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
	"errors"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/alexandremahdhaoui/forge-register/internal/controller/registercontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

var internalTrack = regtypes.Track{Package: "example.com/own", Ecosystem: "internal", Prefix: "1", Current: "v1.0.0"}

func TestARequestWithTheNameOfAnInternalPackageAsksNobody(t *testing.T) {
	for _, name := range []string{"example.com/own", "example.com/own/v2"} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)

			h.store.EXPECT().PendingRequests(mock.Anything).Return(map[string]regtypes.Request{
				"go/" + name + "/1-admission": {Type: regtypes.RequestAdmission, Package: name, Ecosystem: "go"},
			}, nil).Once()
			h.store.EXPECT().Tracks(mock.Anything).Return([]regtypes.Track{internalTrack}, nil).Once()

			_, err := h.c.Process(t.Context(), now)
			require.ErrorIs(t, err, registercontroller.ErrInternal)
			require.ErrorContains(t, err, "emove the file request/go/"+name+"/1-admission.json")
		})
	}
}

func TestAPublicEntryWithTheNameOfAnInternalPackageStopsTheEvaluationBeforeTheFirstQuestion(t *testing.T) {
	h := newHarness(t)

	h.store.EXPECT().Tracks(mock.Anything).Return([]regtypes.Track{
		{Package: "example.com/first", Ecosystem: "go", Prefix: "1", Current: "1.0.0"},
		{Package: "example.com/own", Ecosystem: "go", Prefix: "1", Current: "1.0.0"},
		{Package: "example.com/own/v2", Ecosystem: "go", Prefix: "2", Current: "2.0.0"},
		internalTrack,
	}, nil).Once()

	_, err := h.c.Evaluate(t.Context(), now)
	require.ErrorIs(t, err, registercontroller.ErrInternal)
	require.ErrorContains(t, err, "Remove the file index/go/example.com/own/1.json")
	require.ErrorContains(t, err, "Remove the file index/go/example.com/own/v2/2.json")
	require.NotContains(t, err.Error(), "example.com/first")
}

func TestANameThatOnlyBeginsLikeAnInternalPackageIsPublic(t *testing.T) {
	h := newHarness(t)

	h.store.EXPECT().Tracks(mock.Anything).Return([]regtypes.Track{
		{Package: "example.com/owner", Ecosystem: "go", Prefix: "1", Current: "1.0.0"}, internalTrack,
	}, nil).Once()
	h.discovery.EXPECT().Discover(mock.Anything, "go", "example.com/owner").Return(nil, "sha256:snap", nil).Once()
	h.store.EXPECT().PutTrack(mock.Anything, mock.Anything).Return(nil).Twice()

	_, err := h.c.Evaluate(t.Context(), now)
	require.NoError(t, err)
}

func TestProcessAsksNobodyWhenItCannotReadTheIndex(t *testing.T) {
	h := newHarness(t)

	h.store.EXPECT().PendingRequests(mock.Anything).Return(map[string]regtypes.Request{
		"go/example.com/own/1-admission": {Type: regtypes.RequestAdmission, Package: "example.com/own", Ecosystem: "go"},
	}, nil).Once()
	h.store.EXPECT().Tracks(mock.Anything).Return(nil, errors.New("the disk is broken")).Once()

	_, err := h.c.Process(t.Context(), now)
	require.ErrorContains(t, err, "the disk is broken")
}

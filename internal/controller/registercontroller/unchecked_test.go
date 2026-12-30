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
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/alexandremahdhaoui/forge-register/internal/controller/registercontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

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

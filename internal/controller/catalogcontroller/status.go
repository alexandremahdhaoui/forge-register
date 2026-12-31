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

package catalogcontroller

import (
	"context"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/alexandremahdhaoui/forge-register/internal/types/failuretypes"
	"github.com/alexandremahdhaoui/forge-register/internal/types/forgeregistertypes"
	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

const (
	internalEcosystem  = "internal"
	lengthOfAShownHash = 12
)

var commitOfADevelopmentVersion = regexp.MustCompile(`\.g([0-9a-f]{7,40})$`)

func (c *controller) Status(ctx context.Context, input forgeregistertypes.Call, failures *failuretypes.Failures) ([]forgeregistertypes.Line, error) {
	opened, err := c.open(input.Config)
	if err != nil {
		return nil, err
	}

	tracks, err := opened.store.Tracks(ctx)
	if err != nil {
		return nil, err
	}

	lines := []forgeregistertypes.Line{}
	heads := map[string]string{}

	for _, track := range tracks {
		lines = append(lines, forgeregistertypes.Line{Text: factsOf(track) + c.staleness(ctx, track, heads)})
	}

	pending, err := opened.store.PendingRequests(ctx)
	if err != nil {
		failures.FailAfter(err.Error())

		return lines, nil
	}

	for _, key := range slices.Sorted(maps.Keys(pending)) {
		request := pending[key]
		lines = append(lines, linef("pending %s: %s %s:%s %s", key, request.Type, request.Ecosystem, request.Package, request.Version))
	}

	return append(lines, linef("%d tracks, %d pending requests", len(tracks), len(pending))), nil
}

func factsOf(track regtypes.Track) string {
	facts := linef("%s:%s track %s at %s", track.Ecosystem, track.Package, track.Prefix, track.Current).Text

	if advisory := track.Advisory; advisory != nil {
		facts += linef("  ADVISORY %s since %s: %s",
			advisory.Severity, advisory.Since.Format(time.DateOnly), strings.Join(advisory.VulnIDs, ", ")).Text
	}

	if deprecated := track.Deprecated; deprecated != nil {
		facts += linef("  DEPRECATED (%s) since %s", deprecated.Reason, deprecated.Since.Format(time.DateOnly)).Text
	}

	if track.QuietSince != nil {
		facts += linef("  QUIET since %s (no successor; stays current)", track.QuietSince.Format(time.DateOnly)).Text
	}

	return facts
}

func (c *controller) staleness(ctx context.Context, track regtypes.Track, heads map[string]string) string {
	pinned := commitOfADevelopmentVersion.FindStringSubmatch(track.Current)
	if track.Ecosystem != internalEcosystem || pinned == nil || track.Source == "" {
		return ""
	}

	head, isKnown := heads[track.Source]
	if !isKnown {
		newest, err := c.ports.RemoteHead(ctx, track.Source)
		if err != nil {
			return ""
		}

		head = newest
		heads[track.Source] = head
	}

	if strings.HasPrefix(head, pinned[1]) {
		return ""
	}

	return linef("  STALE (pinned %s, repo at %s; a green workspace pipeline republishes)",
		pinned[1], head[:min(len(head), lengthOfAShownHash)]).Text
}

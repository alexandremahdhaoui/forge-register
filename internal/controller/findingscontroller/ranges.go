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

package findingscontroller

import (
	"slices"

	"github.com/alexandremahdhaoui/forge-register/internal/types/feedtypes"
	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

const (
	startOfEveryVersion = "0"
	noLimit             = "*"
	rangeOfCommits      = "GIT"
)

func coversVersion(affected feedtypes.Affected, version string) (bool, string) {
	for _, listed := range affected.Versions {
		if regtypes.CompareVersions(listed, version) == 0 {
			return true, "listed explicitly in affected.versions"
		}
	}

	for _, versions := range affected.Ranges {
		if versions.Type == rangeOfCommits || !isBelowTheLimit(versions.Events, version) {
			continue
		}

		if isInside, why := walk(versions.Events, version); isInside {
			return true, why
		}
	}

	return false, ""
}

func walk(events []feedtypes.Event, version string) (isInside bool, why string) {
	for _, event := range sortedEvents(events) {
		switch {
		case event.Introduced != "":
			if event.Introduced == startOfEveryVersion || regtypes.CompareVersions(version, event.Introduced) >= 0 {
				isInside, why = true, "introduced "+event.Introduced
			}
		case event.Fixed != "":
			if regtypes.CompareVersions(version, event.Fixed) >= 0 {
				isInside = false
			} else if isInside {
				why += ", fixed in " + event.Fixed
			}
		case event.LastAffected != "":
			if regtypes.CompareVersions(version, event.LastAffected) > 0 {
				isInside = false
			} else if isInside {
				why += ", last affected " + event.LastAffected
			}
		}
	}

	return isInside, why
}

func isBelowTheLimit(events []feedtypes.Event, version string) bool {
	hasALimit := false

	for _, event := range events {
		if event.Limit == "" {
			continue
		}

		hasALimit = true

		if event.Limit == noLimit || regtypes.CompareVersions(version, event.Limit) < 0 {
			return true
		}
	}

	return !hasALimit
}

func sortedEvents(events []feedtypes.Event) []feedtypes.Event {
	sorted := slices.DeleteFunc(slices.Clone(events), func(event feedtypes.Event) bool { return event.Limit != "" })
	slices.SortStableFunc(sorted, compareEvents)

	return sorted
}

func compareEvents(a, b feedtypes.Event) int {
	versionOfA, rankOfA := versionOf(a)
	versionOfB, rankOfB := versionOf(b)

	switch {
	case versionOfA == startOfEveryVersion && versionOfB != startOfEveryVersion:
		return -1
	case versionOfB == startOfEveryVersion && versionOfA != startOfEveryVersion:
		return 1
	}

	if order := regtypes.CompareVersions(versionOfA, versionOfB); order != 0 {
		return order
	}

	return rankOfA - rankOfB
}

func versionOf(event feedtypes.Event) (version string, rank int) {
	switch {
	case event.Introduced != "":
		return event.Introduced, 0
	case event.Fixed != "":
		return event.Fixed, 1
	case event.LastAffected != "":
		return event.LastAffected, 1
	}

	return "", 2
}

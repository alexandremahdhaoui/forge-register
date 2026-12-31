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
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/alexandremahdhaoui/forge-register/internal/adapter/osvadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/types/feedtypes"
	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

func (c *Controller) validRecords(ctx context.Context, ids []string) ([]feedtypes.Record, error) {
	seen := map[string]bool{}
	records := make([]feedtypes.Record, 0, len(ids))

	for _, id := range ids {
		if seen[id] {
			continue
		}

		seen[id] = true

		record, err := c.feed.Record(ctx, id)
		if err != nil {
			return nil, err
		}

		if !record.Withdrawn {
			records = append(records, record)
		}
	}

	return records, nil
}

func (c *Controller) match(ctx context.Context, records []feedtypes.Record, nameInTheFeed, pkg, version string) []regtypes.Vuln {
	var vulns []regtypes.Vuln

	for _, record := range records {
		for _, affected := range record.Affected {
			if affected.Name != pkg || baseEcosystem(affected.Ecosystem) != nameInTheFeed {
				continue
			}

			isCovered, why := coversVersion(affected, version)
			if !isCovered {
				continue
			}

			if record.Severity == "" {
				record.Severity = c.severityFromAliases(ctx, record.Aliases)
			}

			vulns = append(vulns, vulnOf(record, affected, why))

			break
		}
	}

	slices.SortFunc(vulns, func(a, b regtypes.Vuln) int { return strings.Compare(a.ID, b.ID) })

	return vulns
}

func (c *Controller) severityFromAliases(ctx context.Context, aliases []string) regtypes.Severity {
	for _, alias := range aliases {
		other, err := c.feed.Record(ctx, alias)
		if err != nil {
			if !errors.Is(err, osvadapter.ErrClientRequest) {
				c.warn("nobody read the severity of the alias %s: %v", alias, err)
			}

			continue
		}

		if other.Severity != "" {
			return other.Severity
		}
	}

	return ""
}

func vulnOf(record feedtypes.Record, affected feedtypes.Affected, why string) regtypes.Vuln {
	var introduced, fixed, last []string

	for _, versions := range affected.Ranges {
		for _, event := range versions.Events {
			introduced = append(introduced, event.Introduced)
			fixed = append(fixed, event.Fixed)
			last = append(last, event.LastAffected)
		}
	}

	return regtypes.Vuln{
		ID:              record.ID,
		Severity:        record.Severity,
		PublishedAt:     record.PublishedAt,
		Introduced:      givenOnce(introduced),
		FixedIn:         givenOnce(fixed),
		LastAffected:    givenOnce(last),
		AffectedImports: givenOnce(affected.Imports),
		MatchedRange:    why,
	}
}

func givenOnce(texts []string) []string {
	return withoutRepeats(slices.DeleteFunc(slices.Clone(texts), func(text string) bool { return text == "" }))
}

func baseEcosystem(name string) string {
	base, _, _ := strings.Cut(name, ":")

	return base
}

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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/alexandremahdhaoui/forge-register/internal/adapter/osvadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/types/feedtypes"
	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

type Querier interface {
	Vulns(ctx context.Context, ecosystem, pkg string, versions []string) (map[string]regtypes.Answer, string, error)
}

type Controller struct {
	feed osvadapter.Feed
	warn func(format string, args ...any)
}

var (
	_ Querier = (*Controller)(nil)

	namesInTheFeed = map[string]string{
		"go":         "Go",
		"rust":       "crates.io",
		"python":     "PyPI",
		"typescript": "npm",
	}
)

func New(feed osvadapter.Feed, warn func(format string, args ...any)) *Controller {
	return &Controller{feed: feed, warn: warn}
}

func (c *Controller) Vulns(ctx context.Context, ecosystem, pkg string, versions []string) (map[string]regtypes.Answer, string, error) {
	nameInTheFeed, hasAFeed := namesInTheFeed[ecosystem]
	if !hasAFeed {
		reason := fmt.Sprintf("ecosystem %q has no vulnerability feed", ecosystem)

		return sameAnswer(versions, regtypes.Answer{Outcome: regtypes.OutcomeNotFound, Reason: reason}), digestOf(nil), nil
	}

	queries := []feedtypes.Query{{Package: pkg, Ecosystem: nameInTheFeed}}

	for _, version := range versions {
		if !regtypes.IsVersion(version) {
			return nil, "", fmt.Errorf("%s %s: %q is not a version, so no published range can be evaluated", ecosystem, pkg, version)
		}

		queries = append(queries, feedtypes.Query{Package: pkg, Ecosystem: nameInTheFeed, Version: version})
	}

	found, err := c.feed.RecordIDs(ctx, queries)
	if err != nil {
		return c.nothingWasChecked(ecosystem, pkg, versions, "reached", err), digestOf(nil), nil
	}

	if len(found[0]) == 0 {
		reason := fmt.Sprintf("the feed carries no record for %s in %s, so nothing was measured", pkg, nameInTheFeed)
		c.warn("%s %s: %s", ecosystem, pkg, reason)

		return sameAnswer(versions, regtypes.Answer{Outcome: regtypes.OutcomeNotFound, Reason: reason}), digestOf([]string{pkg + " not-found"}), nil
	}

	records, err := c.validRecords(ctx, found[0])
	if err != nil {
		return c.nothingWasChecked(ecosystem, pkg, versions, "read", err), digestOf(nil), nil
	}

	answers := make(map[string]regtypes.Answer, len(versions))
	snapshot := make([]string, 0, len(versions))

	for i, version := range versions {
		vulns := c.match(ctx, records, nameInTheFeed, pkg, version)
		c.reportDisagreement(ecosystem, pkg, version, found[i+1], vulns)

		snapshot = append(snapshot, linesOfTheSnapshot(version, len(records), vulns)...)
		answers[version] = measuredAnswer(pkg, version, len(records), vulns)
	}

	return answers, digestOf(snapshot), nil
}

func sameAnswer(versions []string, answer regtypes.Answer) map[string]regtypes.Answer {
	answers := make(map[string]regtypes.Answer, len(versions))
	for _, version := range versions {
		answers[version] = answer
	}

	return answers
}

func (c *Controller) nothingWasChecked(ecosystem, pkg string, versions []string, missed string, err error) map[string]regtypes.Answer {
	isRefused := errors.Is(err, osvadapter.ErrClientRequest)

	reason := fmt.Sprintf("the vulnerability feed could not be %s: %v", missed, err)
	if isRefused {
		reason = fmt.Sprintf("the vulnerability feed refused the request, so nothing was measured: %v", err)
	}

	c.warn("%s %s: %s - nothing was checked", ecosystem, pkg, reason)

	return sameAnswer(versions, regtypes.Answer{Outcome: regtypes.OutcomeUnreachable, Reason: reason, Refused: isRefused})
}

func measuredAnswer(pkg, version string, records int, vulns []regtypes.Vuln) regtypes.Answer {
	if len(vulns) > 0 {
		return regtypes.Answer{
			Outcome: regtypes.OutcomeFindings, Vulns: vulns,
			Reason: fmt.Sprintf("%d published range(s) cover %s", len(vulns), version),
		}
	}

	return regtypes.Answer{
		Outcome: regtypes.OutcomeClean,
		Reason:  fmt.Sprintf("the feed carries %d record(s) for %s and none of their ranges cover %s", records, pkg, version),
	}
}

func linesOfTheSnapshot(version string, records int, vulns []regtypes.Vuln) []string {
	lines := []string{version + " queried " + strconv.Itoa(records) + " records"}

	for _, vuln := range vulns {
		lines = append(lines, version+" "+vuln.ID+" "+string(vuln.Severity)+
			" fixed="+strings.Join(vuln.FixedIn, ",")+
			" imports="+strings.Join(vuln.AffectedImports, ","))
	}

	return lines
}

func digestOf(lines []string) string {
	sum := sha256.Sum256([]byte(strings.Join(slices.Sorted(slices.Values(lines)), "\n")))

	return "sha256:" + hex.EncodeToString(sum[:8])
}

func (c *Controller) reportDisagreement(ecosystem, pkg, version string, idsOfTheFeed []string, ours []regtypes.Vuln) {
	own := make([]string, 0, len(ours))
	for _, vuln := range ours {
		own = append(own, vuln.ID)
	}

	if extra := onlyInTheFirst(idsOfTheFeed, own); len(extra) > 0 {
		c.warn("%s %s %s: the feed's own filter returned %s but no published range covers this version - ignoring it",
			ecosystem, pkg, version, strings.Join(extra, ", "))
	}

	if missing := onlyInTheFirst(own, idsOfTheFeed); len(missing) > 0 {
		c.warn("%s %s %s: a published range covers this version for %s but the feed's own filter left it out - counting it",
			ecosystem, pkg, version, strings.Join(missing, ", "))
	}
}

func onlyInTheFirst(first, second []string) []string {
	return withoutRepeats(slices.DeleteFunc(slices.Clone(first), func(id string) bool { return slices.Contains(second, id) }))
}

func withoutRepeats(texts []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(texts)))
}

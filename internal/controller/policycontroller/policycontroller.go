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

package policycontroller

import (
	"fmt"
	"sort"
	"time"

	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

const day = 24 * time.Hour

func EvaluateUpgrade(track regtypes.Track, candidates []regtypes.Candidate, now time.Time, p regtypes.Params) regtypes.Verdict {
	verdict := regtypes.Verdict{
		Package:   track.Package,
		Ecosystem: track.Ecosystem,
		Track:     track.Prefix,
		DecidedAt: now,
	}

	current := currentVector(track)

	for _, c := range candidates {
		if c.Version == track.Current {
			current = c.Vulns

			break
		}
	}

	admitPrereleases := track.Ecosystem == "internal"

	newer := make([]regtypes.Candidate, 0, len(candidates))
	for _, c := range candidates {
		if isPrerelease(c.Version) && !admitPrereleases {
			continue
		}

		if InPrefix(c.Version, track.Prefix) && CompareVersions(c.Version, track.Current) > 0 {
			newer = append(newer, c)
		}
	}

	if len(newer) == 0 {
		verdict.Code = regtypes.VerdictUpToDate
		verdict.Message = fmt.Sprintf("%s is the newest release in track %s", track.Current, track.Prefix)

		return verdict
	}

	sort.Slice(newer, func(i, j int) bool {
		return compareTotal(newer[i].Version, newer[j].Version) > 0
	})

	var quarantined, worse *regtypes.Candidate

	for i := range newer {
		c := newer[i]

		switch c.Vulns.Compare(current) {
		case -1:
			verdict.Code = regtypes.VerdictAdopted
			verdict.Adopted = c.Version
			verdict.Message = fmt.Sprintf(
				"security upgrade: %s (%v) is strictly safer than %s (%v), quarantine waived",
				c.Version, c.Vulns, track.Current, current)

			return verdict
		case 0:
			if age(c, now) >= quarantine(p) {
				verdict.Code = regtypes.VerdictAdopted
				verdict.Adopted = c.Version
				verdict.Message = fmt.Sprintf(
					"%s is out of quarantine and no less safe than %s", c.Version, track.Current)

				return verdict
			}

			if quarantined == nil {
				quarantined = &newer[i]
			}
		case 1:
			if worse == nil {
				worse = &newer[i]
			}
		}
	}

	if quarantined != nil {
		verdict.Code = regtypes.VerdictHeldQuarantined
		verdict.Message = fmt.Sprintf(
			"%s waits out its quarantine until %s",
			quarantined.Version, quarantined.ReleasedAt.Add(quarantine(p)).Format(time.RFC3339))
		verdict.Alternatives = alternativesOf(*quarantined)

		return verdict
	}

	verdict.Code = regtypes.VerdictHeldWorseVector
	verdict.Message = fmt.Sprintf(
		"%s (%v) is less safe than %s (%v); staying", worse.Version, worse.Vulns, track.Current, current)
	verdict.Alternatives = alternativesOf(*worse)

	return verdict
}

func EvaluateAdmission(req regtypes.Request, available []regtypes.Candidate, now time.Time, p regtypes.Params) regtypes.Verdict {
	verdict := regtypes.Verdict{
		Package:   req.Package,
		Ecosystem: req.Ecosystem,
		Track:     req.Track,
		Requested: req.Version,
		DecidedAt: now,
	}

	if len(available) == 0 {
		verdict.Code = regtypes.VerdictDeniedUnknown
		verdict.Message = "upstream has no releases"

		return verdict
	}

	if req.Version != "" {
		return evaluateExact(verdict, req, available, now, p)
	}

	pool := poolFor(req, available)
	if len(pool) == 0 {
		verdict.Code = regtypes.VerdictDeniedUnknown
		verdict.Message = fmt.Sprintf("upstream has no release in track %s; newest is %s",
			req.Track, newest(available).Version)

		return verdict
	}

	sortForAdmission(pool)

	for _, c := range pool {
		if c.Vulns.Exceeds(p.AdmissionMaxSeverity) {
			continue
		}

		if age(c, now) >= quarantine(p) {
			verdict.Code = regtypes.VerdictAdopted
			verdict.Adopted = c.Version
			verdict.Track = trackFor(req, c)
			verdict.Message = fmt.Sprintf("admitted %s (%v)", c.Version, c.Vulns)

			return verdict
		}
	}

	if passing := firstPassing(pool, p); passing != nil {
		verdict.Code = regtypes.VerdictPendingAdmission
		verdict.Message = fmt.Sprintf(
			"%s passes the floor and waits out its quarantine until %s",
			passing.Version, passing.ReleasedAt.Add(quarantine(p)).Format(time.RFC3339))
		verdict.Alternatives = alternativesOf(*passing)

		return verdict
	}

	latest := newest(pool)
	verdict.Code = regtypes.VerdictDeniedOverFloor
	verdict.Message = fmt.Sprintf(
		"every release in track %s carries a vulnerability at or above the %s floor; newest is %s (%v); re-request an explicit version to choose one",
		trackFor(req, latest), p.AdmissionMaxSeverity, latest.Version, latest.Vulns)
	verdict.Alternatives = alternativesOf(latest)

	return verdict
}

func evaluateExact(verdict regtypes.Verdict, req regtypes.Request, available []regtypes.Candidate, now time.Time, p regtypes.Params) regtypes.Verdict {
	found := exactMatch(available, req.Version)
	if found == nil {
		verdict.Code = regtypes.VerdictDeniedUnknown
		verdict.Message = fmt.Sprintf("upstream has no %s; newest is %s",
			req.Version, newest(available).Version)

		return verdict
	}

	if found.Vulns.Exceeds(p.AdmissionMaxSeverity) {
		verdict.Code = regtypes.VerdictDeniedOverFloor
		verdict.Message = fmt.Sprintf(
			"%s carries %v at or above the %s floor",
			found.Version, found.VulnIDs, p.AdmissionMaxSeverity)
		verdict.Alternatives = passingAlternatives(available, *found, now, p)

		return verdict
	}

	if age(*found, now) < quarantine(p) {
		verdict.Code = regtypes.VerdictDeniedQuarantined
		verdict.Message = fmt.Sprintf(
			"%s is in quarantine until %s",
			found.Version, found.ReleasedAt.Add(quarantine(p)).Format(time.RFC3339))
		verdict.Alternatives = passingAlternatives(available, *found, now, p)

		return verdict
	}

	verdict.Code = regtypes.VerdictAdopted
	verdict.Adopted = found.Version
	verdict.Track = trackFor(req, *found)
	verdict.Message = fmt.Sprintf("admitted %s (%v)", found.Version, found.Vulns)

	return verdict
}

func exactMatch(available []regtypes.Candidate, version string) *regtypes.Candidate {
	var equal *regtypes.Candidate

	for i := range available {
		c := &available[i]
		if c.Version == version {
			return c
		}

		if CompareVersions(c.Version, version) == 0 && (equal == nil || compareTotal(c.Version, equal.Version) > 0) {
			equal = c
		}
	}

	return equal
}

type TrackOpenInput struct {
	Request        regtypes.Request
	Versions       []regtypes.Candidate
	DefaultCurrent *regtypes.Candidate
	NonMajorTracks int
}

func EvaluateTrackOpen(in TrackOpenInput, now time.Time, p regtypes.Params) regtypes.Verdict {
	verdict := regtypes.Verdict{
		Package:   in.Request.Package,
		Ecosystem: in.Request.Ecosystem,
		Track:     in.Request.Track,
		DecidedAt: now,
	}

	prefix := in.Request.Track

	var inLine []regtypes.Candidate

	var lastInPrefix, successorFirst time.Time

	for _, c := range in.Versions {
		if isPrerelease(c.Version) {
			continue
		}

		if InPrefix(c.Version, prefix) {
			inLine = append(inLine, c)

			if c.ReleasedAt.After(lastInPrefix) {
				lastInPrefix = c.ReleasedAt
			}

			continue
		}

		if CompareVersions(c.Version, prefix) > 0 {
			if successorFirst.IsZero() || c.ReleasedAt.Before(successorFirst) {
				successorFirst = c.ReleasedAt
			}
		}
	}

	if len(inLine) == 0 {
		verdict.Code = regtypes.VerdictDeniedUnknown
		verdict.Message = fmt.Sprintf("upstream has no release in %s", prefix)

		return verdict
	}

	maintained := !successorFirst.IsZero() &&
		lastInPrefix.After(successorFirst) &&
		now.Sub(lastInPrefix) <= time.Duration(p.StaleAfterDays)*day

	if !maintained {
		verdict.Code = regtypes.VerdictDeniedUnmaintained
		verdict.Message = fmt.Sprintf(
			"%s is not a maintained line: upstream has released nothing into it since a successor exists; this is a pin, use a pin", prefix)

		return verdict
	}

	if in.NonMajorTracks >= p.MaxTracksPerPackage {
		verdict.Code = regtypes.VerdictDeniedOverBudget
		verdict.Message = fmt.Sprintf(
			"%s already carries %d finer tracks, the register's budget; retire one first",
			in.Request.Package, in.NonMajorTracks)

		return verdict
	}

	sort.Slice(inLine, func(i, j int) bool {
		return compareTotal(inLine[i].Version, inLine[j].Version) > 0
	})

	current := firstAdmissible(inLine, now, p)
	if current == nil {
		verdict.Code = regtypes.VerdictDeniedOverFloor
		verdict.Message = fmt.Sprintf(
			"no release in %s passes the %s floor out of quarantine", prefix, p.AdmissionMaxSeverity)
		verdict.Alternatives = alternativesOf(newest(inLine))

		return verdict
	}

	if in.DefaultCurrent != nil && current.Vulns.Compare(in.DefaultCurrent.Vulns) > 0 {
		verdict.Code = regtypes.VerdictDeniedRegression
		verdict.Message = fmt.Sprintf(
			"%s (%v) is less safe than the default track's %s (%v); opening it would be a security regression",
			current.Version, current.Vulns, in.DefaultCurrent.Version, in.DefaultCurrent.Vulns)

		return verdict
	}

	verdict.Code = regtypes.VerdictAdopted
	verdict.Adopted = current.Version
	verdict.Message = fmt.Sprintf("track %s opens at %s (%v)", prefix, current.Version, current.Vulns)

	return verdict
}

type DeprecationInput struct {
	Track               regtypes.Track
	HasSuccessor        bool
	LastReleaseInPrefix time.Time
}

func EvaluateDeprecation(in DeprecationInput, now time.Time, p regtypes.Params) *regtypes.Deprecation {
	reason := deprecationReason(in, now, p)
	if reason == "" {
		return nil
	}

	since := now
	if in.Track.Deprecated != nil {
		since = in.Track.Deprecated.Since
	}

	return &regtypes.Deprecation{Reason: reason, Since: since}
}

func deprecationReason(in DeprecationInput, now time.Time, p regtypes.Params) string {
	if in.Track.Advisory != nil &&
		now.Sub(in.Track.Advisory.Since) > time.Duration(p.DeprecateAfterDays)*day {
		return regtypes.DeprecationNoFix
	}

	if in.LastReleaseInPrefix.IsZero() {
		if in.Track.Deprecated != nil && in.Track.Deprecated.Reason == regtypes.DeprecationStale {
			return regtypes.DeprecationStale
		}

		return ""
	}

	if in.HasSuccessor && now.Sub(in.LastReleaseInPrefix) > time.Duration(p.StaleAfterDays)*day {
		return regtypes.DeprecationStale
	}

	return ""
}

func EvaluateQuiet(in DeprecationInput, now time.Time, p regtypes.Params) *time.Time {
	if in.Track.Deprecated != nil || in.HasSuccessor || in.LastReleaseInPrefix.IsZero() {
		return nil
	}

	if now.Sub(in.LastReleaseInPrefix) <= time.Duration(p.StaleAfterDays)*day {
		return nil
	}

	since := in.LastReleaseInPrefix

	return &since
}

func currentVector(track regtypes.Track) regtypes.Vector {
	return track.Vulns
}

func quarantine(p regtypes.Params) time.Duration {
	return time.Duration(p.QuarantineDays) * day
}

func age(c regtypes.Candidate, now time.Time) time.Duration {
	return now.Sub(c.ReleasedAt)
}

func poolFor(req regtypes.Request, available []regtypes.Candidate) []regtypes.Candidate {
	releases := make([]regtypes.Candidate, 0, len(available))
	for _, c := range available {
		if !isPrerelease(c.Version) {
			releases = append(releases, c)
		}
	}

	prefix := req.Track
	if prefix == "" {
		for _, c := range releases {
			if m := MajorOf(c.Version); prefix == "" || CompareVersions(m, prefix) > 0 {
				prefix = m
			}
		}
	}

	pool := make([]regtypes.Candidate, 0, len(releases))
	for _, c := range releases {
		if InPrefix(c.Version, prefix) {
			pool = append(pool, c)
		}
	}

	return pool
}

func trackFor(req regtypes.Request, c regtypes.Candidate) string {
	if req.Track != "" {
		return req.Track
	}

	return MajorOf(c.Version)
}

func sortForAdmission(pool []regtypes.Candidate) {
	sort.SliceStable(pool, func(i, j int) bool {
		if c := pool[i].Vulns.Compare(pool[j].Vulns); c != 0 {
			return c < 0
		}

		if !pool[i].ReleasedAt.Equal(pool[j].ReleasedAt) {
			return pool[i].ReleasedAt.After(pool[j].ReleasedAt)
		}

		return compareTotal(pool[i].Version, pool[j].Version) > 0
	})
}

func firstPassing(pool []regtypes.Candidate, p regtypes.Params) *regtypes.Candidate {
	for i := range pool {
		if !pool[i].Vulns.Exceeds(p.AdmissionMaxSeverity) {
			return &pool[i]
		}
	}

	return nil
}

func firstAdmissible(pool []regtypes.Candidate, now time.Time, p regtypes.Params) *regtypes.Candidate {
	for i := range pool {
		if !pool[i].Vulns.Exceeds(p.AdmissionMaxSeverity) && age(pool[i], now) >= quarantine(p) {
			return &pool[i]
		}
	}

	return nil
}

func newest(pool []regtypes.Candidate) regtypes.Candidate {
	best := pool[0]
	for _, c := range pool[1:] {
		if compareTotal(c.Version, best.Version) > 0 {
			best = c
		}
	}

	return best
}

func alternativesOf(cs ...regtypes.Candidate) []regtypes.Alternative {
	out := make([]regtypes.Alternative, 0, len(cs))
	for _, c := range cs {
		out = append(out, regtypes.Alternative{
			Version: c.Version, ReleasedAt: c.ReleasedAt, Vulns: c.Vulns,
		})
	}

	return out
}

func passingAlternatives(available []regtypes.Candidate, rejected regtypes.Candidate, now time.Time, p regtypes.Params) []regtypes.Alternative {
	var out []regtypes.Alternative

	var pass *regtypes.Candidate

	for i := range available {
		c := available[i]
		if c.Vulns.Exceeds(p.AdmissionMaxSeverity) || age(c, now) < quarantine(p) {
			continue
		}

		if pass == nil || compareTotal(c.Version, pass.Version) > 0 {
			pass = &available[i]
		}
	}

	if pass != nil && CompareVersions(pass.Version, rejected.Version) != 0 {
		out = append(out, alternativesOf(*pass)...)
	}

	if latest := newest(available); CompareVersions(latest.Version, rejected.Version) != 0 &&
		(pass == nil || CompareVersions(latest.Version, pass.Version) != 0) {
		out = append(out, alternativesOf(latest)...)
	}

	return out
}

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

package registercontroller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/alexandremahdhaoui/forge-register/internal/adapter/registryadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/adapter/storeadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/controller/discoverycontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/controller/policycontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

var (
	ErrRequestOpen = errors.New("a request got no answer")
	ErrUnchecked   = errors.New("nobody could check the known security problems")
	ErrInternal    = errors.New("the index holds this name as an internal package, so nobody asks a public server about it")
)

type Controller struct {
	store     storeadapter.Store
	discovery discoverycontroller.Discoverer
	params    regtypes.Params
}

func New(store storeadapter.Store, discovery discoverycontroller.Discoverer, params regtypes.Params) *Controller {
	return &Controller{store: store, discovery: discovery, params: params}
}

type KeyedVerdict struct {
	Key     string
	Verdict regtypes.Verdict
}

type Report struct {
	Verdicts   []KeyedVerdict
	Adopted    int
	Failed     []string
	Unmeasured []string
	Internal   int
}

func (c *Controller) Evaluate(ctx context.Context, now time.Time) (Report, error) {
	var report Report

	tracks, err := c.store.Tracks(ctx)
	if err != nil {
		return Report{}, fmt.Errorf("evaluating: %w", err)
	}

	if err := refusePublicEntriesOfInternalPackages(tracks); err != nil {
		return Report{}, err
	}

	for _, track := range tracks {
		candidates, snapshot, err := c.candidatesFor(ctx, track)
		if err != nil {
			report.Failed = append(report.Failed,
				fmt.Sprintf("%s:%s: %v", track.Ecosystem, track.Package, err))

			continue
		}

		verdict := policycontroller.EvaluateUpgrade(track, candidates, now, c.params)
		verdict.OSVSnapshot = snapshot

		landing := track.Current
		if landing == "" {
			landing = verdict.Adopted
		}

		waiting := waitsForTheFeed(track, verdict, candidates)

		if track.Ecosystem == "internal" {
			report.Internal++
		} else if waiting != "" {
			report.Unmeasured = append(report.Unmeasured, waiting)
		} else if note := unmeasuredNote(track, candidates, landing); note != "" {
			report.Unmeasured = append(report.Unmeasured, note)
		}

		if verdict.Code == regtypes.VerdictAdopted && waiting == "" {
			if track.Ecosystem == "internal" {
				track.Current = verdict.Adopted
				track.UpdatedAt = now
			} else {
				track, err = c.advance(ctx, track, verdict.Adopted, candidates, snapshot, "", now)
				if err != nil {
					return Report{}, err
				}
			}

			report.Adopted++
		}

		track = c.maintain(track, candidates, snapshot, now)

		if err := c.store.PutTrack(ctx, track); err != nil {
			return Report{}, fmt.Errorf("evaluating %s: %w", track.Package, err)
		}

		if waiting != "" {
			continue
		}

		report.Verdicts = append(report.Verdicts,
			KeyedVerdict{Key: autoKey(track, now), Verdict: verdict})
	}

	return report, nil
}

func refusePublicEntriesOfInternalPackages(tracks []regtypes.Track) error {
	var refused []error

	for _, track := range tracks {
		if takesAnInternalName(track.Ecosystem, track.Package, tracks) {
			refused = append(refused, fmt.Errorf("evaluating %s:%s: %w. Remove the file %s/%s.json",
				track.Ecosystem, track.Package, ErrInternal,
				storeadapter.KindIndex, storeadapter.TrackKey(track.Ecosystem, track.Package, track.Prefix)))
		}
	}

	return errors.Join(refused...)
}

func takesAnInternalName(ecosystem, pkg string, tracks []regtypes.Track) bool {
	return ecosystem != "internal" && slices.ContainsFunc(tracks, func(track regtypes.Track) bool {
		return track.Ecosystem == "internal" && (pkg == track.Package || strings.HasPrefix(pkg, track.Package+"/"))
	})
}

func waitsForTheFeed(track regtypes.Track, verdict regtypes.Verdict, candidates []regtypes.Candidate) string {
	if track.Ecosystem == "internal" || verdict.Code != regtypes.VerdictAdopted {
		return ""
	}

	stays := "without a version"
	if track.Current != "" {
		stays = "at " + track.Current
	}

	for _, cand := range candidates {
		if cand.Version == verdict.Adopted && cand.Outcome == regtypes.OutcomeUnreachable {
			return fmt.Sprintf("%s. The package stays %s, and the next run asks again", unmeasuredLine(track, cand), stays)
		}
	}

	return ""
}

func unmeasuredNote(track regtypes.Track, candidates []regtypes.Candidate, landing string) string {
	if landing != "" {
		for _, cand := range candidates {
			if cand.Version == landing && !measured(cand) {
				return unmeasuredLine(track, cand)
			}
		}

		return ""
	}

	var first *regtypes.Candidate

	for i, cand := range candidates {
		if measured(cand) {
			return ""
		}

		if first == nil {
			first = &candidates[i]
		}
	}

	if first == nil {
		return ""
	}

	return unmeasuredLine(track, *first)
}

func measured(cand regtypes.Candidate) bool {
	return (regtypes.Answer{Outcome: cand.Outcome}).Measured()
}

func unmeasuredLine(track regtypes.Track, cand regtypes.Candidate) string {
	return fmt.Sprintf("%s:%s %s %s: %s", track.Ecosystem, track.Package, cand.Version, cand.Outcome, cand.Reason)
}

func (c *Controller) candidatesFor(ctx context.Context, track regtypes.Track) ([]regtypes.Candidate, string, error) {
	if track.Ecosystem != "internal" {
		return c.discovery.Discover(ctx, track.Ecosystem, track.Package)
	}

	if track.Current == "" {
		return nil, "", nil
	}

	return []regtypes.Candidate{{
		Version:    track.Current,
		ReleasedAt: track.ReleasedAt,
		Outcome:    regtypes.OutcomeNotFound,
		Reason:     "this package is internal, so no public database was asked about it",
	}}, "", nil
}

func (c *Controller) Process(ctx context.Context, now time.Time) (Report, error) {
	var report Report

	pending, err := c.store.PendingRequests(ctx)
	if err != nil {
		return Report{}, fmt.Errorf("processing requests: %w", err)
	}

	if len(pending) == 0 {
		return report, nil
	}

	tracks, err := c.store.Tracks(ctx)
	if err != nil {
		return Report{}, fmt.Errorf("processing requests: %w", err)
	}

	keys := make([]string, 0, len(pending))
	for key := range pending {
		keys = append(keys, key)
	}

	sort.Strings(keys)

	var open []error

	for _, key := range keys {
		verdict, err := c.answer(ctx, key, pending[key], tracks, now)
		if errors.Is(err, ErrRequestOpen) {
			open = append(open, fmt.Errorf("processing %s: %w", key, err))

			continue
		}

		if err != nil {
			return Report{}, fmt.Errorf("processing %s: %w", key, err)
		}

		if err := c.store.PutVerdict(ctx, key, verdict); err != nil {
			return Report{}, fmt.Errorf("processing %s: %w", key, err)
		}

		if verdict.Code == regtypes.VerdictAdopted {
			report.Adopted++
		}

		report.Verdicts = append(report.Verdicts, KeyedVerdict{Key: key, Verdict: verdict})
	}

	return report, errors.Join(open...)
}

func (c *Controller) answer(ctx context.Context, key string, request regtypes.Request, tracks []regtypes.Track, now time.Time) (regtypes.Verdict, error) {
	if takesAnInternalName(request.Ecosystem, request.Package, tracks) {
		return regtypes.Verdict{}, requestStaysOpen(key, ErrInternal, true)
	}

	candidates, snapshot, err := c.discovery.Discover(ctx, request.Ecosystem, request.Package)
	if err != nil {
		staysTheSame := errors.Is(err, registryadapter.ErrUnknownPackage) || errors.Is(err, registryadapter.ErrEcosystem)

		return regtypes.Verdict{}, requestStaysOpen(key, err, staysTheSame)
	}

	for _, candidate := range candidates {
		if candidate.Outcome == regtypes.OutcomeUnreachable {
			return regtypes.Verdict{}, requestStaysOpen(key,
				fmt.Errorf("%w of %s:%s, so no version of this package enters the index: %s",
					ErrUnchecked, request.Ecosystem, request.Package, candidate.Reason), candidate.Refused)
		}
	}

	var verdict regtypes.Verdict

	switch request.Type {
	case regtypes.RequestOpenTrack:
		verdict, err = c.answerOpenTrack(ctx, request, candidates, now)
		if err != nil {
			return regtypes.Verdict{}, err
		}
	default:
		verdict = policycontroller.EvaluateAdmission(request, candidates, now, c.params)
	}

	verdict.OSVSnapshot = snapshot

	if verdict.Code == regtypes.VerdictAdopted {
		if err := c.admit(ctx, request.Ecosystem, request.Package, verdict, candidates, snapshot, now); err != nil {
			return regtypes.Verdict{}, err
		}
	}

	return verdict, nil
}

func requestStaysOpen(key string, cause error, staysTheSame bool) error {
	advice := "Run the same command again"
	if staysTheSame {
		advice = "The answer is the same each time, so remove the file " + storeadapter.RequestFile(key)
	}

	return fmt.Errorf("%w: %w. The request stays open. %s", ErrRequestOpen, cause, advice)
}

func (c *Controller) answerOpenTrack(ctx context.Context, request regtypes.Request, candidates []regtypes.Candidate, now time.Time) (regtypes.Verdict, error) {
	existing, err := c.store.TracksOf(ctx, request.Ecosystem, request.Package)
	if err != nil {
		return regtypes.Verdict{}, err
	}

	in := policycontroller.TrackOpenInput{Request: request, Versions: candidates}

	var defaultTrack *regtypes.Track

	for i, t := range existing {
		if isFiner(t.Prefix) {
			in.NonMajorTracks++

			continue
		}

		if defaultTrack == nil || compareNumeric(t.Prefix, defaultTrack.Prefix) > 0 {
			defaultTrack = &existing[i]
		}
	}

	if defaultTrack != nil {
		for i := range candidates {
			if candidates[i].Version == defaultTrack.Current {
				in.DefaultCurrent = &candidates[i]
				break
			}
		}
	}

	return policycontroller.EvaluateTrackOpen(in, now, c.params), nil
}

func (c *Controller) admit(ctx context.Context, ecosystem, pkg string, verdict regtypes.Verdict, candidates []regtypes.Candidate, snapshot string, now time.Time) error {
	prefix := verdict.Track
	if prefix == "" {
		prefix = policycontroller.MajorOf(verdict.Adopted)
	}

	track, found, err := c.store.Track(ctx, ecosystem, pkg, prefix)
	if err != nil {
		return err
	}

	if !found {
		track = regtypes.Track{Package: pkg, Ecosystem: ecosystem, Prefix: prefix, Current: ""}
	}

	if track.Current != "" && compareNumeric(verdict.Adopted, track.Current) <= 0 {
		return nil
	}

	track, err = c.advance(ctx, track, verdict.Adopted, candidates, snapshot, "", now)
	if err != nil {
		return err
	}

	track = c.maintain(track, candidates, snapshot, now)

	return c.store.PutTrack(ctx, track)
}

func (c *Controller) Publish(ctx context.Context, ecosystem, pkg, version, source, provenance string, now time.Time) (KeyedVerdict, error) {
	prefix := policycontroller.MajorOf(version)

	verdict := regtypes.Verdict{
		Code: regtypes.VerdictAdopted, Package: pkg, Ecosystem: ecosystem,
		Track: prefix, Adopted: version, DecidedAt: now,
		Message: fmt.Sprintf("published by proof: revision %s", provenance),
	}

	track, found, err := c.store.Track(ctx, ecosystem, pkg, prefix)
	if err != nil {
		return KeyedVerdict{}, fmt.Errorf("publishing %s: %w", pkg, err)
	}

	if !found {
		track = regtypes.Track{Package: pkg, Ecosystem: ecosystem, Prefix: prefix}
	}

	if track.Current == "" || compareNumeric(version, track.Current) > 0 {
		track, err = c.advance(ctx, track, version, nil, "", provenance, now)
		if err != nil {
			return KeyedVerdict{}, fmt.Errorf("publishing %s: %w", pkg, err)
		}

		track.Reason = "this version was never checked"
		track.ReleasedAt = now
		track.Source = source

		if err := c.store.PutTrack(ctx, track); err != nil {
			return KeyedVerdict{}, fmt.Errorf("publishing %s: %w", pkg, err)
		}
	} else {
		verdict.Code = regtypes.VerdictUpToDate
		verdict.Adopted = ""
		verdict.Message = fmt.Sprintf("track %s is already at %s", prefix, track.Current)
	}

	return KeyedVerdict{Key: autoKey(track, now), Verdict: verdict}, nil
}

func (c *Controller) advance(_ context.Context, track regtypes.Track, version string, candidates []regtypes.Candidate, snapshot, provenance string, now time.Time) (regtypes.Track, error) {
	track.Current = version
	track.UpdatedAt = now
	track.AdoptedAt = now
	track.OSVSnapshot = snapshot
	track.Provenance = provenance

	track.Outcome = regtypes.OutcomeUnreachable
	track.Reason = "adopted without a candidate measurement"
	track.Vulns = regtypes.Vector{}
	track.ReleasedAt = time.Time{}

	for _, cand := range candidates {
		if cand.Version == version {
			track.ReleasedAt = cand.ReleasedAt
			track.Vulns = cand.Vulns
			track.Outcome = cand.Outcome
			track.Reason = cand.Reason

			break
		}
	}

	return track, nil
}

func (c *Controller) maintain(track regtypes.Track, candidates []regtypes.Candidate, snapshot string, now time.Time) regtypes.Track {
	var current *regtypes.Candidate

	var lastRelease time.Time

	hasSuccessor := false

	for i, cand := range candidates {
		if cand.Version == track.Current {
			current = &candidates[i]
		}

		if policycontroller.InPrefix(cand.Version, track.Prefix) {
			if cand.ReleasedAt.After(lastRelease) {
				lastRelease = cand.ReleasedAt
			}
		} else if compareNumeric(cand.Version, track.Prefix) > 0 &&
			!policycontroller.IsPrerelease(cand.Version) {
			hasSuccessor = true
		}
	}

	if current != nil {
		track.Vulns = current.Vulns
		track.Outcome = current.Outcome
		track.Reason = current.Reason
		track.OSVSnapshot = snapshot

		if !(regtypes.Answer{Outcome: current.Outcome}).Measured() {
			return c.maintainWindows(track, hasSuccessor, lastRelease, now)
		}

		fixExists := false

		for _, cand := range candidates {
			if policycontroller.InPrefix(cand.Version, track.Prefix) &&
				compareNumeric(cand.Version, track.Current) > 0 &&
				cand.Vulns.Compare(current.Vulns) < 0 {
				fixExists = true

				break
			}
		}

		switch {
		case (current.Vulns == regtypes.Vector{}) || fixExists:
			track.Advisory = nil
		default:
			track.Advisory = &regtypes.Advisory{
				VulnIDs:         current.VulnIDs,
				Severity:        ceiling(current.Vulns, current.VulnSeverities),
				Since:           advisorySince(track.Advisory, *current, now),
				FixedIn:         current.FixedIn,
				AffectedImports: current.AffectedImports,
			}
		}
	}

	return c.maintainWindows(track, hasSuccessor, lastRelease, now)
}

func advisorySince(standing *regtypes.Advisory, current regtypes.Candidate, now time.Time) time.Time {
	if !current.PublishedAt.IsZero() {
		return current.PublishedAt
	}

	if standing != nil {
		for _, id := range current.VulnIDs {
			if slices.Contains(standing.VulnIDs, id) {
				return standing.Since
			}
		}
	}

	return now
}

func (c *Controller) maintainWindows(
	track regtypes.Track, hasSuccessor bool, lastRelease, now time.Time,
) regtypes.Track {
	track.Deprecated = policycontroller.EvaluateDeprecation(policycontroller.DeprecationInput{
		Track: track, HasSuccessor: hasSuccessor, LastReleaseInPrefix: lastRelease,
	}, now, c.params)

	track.QuietSince = policycontroller.EvaluateQuiet(policycontroller.DeprecationInput{
		Track: track, HasSuccessor: hasSuccessor, LastReleaseInPrefix: lastRelease,
	}, now, c.params)

	return track
}

func ceiling(v regtypes.Vector, published []regtypes.Severity) regtypes.Severity {
	known := false

	for _, s := range published {
		if s != "" {
			known = true

			break
		}
	}

	if !known && len(published) > 0 {
		return regtypes.SeverityUnknown
	}

	switch {
	case v.Critical > 0:
		return regtypes.SeverityCritical
	case v.High > 0:
		return regtypes.SeverityHigh
	case v.Medium > 0:
		return regtypes.SeverityMedium
	}

	return regtypes.SeverityLow
}

func RequestKey(request regtypes.Request, now time.Time) string {
	return request.Ecosystem + "/" + request.Package + "/" +
		strconv.FormatInt(now.Unix(), 10) + "-" + request.Type
}

func autoKey(track regtypes.Track, now time.Time) string {
	return storeadapter.TrackKey(track.Ecosystem, track.Package, track.Prefix) +
		"/" + strconv.FormatInt(now.Unix(), 10)
}

func isFiner(prefix string) bool {
	for _, r := range prefix {
		if r == '.' {
			return true
		}
	}

	return false
}

func compareNumeric(a, b string) int {
	return policycontroller.CompareVersions(a, b)
}

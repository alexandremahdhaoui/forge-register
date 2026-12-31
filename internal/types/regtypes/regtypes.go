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

// Package regtypes holds the register's internal model. Wire types generated
// from forge-register-spec are mapped to these at each engine's boundary, so
// a schema change is a compile error rather than a silent misread.
package regtypes

import (
	"strconv"
	"time"
)

// Severity orders vulnerability classes. Unknown severities are counted as
// high before they reach a Vector, so the type carries only the four classes.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// Vector counts known, unfixed vulnerabilities by severity. Vectors compare
// lexicographically from critical down, so a critical never trades against
// any number of lows.
type Vector struct {
	Critical int
	High     int
	Medium   int
	Low      int
}

// Compare orders vectors lexicographically from critical down. Negative means
// v is safer than o.
func (v Vector) Compare(o Vector) int {
	pairs := [4][2]int{
		{v.Critical, o.Critical},
		{v.High, o.High},
		{v.Medium, o.Medium},
		{v.Low, o.Low},
	}

	for _, p := range pairs {
		if p[0] != p[1] {
			if p[0] < p[1] {
				return -1
			}

			return 1
		}
	}

	return 0
}

// Exceeds reports whether the vector carries anything at or above the floor
// severity. A floor of "critical" admits everything below a critical.
func (v Vector) Exceeds(floor Severity) bool {
	switch floor {
	case SeverityCritical:
		return v.Critical > 0
	case SeverityHigh:
		return v.Critical > 0 || v.High > 0
	case SeverityMedium:
		return v.Critical > 0 || v.High > 0 || v.Medium > 0
	case SeverityLow:
		return v.Critical > 0 || v.High > 0 || v.Medium > 0 || v.Low > 0
	}

	return false
}

// String renders the vector the way the design doc talks about it.
func (v Vector) String() string {
	return "(" + strconv.Itoa(v.Critical) + "," + strconv.Itoa(v.High) + "," +
		strconv.Itoa(v.Medium) + "," + strconv.Itoa(v.Low) + ")"
}

// Vuln is one known vulnerability affecting one version.
type Vuln struct {
	ID       string
	Severity Severity

	// Introduced and FixedIn are the range events OSV publishes, unioned
	// across every affected block of the record. An empty FixedIn means the
	// feed names no fixed version - which is a fact worth reading rather
	// than assuming, because "no fix upstream" was asserted for a year by
	// code that never looked.
	Introduced []string
	FixedIn    []string

	// LastAffected closes a range without naming a fix. It is kept apart
	// from FixedIn on purpose: the last version an advisory covers is not
	// a version that fixes anything, and folding the two together would
	// report a fix that does not exist.
	LastAffected []string

	// AffectedImports are the import paths the advisory is scoped to, where
	// the ecosystem publishes them (largely a Go convention). Empty means
	// the feed gave no scope, NOT that everything is affected - the
	// difference decides whether a consumer can clear an advisory on the
	// merits, so the two must never collapse into one.
	AffectedImports []string

	// MatchedRange names the published range that covers our version, in
	// the feed's own words, so a human can check the reasoning instead of
	// trusting it.
	MatchedRange string

	// PublishedAt is when the advisory was published upstream. It dates the
	// advisory a consumer sees, and it arms auto-deprecation, so taking the
	// pipeline's own clock instead deprecates a track early.
	PublishedAt time.Time
}

// Outcome says what actually happened when the feed was asked about one
// version. It exists because three different situations all answer HTTP 200
// with the body "{}": a package with no vulnerabilities, a package the feed
// has never heard of, and a request the feed could not read. Recording only
// a count of zero turned all three into the claim "this is clean".
type Outcome string

const (
	// OutcomeFindings means a published range covers this version.
	OutcomeFindings Outcome = "findings"
	// OutcomeClean means the feed answered and no range covers this version.
	OutcomeClean Outcome = "clean"
	// OutcomeNotFound means the feed does not carry this package at all.
	OutcomeNotFound Outcome = "not-found"
	// OutcomeUnreachable means the request failed, so nothing was measured.
	OutcomeUnreachable Outcome = "unreachable"
)

// Answer is everything the feed said about one version, including why it
// said nothing when it said nothing. Reason is written for a person reading
// the record months later, so it never reads as a conclusion the data does
// not support.
type Answer struct {
	Outcome Outcome
	Reason  string
	Refused bool
	Vulns   []Vuln
}

// Measured reports whether this answer rests on something the feed actually
// said about this version. not-found and unreachable do not: their empty
// vector is an absence of knowledge, not a finding of safety, and treating
// the two alike is what let 56 index files claim packages were clean.
func (a Answer) Measured() bool {
	return a.Outcome == OutcomeFindings || a.Outcome == OutcomeClean
}

// VectorOf folds vulnerabilities into a vector. An unrecognised severity
// counts as high: the safe default for a feed that could not classify.
func VectorOf(vulns []Vuln) Vector {
	var v Vector

	for _, vuln := range vulns {
		switch vuln.Severity {
		case SeverityCritical:
			v.Critical++
		case SeverityMedium:
			v.Medium++
		case SeverityLow:
			v.Low++
		default:
			v.High++
		}
	}

	return v
}

// Candidate is one upstream version under consideration.
type Candidate struct {
	Version    string
	ReleasedAt time.Time
	Vulns      Vector
	VulnIDs    []string

	// Outcome and Reason carry how Vulns was arrived at, all the way from
	// the feed to the file. A zero vector means nothing on its own.
	Outcome Outcome
	Reason  string
	Refused bool

	// What a consumer needs in order to decide, carried from the records
	// rather than asserted downstream. FixedIn empty means the feed names no
	// fix; AffectedImports empty means it publishes no scope, which is not
	// the same as everything being in scope.
	FixedIn         []string
	AffectedImports []string

	// VulnSeverities is what the feed published per finding, empty string
	// included. The vector counts an unpublished severity as high, which is
	// right for comparing versions and wrong for a sentence a person reads.
	VulnSeverities []Severity

	// PublishedAt is the earliest publication date among the findings. It
	// dates the advisory, and it is what arms auto-deprecation - so using
	// the pipeline's own clock deprecates a track early.
	PublishedAt time.Time
}

// Advisory marks a current version carrying a vulnerability. It pierces every
// pin, and is cleared only by acknowledging the named ids in the consumer's
// own factory file.
//
// It carries what a consumer needs to decide. Without FixedIn, forge-factory
// printed "no fix upstream" from a string constant on every advisory, having
// never read a range event.
type Advisory struct {
	VulnIDs  []string
	Severity Severity
	Since    time.Time

	FixedIn         []string
	AffectedImports []string
}

// SeverityUnknown is what the feed publishes for 38 percent of real records:
// nothing. Naming it beats inventing a number, and beats silently counting it
// as high in a field a human reads.
const SeverityUnknown Severity = "unknown"

// Deprecation is set by policy, never by hand.
type Deprecation struct {
	Reason string
	Since  time.Time
}

const (
	DeprecationNoFix = "no-fix"
	DeprecationStale = "stale"
)

// Track is a maintained line of one package: one current version, named by a
// semver prefix. It carries no history. The register lives in a git repository, and
// git already records every version this file ever held, with the commit
// that caused each change. A parallel log inside the tracked files was 545
// verdict records and one array per track restating what `git log -p` gives
// for free, so the files now hold current state only.
type Track struct {
	Package   string
	Ecosystem string
	Prefix    string
	Current   string
	UpdatedAt time.Time

	// The current version's own facts, formerly the last history row.
	ReleasedAt  time.Time
	AdoptedAt   time.Time
	Vulns       Vector
	Source      string
	Provenance  string
	OSVSnapshot string

	// Outcome and Reason say how Vulns was arrived at. A zero vector with
	// OutcomeNotFound is not the same claim as a zero vector with
	// OutcomeClean, and the file has to be able to tell them apart.
	Outcome Outcome
	Reason  string

	Advisory   *Advisory
	Deprecated *Deprecation
	// QuietSince is upstream's last release into the track, set by policy
	// once the track has been quiet past the stale window with no
	// successor line to deprecate toward. The track stays current; the
	// mark clears when upstream releases again or a successor appears.
	QuietSince *time.Time
}

// Request is the only door into the register.
type Request struct {
	Type      string
	Package   string
	Ecosystem string
	Track     string
	Version   string
	Requester string
	Reason    string
	CreatedAt time.Time
}

const (
	RequestAdmission = "admission"
	RequestUpgrade   = "upgrade"
	RequestOpenTrack = "open-track"
)

// Alternative is a version a denial offers instead.
type Alternative struct {
	Version    string
	ReleasedAt time.Time
	Vulns      Vector
}

// Verdict is every decision the register takes, written with its inputs.
type Verdict struct {
	Code         string
	Package      string
	Ecosystem    string
	Track        string
	Requested    string
	Adopted      string
	Alternatives []Alternative
	OSVSnapshot  string
	Message      string
	DecidedAt    time.Time
}

const (
	VerdictAdopted            = "adopted"
	VerdictUpToDate           = "up-to-date"
	VerdictHeldWorseVector    = "held-worse-vector"
	VerdictHeldQuarantined    = "held-quarantined"
	VerdictHeldCanaryRed      = "held-canary-red"
	VerdictPendingAdmission   = "pending-admission"
	VerdictDeniedOverFloor    = "denied-over-floor"
	VerdictDeniedQuarantined  = "denied-quarantined"
	VerdictDeniedUnknown      = "denied-unknown-version"
	VerdictDeniedUnmaintained = "denied-not-a-maintained-line"
	VerdictDeniedRegression   = "denied-security-regression"
	VerdictDeniedOverBudget   = "denied-over-budget"
)

// Params are the register-level policy knobs. A consumer can read them and
// can never set them.
type Params struct {
	QuarantineDays       int
	AdmissionMaxSeverity Severity
	DeprecateAfterDays   int
	StaleAfterDays       int
	DeprecatedGraceDays  int
	MaxTracksPerPackage  int
}

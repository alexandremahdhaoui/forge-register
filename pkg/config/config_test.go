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

package config_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/alexandremahdhaoui/forge-register/pkg/config"
)

const valid = `
name: golden-register
state:
  engine: forge://github.com/alexandremahdhaoui/forge-ci/cmd/ci-state-git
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

func TestParseAcceptsAValidConfig(t *testing.T) {
	r, err := config.Parse([]byte(valid))
	require.NoError(t, err)
	require.Equal(t, "golden-register", r.Name)
	require.Equal(t, ".", r.State.Spec["path"])
	require.Equal(t, 2, r.Params.MaxTracksPerPackage)
}

func TestParseRefusesAnUnknownKey(t *testing.T) {
	_, err := config.Parse([]byte(valid + "\nquarantine: 3\n"))
	require.Error(t, err, "a typo in a policy knob is a bug you want reported, not swallowed")
}

func TestParseRefusesAKeyWithACapitalLetterAndASecondDocument(t *testing.T) {
	_, err := config.Parse([]byte(valid + "  QuarantineDays: 30\n"))
	require.ErrorContains(t, err, `unknown key "QuarantineDays"`)

	_, err = config.Parse([]byte(valid + "---\n" + valid))
	require.ErrorContains(t, err, "the file holds 2 documents, keep only one")
}

func TestValidateNamesEveryProblemAtOnce(t *testing.T) {
	_, err := config.Parse([]byte(`
name: ""
state:
  engine: http://nope
params:
  quarantineDays: -1
  admissionMaxSeverity: severe
  deprecateAfterDays: 30
  staleAfterDays: 180
  deprecatedGraceDays: 30
  maxTracksPerPackage: 0
`))
	require.ErrorIs(t, err, config.ErrInvalid)

	for _, expect := range []string{
		"name is required",
		"not a forge:// or alias:// URI",
		"quarantineDays cannot be negative",
		`"severe" is not critical, high, medium or low`,
		"maxTracksPerPackage must be at least 1",
	} {
		require.ErrorContains(t, err, expect)
	}
}

func TestTheGoSchemeIsRemoved(t *testing.T) {
	_, err := config.Parse([]byte(`
name: r
state:
  engine: go://x/cmd/ci-state-git
params:
  quarantineDays: 7
  admissionMaxSeverity: critical
  deprecateAfterDays: 30
  staleAfterDays: 180
  deprecatedGraceDays: 30
  maxTracksPerPackage: 2
`))
	require.ErrorIs(t, err, config.ErrInvalid)
	require.ErrorContains(t, err, "the go:// scheme is removed; use forge://")
}

func TestTheLimitsOfARequestAreBuiltInAndEachOneCanBeChangedAlone(t *testing.T) {
	for _, c := range []struct {
		settings    string
		longestTime time.Duration
		failures    int
	}{
		{"", 30 * time.Second, 3},
		{"requests:\n  timeLimit: 1m30s\n", 90 * time.Second, 3},
		{"requests:\n  maxConsecutiveFailures: 5\n", 30 * time.Second, 5},
	} {
		r, err := config.Parse([]byte(valid + c.settings))
		require.NoError(t, err)

		longestTime, err := r.Requests.LongestTime()
		require.NoError(t, err)
		require.Equal(t, c.longestTime, longestTime)
		require.Equal(t, c.failures, r.Requests.MaxConsecutiveFailures)
	}
}

func TestALimitThatEndsNoRequestIsRefusedByItsName(t *testing.T) {
	for _, limits := range []string{"0s", "-1s"} {
		_, err := config.Parse([]byte(valid + "requests:\n  timeLimit: " + limits + "\n"))
		require.ErrorContains(t, err, "requests.timeLimit must be more than 0s")
	}

	_, err := config.Parse([]byte(valid + "requests:\n  maxConsecutiveFailures: 0\n"))
	require.ErrorContains(t, err, "requests.maxConsecutiveFailures must be at least 1")

	for _, limit := range []string{"soon", "30"} {
		_, err = config.Parse([]byte(valid + "requests:\n  timeLimit: " + limit + "\n"))
		require.ErrorContains(t, err, "timeLimit")
	}
}

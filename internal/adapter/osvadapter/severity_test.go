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

package osvadapter

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

func TestCVSSScoringMatchesTheSpecification(t *testing.T) {
	for _, tc := range []struct {
		vector string
		want   regtypes.Severity
		why    string
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", regtypes.SeverityCritical, "9.8"},
		{
			"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", regtypes.SeverityCritical,
			"10.0: the scope multiplier is what takes it there",
		},
		{
			"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", regtypes.SeverityMedium,
			"6.4 under changed scope, where the privileges table differs",
		},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", regtypes.SeverityMedium, "5.4"},
		{"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", regtypes.SeverityLow, "1.8"},
		{
			"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", regtypes.SeverityLow,
			"no impact at all scores zero",
		},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", regtypes.SeverityHigh, "7.5"},
		// The other two band edges. Only 9.0 was pinned, so moving high to
		// 7.5 or medium to 4.5 changed nothing any test could see - and a
		// score landing exactly on a boundary is the one place a consumer
		// most needs the answer to be the published one.
		{
			"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:L", regtypes.SeverityHigh,
			"exactly 7.0, the low edge of high",
		},
		{
			"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:N/A:N", regtypes.SeverityMedium,
			"exactly 4.0, the low edge of medium",
		},

		// The three below sit on a band edge and each isolates one rule.
		// Every one of them was scored a whole band low before, and no
		// vector in the captured set is close enough to notice.
		{
			"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N", regtypes.SeverityCritical,
			"9.3 with the scope multiplier, 8.7 without it",
		},
		{
			"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:L", regtypes.SeverityCritical,
			"9.1 with the changed-scope privileges table, 8.8 with the unchanged one",
		},
		{
			"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:L", regtypes.SeverityCritical,
			"9.0 rounding up as CVSS requires, 8.9 rounding to nearest",
		},
	} {
		t.Run(tc.why, func(t *testing.T) {
			got, ok := severityOfVector("CVSS_V3", tc.vector)
			require.True(t, ok)
			require.Equal(t, tc.want, got)
		})
	}

	_, ok := severityOfVector("CVSS_V4",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
	require.False(t, ok,
		"v4's base score is a lookup table, not a formula; inventing one is worse "+
			"than admitting we have none")

	_, ok = severityOfVector("CVSS_V3", "nonsense")
	require.False(t, ok)
}

// Every word a database publishes, including the one spelled two ways.
func TestEveryPublishedSeverityWordIsRead(t *testing.T) {
	for word, want := range map[string]regtypes.Severity{
		"CRITICAL": regtypes.SeverityCritical,
		"HIGH":     regtypes.SeverityHigh,
		"MODERATE": regtypes.SeverityMedium,
		"MEDIUM":   regtypes.SeverityMedium,
		"LOW":      regtypes.SeverityLow,
		"":         "",
		"unusual":  "",
	} {
		require.Equal(t, want, severityOfWord(word), "word %q", word)
	}
}

// Every record marked severitySource "cvss" in the expectations also carries
// a GHSA alias publishing the same word. So the alias fallback reproduced the
// expected answer on its own, and gutting the CVSS parser left both
// integration tests green - including the one that counts sources, because
// counting a source is not checking which one answered.
//
// Cut the aliases and the database_specific word out of those records and the
// vector is the only thing left that can answer.
func TestACVSSAnsweredRecordNeedsNoAlias(t *testing.T) {
	rawIn, err := os.ReadFile("../../../testdata/osv-records.json")
	require.NoError(t, err)

	var in struct {
		Records map[string]json.RawMessage `json:"records"`
	}

	require.NoError(t, json.Unmarshal(rawIn, &in))

	rawWant, err := os.ReadFile("../../../testdata/osv-expected.json")
	require.NoError(t, err)

	var want struct {
		Parse map[string]struct {
			Severity       string `json:"severity"`
			SeveritySource string `json:"severitySource"`
		} `json:"parse"`
	}

	require.NoError(t, json.Unmarshal(rawWant, &want))

	checked := 0

	for id, p := range want.Parse {
		if p.SeveritySource != "cvss" {
			continue
		}

		var doc map[string]any
		require.NoError(t, json.Unmarshal(in.Records[id], &doc))

		delete(doc, "aliases")
		delete(doc, "database_specific")

		stripped, err := json.Marshal(doc)
		require.NoError(t, err)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(stripped)
		}))

		rec, err := New(nil, srv.URL).Record(t.Context(), id)
		srv.Close()
		require.NoError(t, err)

		require.Equal(t, p.Severity, string(rec.Severity),
			"%s has no alias and no database_specific word left, so its CVSS "+
				"vector is the only thing that can answer", id)

		checked++
	}

	require.Positive(t, checked, "the fixture must contain CVSS-answered records")
}

func TestNoImpactIsLowWhateverTheArithmeticSays(t *testing.T) {
	// All-none impact under changed scope rounds to 4.0, which is medium.
	// CVSS defines a zero-impact vector as 0.0, and the guard is what says
	// so; without it a vector that affects nothing reads as medium.
	got, ok := severityOfVector("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N")
	require.True(t, ok)
	require.Equal(t, regtypes.SeverityLow, got)
}

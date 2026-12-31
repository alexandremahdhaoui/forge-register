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

package osvadapter_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/alexandremahdhaoui/forge-register/internal/adapter/osvadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

func TestAnAliasThatNobodyCouldReadGetsALineAndAnAliasThatDoesNotExistGetsNone(t *testing.T) {
	const record = `{"id":"GO-1","aliases":["CVE-1"],"affected":[{"package":{"name":"example.com/p","ecosystem":"Go"},"versions":["1.0.0"]}]}`

	for status, wanted := range map[int]int{http.StatusServiceUnavailable: 1, http.StatusNotFound: 0} {
		mux := http.NewServeMux()
		mux.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"GO-1"}]},{"vulns":[{"id":"GO-1"}]}]}`)
		})
		mux.HandleFunc("/v1/vulns/GO-1", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, record)
		})
		mux.HandleFunc("/v1/vulns/CVE-1", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
		})

		feed := httptest.NewServer(mux)
		t.Cleanup(feed.Close)

		var warnings []string

		q := osvadapter.New(feed.Client(), feed.URL, osvadapter.WithWarner(func(format string, args ...any) {
			warnings = append(warnings, fmtWarn(format, args...))
		}))

		answers, _, err := q.Vulns(t.Context(), "go", "example.com/p", []string{"v1.0.0"})
		require.NoError(t, err)
		require.Len(t, answers["v1.0.0"].Vulns, 1)
		require.Empty(t, answers["v1.0.0"].Vulns[0].Severity)
		require.Len(t, warnings, wanted, "status %d", status)

		if wanted == 1 {
			require.Contains(t, warnings[0], "nobody read the severity of the alias CVE-1")
			require.Contains(t, warnings[0], "503")
		}
	}
}

func TestOnlyARequestThatTheFeedAlwaysRefusesIsRefused(t *testing.T) {
	for status, refused := range map[int]bool{
		http.StatusBadRequest:          true,
		http.StatusTooManyRequests:     false,
		http.StatusInternalServerError: false,
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))

		answers, _, err := osvadapter.New(nil, server.URL, osvadapter.WithWarner(func(string, ...any) {})).
			Vulns(t.Context(), "rust", "x", []string{"1.0.0"})
		require.NoError(t, err)
		require.Equal(t, regtypes.OutcomeUnreachable, answers["1.0.0"].Outcome)
		require.Equal(t, refused, answers["1.0.0"].Refused, "status %d", status)

		server.Close()
	}
}

//go:build e2e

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

package e2e_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestASilentFeedEndsTheEvaluationAndEveryVersionStaysUnmeasured(t *testing.T) {
	var asked atomic.Int32

	silent := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		asked.Add(1)

		_, _ = io.Copy(io.Discard, r.Body)

		<-r.Context().Done()
	}))
	t.Cleanup(silent.Close)

	register := newInstance(t, silent.URL)

	settings, err := os.ReadFile(register.config)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(register.config,
		append(settings, []byte("requests:\n  timeLimit: 200ms\n  maxConsecutiveFailures: 2\n")...), 0o600))

	for _, name := range []string{"one", "two", "three", "four"} {
		out, err := register.forgeRegister(t, "publish", "--provenance", "abc", "internal:example.com/"+name, "v1.0.0")
		require.NoError(t, err, out)
	}

	out, err := register.forgeRegister(t, "evaluate")
	require.NoError(t, err, out)
	require.Equal(t, 4, strings.Count(out, "\nunmeasured "), out)
	require.Equal(t, 2, strings.Count(lines(out, "unmeasured "), "no complete answer within 200ms"), out)
	require.Equal(t, 2, strings.Count(lines(out, "unmeasured "), "gave no answer 2 times in a row"), out)
	require.EqualValues(t, 2, asked.Load())
}

func lines(text, start string) string {
	var kept []string

	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, start) {
			kept = append(kept, line)
		}
	}

	return strings.Join(kept, "\n")
}

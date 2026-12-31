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
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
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

	registry := &upstream{}
	registry.release("1.0.0", "2026-01-01T00:00:00Z")

	register := newInstance(t, registry.serve(t))

	settings, err := os.ReadFile(register.config)
	require.NoError(t, err)

	crates, afterwards, found := strings.Cut(string(settings), "osv:\n  base: ")
	require.True(t, found)

	_, params, found := strings.Cut(afterwards, "\n")
	require.True(t, found)

	require.NoError(t, os.WriteFile(register.config, []byte(crates+"osv:\n  base: "+silent.URL+"\n"+params+
		"requests:\n  timeLimit: 200ms\n  maxConsecutiveFailures: 2\n"), 0o600))

	for _, name := range []string{"one", "two", "three", "four"} {
		out, err := register.forgeRegister(t, "publish", "--provenance", "abc", "rust:example-"+name, "1.0.0")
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

func TestASilentFeedRefusesARequestedVersionAndNeverStopsAPublishedOne(t *testing.T) {
	up := &upstream{
		vulns: map[string][]string{}, severity: map[string]string{},
		pkg: "example-crate", ecosystem: "crates.io",
	}
	up.release("1.0.0", "2026-01-01T00:00:00Z")

	healthy, err := url.Parse(up.serve(t))
	require.NoError(t, err)

	var silent atomic.Bool

	silent.Store(true)

	forward := httputil.NewSingleHostReverseProxy(healthy)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if silent.Load() && strings.HasPrefix(r.URL.Path, "/v1/") {
			_, _ = io.Copy(io.Discard, r.Body)

			<-r.Context().Done()

			return
		}

		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(feed.Close)

	register := newInstance(t, feed.URL)

	settings, err := os.ReadFile(register.config)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(register.config, append(settings, []byte("requests:\n  timeLimit: 1s\n")...), 0o600))

	out, err := register.forgeRegister(t, "add", "--reason", "needed", "rust:example-crate")
	require.NoError(t, err, out)

	out, err = register.forgeRegister(t, "process")
	require.Error(t, err, out)
	require.Contains(t, out, "nobody could check the known security problems of rust:example-crate")
	require.Contains(t, out, feed.URL)
	require.Contains(t, out, "no complete answer within 1s")
	require.Contains(t, out, "Run the same command again")
	require.NoDirExists(t, filepath.Join(register.dir, "index"))

	out, err = register.forgeRegister(t, "publish", "--provenance", "abc", "internal:example.com/own", "v1.0.0")
	require.NoError(t, err, out)

	out, err = register.forgeRegister(t, "evaluate")
	require.NoError(t, err, out)
	require.Contains(t, out, "internal packages that no public database was asked about: 1\n")

	silent.Store(false)

	out, err = register.forgeRegister(t, "process")
	require.NoError(t, err, out)
	require.FileExists(t, filepath.Join(register.dir, "index", "rust", "example-crate", "1.json"))

	versionOf := func(ecosystem, name string) string {
		t.Helper()

		raw, err := os.ReadFile(filepath.Join(register.dir, "index", ecosystem, name, "1.json"))
		require.NoError(t, err)

		return string(raw)
	}

	up.release("1.1.0", "2026-02-01T00:00:00Z")
	silent.Store(true)

	out, err = register.forgeRegister(t, "publish", "--provenance", "def", "internal:example.com/own", "v1.1.0")
	require.NoError(t, err, out)

	out, err = register.forgeRegister(t, "apply")
	require.NoError(t, err, out)
	require.Contains(t, lines(out, "unmeasured "), "The package stays at 1.0.0, and the next run asks again")
	require.Contains(t, versionOf("rust", "example-crate"), `"current":"1.0.0"`)
	require.Contains(t, versionOf("internal", "example.com/own"), `"current":"v1.1.0"`)

	silent.Store(false)

	out, err = register.forgeRegister(t, "evaluate")
	require.NoError(t, err, out)
	require.Contains(t, versionOf("rust", "example-crate"), `"current":"1.1.0"`)
}

func TestARequestForAnUnknownPackageNeverStopsTheWorkForAllOthers(t *testing.T) {
	up := &upstream{
		vulns: map[string][]string{}, severity: map[string]string{},
		pkg: "example-crate", ecosystem: "crates.io",
	}
	up.release("1.0.0", "2026-01-01T00:00:00Z")

	known, err := url.Parse(up.serve(t))
	require.NoError(t, err)

	forward := httputil.NewSingleHostReverseProxy(known)
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/a-typing-mistake") {
			http.NotFound(w, r)

			return
		}

		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(registry.Close)

	register := newInstance(t, registry.URL)

	for _, name := range []string{"a-typing-mistake", "example-crate"} {
		out, err := register.forgeRegister(t, "add", "--reason", "needed", "rust:"+name)
		require.NoError(t, err, out)
	}

	out, err := register.forgeRegister(t, "apply")
	require.Error(t, err, out)
	require.FileExists(t, filepath.Join(register.dir, "index", "rust", "example-crate", "1.json"))
	require.Contains(t, out, "\nevaluate: 1 verdicts", "apply evaluates although one request stays open")

	_, advice, found := strings.Cut(out, "so remove the file ")
	require.True(t, found, out)

	file := filepath.Join(register.dir, strings.TrimSpace(advice))
	require.FileExists(t, file, "the advice names the file of the request")
	run(t, register.dir, "git", "rm", "-q", strings.TrimSpace(advice))
	run(t, register.dir, "git", "commit", "-q", "-m", "remove the request")

	out, err = register.forgeRegister(t, "apply")
	require.NoError(t, err, out)
}

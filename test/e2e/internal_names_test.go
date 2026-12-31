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
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func recordingServer(t *testing.T) (string, func() string) {
	t.Helper()

	up := &upstream{
		vulns: map[string][]string{}, severity: map[string]string{},
		pkg: "example-crate", ecosystem: "crates.io",
	}
	up.release("1.0.0", "2026-01-01T00:00:00Z")

	public, err := url.Parse(up.serve(t))
	require.NoError(t, err)

	var (
		mu   sync.Mutex
		read strings.Builder
	)

	forward := httputil.NewSingleHostReverseProxy(public)
	recorder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))

		mu.Lock()
		read.WriteString(r.URL.String() + " " + string(body) + "\n")
		mu.Unlock()

		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(recorder.Close)

	return recorder.URL, func() string {
		mu.Lock()
		defer mu.Unlock()

		return read.String()
	}
}

func TestAPublicLanguageNeverTakesTheNameOfAnInternalPackage(t *testing.T) {
	server, sent := recordingServer(t)
	register := newInstance(t, server)

	out, err := register.forgeRegister(t, "publish", "--provenance", "abc", "internal:own-requested", "v1.0.0")
	require.NoError(t, err, out)

	for _, name := range []string{"own-requested", "own-requested/part"} {
		out, err = register.forgeRegister(t, "add", "--reason", "needed", "rust:"+name)
		require.NoError(t, err, out)

		out, err = register.forgeRegister(t, "process")
		require.Error(t, err, out)
		require.Contains(t, out, "the index holds this name as an internal package")
		require.Contains(t, out, "emove the file request/rust/"+name+"/")
		require.Empty(t, sent())
		require.NoDirExists(t, filepath.Join(register.dir, "index", "rust"))

		run(t, register.dir, "git", "rm", "-q", "-r", "request")
		run(t, register.dir, "git", "commit", "-q", "-m", "remove the request")
	}

	for _, ecosystem := range []string{"rust", "internal"} {
		out, err = register.forgeRegister(t, "publish", "--provenance", "abc", ecosystem+":own-present", "v1.0.0")
		require.NoError(t, err, out)
	}

	for _, verb := range []string{"evaluate", "apply"} {
		out, err = register.forgeRegister(t, verb)
		require.Error(t, err, out)
		require.Contains(t, out, "the index holds this name as an internal package")
		require.Contains(t, out, "Remove the file index/rust/own-present/1.json")
		require.FileExists(t, filepath.Join(register.dir, "index", "rust", "own-present", "1.json"))
		require.Empty(t, sent())
	}

	run(t, register.dir, "git", "rm", "-q", "index/rust/own-present/1.json")
	run(t, register.dir, "git", "commit", "-q", "-m", "remove the public entry")

	out, err = register.forgeRegister(t, "apply")
	require.NoError(t, err, out)
	require.Empty(t, sent())
}

func TestNoPublicServerEverReadsTheNameOfAnInternalPackage(t *testing.T) {
	server, sent := recordingServer(t)
	register := newInstance(t, server)

	for _, name := range []string{"own-one", "own-two"} {
		out, err := register.forgeRegister(t, "publish", "--provenance", "abc", "internal:example.com/"+name, "v1.0.0")
		require.NoError(t, err, out)
	}

	out, err := register.forgeRegister(t, "add", "--reason", "needed", "rust:example-crate")
	require.NoError(t, err, out)

	for _, verb := range []string{"process", "status", "evaluate", "apply"} {
		out, err = register.forgeRegister(t, verb)
		require.NoError(t, err, out)
	}

	require.Contains(t, sent(), "example-crate", "public packages are still asked about")
	require.NotContains(t, sent(), "example.com/own")

	require.Equal(t, 1, strings.Count(out, "internal packages that no public database was asked about: 2\n"), out)
	require.NotContains(t, out, "unmeasured internal:")

	raw, err := os.ReadFile(filepath.Join(register.dir, "index", "internal", "example.com", "own-one", "1.json"))
	require.NoError(t, err)
	require.Contains(t, string(raw), `"current":"v1.0.0"`)
	require.Contains(t, string(raw), `"outcome":"not-found"`)

	out, err = register.forgeRegister(t, "add", "--reason", "needed", "internal:example.com/own-three")
	require.NoError(t, err, out)

	out, err = register.forgeRegister(t, "process")
	require.Error(t, err, out)

	require.NotContains(t, sent(), "example.com/own")
}

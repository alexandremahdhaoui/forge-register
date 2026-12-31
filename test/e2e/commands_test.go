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
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	worked       = 0
	failed       = 1
	wrongCommand = 2
)

var secondsOfAKey = regexp.MustCompile(`/\d{10}`)

type outcome struct {
	stdout string
	stderr string
	code   int
}

func (i instance) play(t *testing.T, args ...string) outcome {
	t.Helper()

	var stdout, stderr bytes.Buffer

	command := exec.Command("forge-register", args...)
	command.Dir, command.Stdout, command.Stderr = i.dir, &stdout, &stderr
	command.Env = append(os.Environ(), "GITHUB_TOKEN=")

	if err := command.Run(); err != nil {
		require.ErrorAs(t, err, new(*exec.ExitError))
	}

	return outcome{
		stdout: secondsOfAKey.ReplaceAllString(stdout.String(), "/SECONDS"),
		stderr: stderr.String(),
		code:   command.ProcessState.ExitCode(),
	}
}

func (i instance) prints(t *testing.T, want string, args ...string) {
	t.Helper()

	got := i.play(t, args...)
	require.Equal(t, worked, got.code, got.stderr)
	require.Equal(t, want, got.stdout)
}

func instanceWithOneCrate(t *testing.T) instance {
	t.Helper()

	up := &upstream{
		vulns: map[string][]string{}, severity: map[string]string{},
		pkg: "example-crate", ecosystem: "crates.io",
	}
	up.release("1.0.0", "2026-01-01T00:00:00Z")

	return newInstance(t, up.serve(t))
}

func TestEachCommandPrintsItsWholeAnswer(t *testing.T) {
	reg := instanceWithOneCrate(t)

	reg.prints(t, "register e2e-register\n"+
		"  state "+stateEngine+"\n"+
		"  quarantine 0d, floor critical, deprecate 30d, stale 180d, grace 30d, tracks<=2\n", "validate")
	reg.prints(t, "0 tracks, 0 pending requests\n", "status")
	reg.prints(t, "process: 0 verdicts, 0 adopted, 0 aborted, 0 unmeasured\n", "process")
	reg.prints(t, "evaluate: 0 verdicts, 0 adopted, 0 aborted, 0 unmeasured\n", "evaluate")

	reg.prints(t, "filed rust/example-crate/SECONDS-admission. the pipeline answers it on its next run.\n",
		"add", "--reason", "the workspace needs it", "--requester", "a team", "rust:example-crate")
	reg.prints(t, "pending rust/example-crate/SECONDS-admission: admission rust:example-crate \n"+
		"0 tracks, 1 pending requests\n", "status")
	reg.prints(t, "adopted rust/example-crate/SECONDS-admission: admitted 1.0.0 ((0,0,0,0))\n"+
		"process: 1 verdicts, 1 adopted, 0 aborted, 0 unmeasured\n", "process")

	evaluated := "up-to-date rust/example-crate/1/SECONDS: 1.0.0 is the newest release in track 1\n" +
		"unmeasured rust:example-crate 1.0.0 not-found: the feed carries no record for example-crate in crates.io, so nothing was measured\n" +
		"evaluate: 1 verdicts, 0 adopted, 0 aborted, 1 unmeasured\n"

	reg.prints(t, evaluated, "evaluate")
	reg.prints(t, "process: 0 verdicts, 0 adopted, 0 aborted, 0 unmeasured\n"+evaluated, "apply")
	reg.prints(t, "rust:example-crate track 1 at 1.0.0  QUIET since 2026-01-01 (no successor; stays current)\n"+
		"1 tracks, 0 pending requests\n", "status")
}

func TestStatusNamesAnInternalPackageWhoseRepositoryHasMoved(t *testing.T) {
	reg := instanceWithOneCrate(t)
	source := t.TempDir()

	run(t, source, "git", "init", "-q")
	run(t, source, "git", "-c", "user.name=e2e", "-c", "user.email=e2e@example.invalid", "commit", "-q", "--allow-empty", "-m", "first")

	head, err := exec.Command("git", "-C", source, "rev-parse", "HEAD").Output()
	require.NoError(t, err)

	newest := strings.TrimSpace(string(head))

	reg.prints(t, "adopted internal/example.com/moved/0/SECONDS: published by proof: revision r1\n",
		"publish", "--provenance", "r1", "--source", source, "internal:example.com/moved", "0.1.0-dev.gabcdef1")
	reg.prints(t, "adopted internal/example.com/same/0/SECONDS: published by proof: revision r1\n",
		"publish", "--provenance", "r1", "--source", source, "internal:example.com/same", "0.1.0-dev.g"+newest[:7])
	reg.prints(t, "up-to-date internal/example.com/same/0/SECONDS: track 0 is already at 0.1.0-dev.g"+newest[:7]+"\n",
		"publish", "--provenance", "r2", "internal:example.com/same", "0.0.9")
	reg.prints(t, "internal:example.com/moved track 0 at 0.1.0-dev.gabcdef1  STALE (pinned abcdef1, repo at "+newest[:12]+
		"; a green workspace pipeline republishes)\n"+
		"internal:example.com/same track 0 at 0.1.0-dev.g"+newest[:7]+"\n"+
		"2 tracks, 0 pending requests\n", "status")
}

func TestACommandWithAMistakeNamesTheMistakeAndChangesNothing(t *testing.T) {
	reg := instanceWithOneCrate(t)

	broken := filepath.Join(reg.dir, "broken.yaml")
	require.NoError(t, os.WriteFile(broken, []byte("name: broken\nstate:\n  engine: go://ci-state-git\nparams:\n  quarantineDays: -1\n"), 0o600))

	for name, test := range map[string]struct {
		args  []string
		names []string
		code  int
	}{
		"a missing file":               {args: []string{"validate", "--config", "other.yaml"}, names: []string{"other.yaml", "o such file or directory"}, code: failed},
		"several mistakes in the file": {args: []string{"validate", "--config", broken}, names: []string{"state.engine: the go:// scheme is removed; use forge://", "params.quarantineDays cannot be negative", "params.admissionMaxSeverity", "params.maxTracksPerPackage must be at least 1"}, code: failed},
		"no command":                   {names: []string{"add", "apply", "evaluate", "process", "publish", "status", "validate"}, code: wrongCommand},
		"an unknown command":           {args: []string{"remove"}, names: []string{`"remove"`}, code: wrongCommand},
		"an unknown flag":              {args: []string{"validate", "--colour"}, names: []string{"-colour"}, code: wrongCommand},
		"no package to add":            {args: []string{"add", "--reason", "x"}, names: []string{"package"}, code: wrongCommand},
		"no reason":                    {args: []string{"add", "rust:example-crate"}, names: []string{"--reason"}, code: wrongCommand},
		"an empty reason":              {args: []string{"add", "--reason", " ", "rust:example-crate"}, names: []string{"--reason"}, code: wrongCommand},
		"a package without ecosystem":  {args: []string{"add", "--reason", "x", "example-crate"}, names: []string{"<ecosystem>:<package>", `"example-crate"`}, code: wrongCommand},
		"a dispatch without a token":   {args: []string{"add", "--reason", "x", "--dispatch", "example/register", "rust:example-crate"}, names: []string{"example/register", "GITHUB_TOKEN"}, code: failed},
		"no version to publish":        {args: []string{"publish", "--provenance", "r1", "internal:example.com/own"}, names: []string{"version"}, code: wrongCommand},
		"no proof to publish":          {args: []string{"publish", "internal:example.com/own", "0.1.0"}, names: []string{"--provenance"}, code: wrongCommand},
	} {
		t.Run(name, func(t *testing.T) {
			got := reg.play(t, test.args...)

			require.Equal(t, test.code, got.code, got.stderr)
			require.Empty(t, got.stdout)

			for _, named := range test.names {
				require.Contains(t, got.stderr, named)
			}
		})
	}

	reg.prints(t, "0 tracks, 0 pending requests\n", "status")
}

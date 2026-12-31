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

package clidriver_test

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/alexandremahdhaoui/forge-register/internal/controller/catalogcontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/driver/clidriver"
	"github.com/alexandremahdhaoui/forge-register/internal/mocks/catalogcontrollermock"
	"github.com/alexandremahdhaoui/forge-register/internal/types/failuretypes"
	"github.com/alexandremahdhaoui/forge-register/internal/types/forgeregistertypes"
)

type harness struct {
	out     *bytes.Buffer
	catalog *catalogcontrollermock.MockController
	driver  *clidriver.Driver
}

type closedScreen struct{}

func (closedScreen) Write([]byte) (int, error) { return 0, os.ErrClosed }

func newHarness(t *testing.T) harness {
	t.Helper()

	out, catalog := &bytes.Buffer{}, catalogcontrollermock.NewMockController(t)

	return harness{out: out, catalog: catalog, driver: clidriver.New(clidriver.Deps{
		Out: out, ReadFile: readThePath, Catalog: catalog,
	})}
}

func readThePath(path string) ([]byte, error) { return []byte("content of " + path), nil }

func documentAt(path string) forgeregistertypes.Document {
	return forgeregistertypes.Document{Path: path, Content: []byte("content of " + path)}
}

func TestEachFlagAndEachWordReachesItsCommand(t *testing.T) {
	h := newHarness(t)

	h.catalog.EXPECT().Add(mock.Anything, forgeregistertypes.NewRequest{
		Config: documentAt("own.yaml"), Dispatch: "org/register", Package: "rust:example-crate",
		Reason: "needed", Requester: "a team", Track: "1", Version: "1.0.0",
	}).Return(forgeregistertypes.Line{Text: "filed"}, nil).Once()
	require.NoError(t, h.driver.Run(t.Context(), []string{
		"add", "--config", "own.yaml", "--dispatch", "org/register", "--reason", "needed",
		"--requester", "a team", "--track", "1", "--version", "1.0.0", "rust:example-crate",
	}))

	h.catalog.EXPECT().Publish(mock.Anything, forgeregistertypes.Publication{
		Config: documentAt("forge-register.yaml"), Package: "internal:example.com/spec",
		Provenance: "r1", Source: "git@example.com:o/spec.git", Version: "0.3.0",
	}).Return(forgeregistertypes.Line{Text: "published"}, nil).Once()
	require.NoError(t, h.driver.Run(t.Context(), []string{
		"publish", "--provenance", "r1", "--source", "git@example.com:o/spec.git", "internal:example.com/spec", "0.3.0",
	}))

	h.catalog.EXPECT().Validate(mock.Anything, forgeregistertypes.Call{Config: documentAt("forge-register.yaml")}).
		Return([]forgeregistertypes.Line{{Text: "first"}, {Text: "second"}}, nil).Once()
	require.NoError(t, h.driver.Run(t.Context(), []string{"validate"}))

	require.Equal(t, "filed\npublished\nfirst\nsecond\n", h.out.String())
}

func TestAReportIsPrintedBeforeItsFailures(t *testing.T) {
	call := forgeregistertypes.Call{Config: documentAt("forge-register.yaml")}
	report := func(_ context.Context, _ forgeregistertypes.Call, failures *failuretypes.Failures) ([]forgeregistertypes.Line, error) {
		failures.FailAfter("one request is open")
		failures.FailAfter("another request is open")

		return []forgeregistertypes.Line{{Text: "the report"}}, nil
	}

	for verb, expect := range map[string]func(harness){
		"apply": func(h harness) {
			h.catalog.EXPECT().Apply(mock.Anything, call, mock.Anything).RunAndReturn(report).Once()
		},
		"evaluate": func(h harness) {
			h.catalog.EXPECT().Evaluate(mock.Anything, call, mock.Anything).RunAndReturn(report).Once()
		},
		"process": func(h harness) {
			h.catalog.EXPECT().Process(mock.Anything, call, mock.Anything).RunAndReturn(report).Once()
		},
		"status": func(h harness) {
			h.catalog.EXPECT().Status(mock.Anything, call, mock.Anything).RunAndReturn(report).Once()
		},
	} {
		t.Run(verb, func(t *testing.T) {
			h := newHarness(t)
			expect(h)

			err := h.driver.Run(t.Context(), []string{verb})
			require.EqualError(t, err, "one request is open\nanother request is open")
			require.Equal(t, "the report\n", h.out.String())
		})
	}
}

func TestARefusedCommandPrintsNothing(t *testing.T) {
	h := newHarness(t)

	h.catalog.EXPECT().Evaluate(mock.Anything, mock.Anything, mock.Anything).Return(nil, os.ErrPermission).Once()
	require.ErrorIs(t, h.driver.Run(t.Context(), []string{"evaluate"}), os.ErrPermission)

	h.catalog.EXPECT().Add(mock.Anything, mock.Anything).Return(forgeregistertypes.Line{}, os.ErrPermission).Once()
	require.ErrorIs(t, h.driver.Run(t.Context(), []string{"add", "rust:example-crate"}), os.ErrPermission)

	require.Empty(t, h.out.String())
}

func TestAClosedScreenIsAnError(t *testing.T) {
	h := newHarness(t)
	h.catalog.EXPECT().Validate(mock.Anything, mock.Anything).Return([]forgeregistertypes.Line{{Text: "one"}}, nil).Once()

	driver := clidriver.New(clidriver.Deps{Out: closedScreen{}, ReadFile: readThePath, Catalog: h.catalog})
	require.ErrorIs(t, driver.Run(t.Context(), []string{"validate"}), os.ErrClosed)
}

func TestAnUnreadableConfigIsAnError(t *testing.T) {
	driver := clidriver.New(clidriver.Deps{ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist }})

	err := driver.Run(t.Context(), []string{"validate", "--config", "other.yaml"})
	require.ErrorIs(t, err, os.ErrNotExist)
	require.ErrorContains(t, err, "reading other.yaml")
}

func TestAWrongCommandLineIsRefusedBeforeAnyCommandRuns(t *testing.T) {
	const flagsComeFirst = "Every flag comes before the positional arguments"

	for name, test := range map[string]struct {
		args []string
		want string
		hint string
	}{
		"no verb":                {want: "a verb is required"},
		"an unknown verb":        {args: []string{"frobnicate"}, want: `unknown verb "frobnicate"`},
		"an unknown flag":        {args: []string{"add", "--colour"}, want: "-colour"},
		"no package to add":      {args: []string{"add"}, want: "add needs <ecosystem>:<package>"},
		"no version to publish":  {args: []string{"publish", "internal:example.com/x"}, want: "publish needs <ecosystem>:<package> <version>"},
		"a late flag of add":     {args: []string{"add", "go:example.com/x", "--reason", "because"}, want: "add needs", hint: `"--reason"`},
		"a late flag of publish": {args: []string{"publish", "internal:example.com/x", "v1.0.0", "--provenance", "abc"}, want: "publish needs", hint: `"--provenance"`},
	} {
		t.Run(name, func(t *testing.T) {
			err := newHarness(t).driver.Run(t.Context(), test.args)
			require.ErrorIs(t, err, catalogcontroller.ErrUsage)
			require.ErrorContains(t, err, test.want)

			if test.hint == "" {
				require.NotContains(t, err.Error(), flagsComeFirst)

				return
			}

			require.ErrorContains(t, err, flagsComeFirst)
			require.ErrorContains(t, err, test.hint)
		})
	}

	require.NotEmpty(t, clidriver.Usage())
}

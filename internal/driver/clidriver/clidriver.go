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

package clidriver

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/alexandremahdhaoui/forge-register/internal/controller/catalogcontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/types/failuretypes"
	"github.com/alexandremahdhaoui/forge-register/internal/types/forgeregistertypes"
	"github.com/alexandremahdhaoui/forge-register/pkg/config"
)

type Deps struct {
	Out      io.Writer
	ReadFile func(string) ([]byte, error)
	Catalog  catalogcontroller.Controller
}

type Driver struct {
	deps Deps
}

func New(deps Deps) *Driver {
	return &Driver{deps: deps}
}

func Usage() string {
	return strings.TrimSpace(`
forge-register keeps the catalog of adoptable package versions.

  forge-register validate  [--config forge-register.yaml]
  forge-register status    [--config ...]
  forge-register add       [--config ...] --reason "..." [--version v] [--track t] [--requester who] [--dispatch owner/repo] <ecosystem>:<package>
  forge-register apply     [--config ...]   answer requests, then evaluate every track
  forge-register process   [--config ...]   answer pending requests only
  forge-register evaluate  [--config ...]   evaluate every track only
  forge-register publish   [--config ...] --provenance <revision> [--source url] <ecosystem>:<package> <version>

Every flag comes before the positional arguments. Parsing stops at the first
one that is not a flag, so a --reason after the package is not read and the
failure reads "add needs <ecosystem>:<package>" about a package you did
supply.

The CLI files requests and reads state. The index is written only by the
pipeline verbs, which is what the register's pipeline runs.`)
}

func (d *Driver) Run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: a verb is required", catalogcontroller.ErrUsage)
	}

	verb := args[0]

	flags := flag.NewFlagSet(verb, flag.ContinueOnError)
	flags.SetOutput(io.Discard)

	configPath := flags.String("config", config.DefaultPath, "the register config file")
	version := flags.String("version", "", "an exact version")
	track := flags.String("track", "", "a track prefix")
	reason := flags.String("reason", "", "why - mandatory on requests")
	requester := flags.String("requester", "", "who files the request")
	provenance := flags.String("provenance", "", "the revision that proved an internal package")
	dispatch := flags.String("dispatch", "", "owner/name of a register repo to file into remotely, via repository_dispatch (needs GITHUB_TOKEN)")
	source := flags.String("source", "", "where an internal package comes from")

	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w: %s", catalogcontroller.ErrUsage, err)
	}

	raw, err := d.deps.ReadFile(*configPath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", *configPath, err)
	}

	document := forgeregistertypes.Document{Path: *configPath, Content: raw}
	catalog, words := d.deps.Catalog, flags.Args()

	switch verb {
	case "validate":
		return d.printLines(catalog.Validate(ctx, forgeregistertypes.Call{Config: document}))
	case "status":
		return d.printBeforeFailures(ctx, document, catalog.Status)
	case "apply":
		return d.printBeforeFailures(ctx, document, catalog.Apply)
	case "process":
		return d.printBeforeFailures(ctx, document, catalog.Process)
	case "evaluate":
		return d.printBeforeFailures(ctx, document, catalog.Evaluate)
	case "add":
		if len(words) != 1 {
			return fmt.Errorf("%w: add needs <ecosystem>:<package>%s", catalogcontroller.ErrUsage, flagsFirstHint(words))
		}

		return d.printLine(catalog.Add(ctx, forgeregistertypes.NewRequest{
			Config: document, Dispatch: *dispatch, Package: words[0], Reason: *reason,
			Requester: *requester, Track: *track, Version: *version,
		}))
	case "publish":
		if len(words) != 2 {
			return fmt.Errorf("%w: publish needs <ecosystem>:<package> <version>%s", catalogcontroller.ErrUsage, flagsFirstHint(words))
		}

		return d.printLine(catalog.Publish(ctx, forgeregistertypes.Publication{
			Config: document, Package: words[0], Provenance: *provenance, Source: *source, Version: words[1],
		}))
	}

	return fmt.Errorf("%w: unknown verb %q", catalogcontroller.ErrUsage, verb)
}

func flagsFirstHint(args []string) string {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			return ". Every flag comes before the positional arguments, and " +
				strconv.Quote(arg) + " is after one, so nothing past it was read"
		}
	}

	return ""
}

type reportingCommand func(context.Context, forgeregistertypes.Call, *failuretypes.Failures) ([]forgeregistertypes.Line, error)

func (d *Driver) printBeforeFailures(ctx context.Context, document forgeregistertypes.Document, run reportingCommand) error {
	failures := &failuretypes.Failures{}

	lines, err := run(ctx, forgeregistertypes.Call{Config: document}, failures)
	if err := d.printLines(lines, err); err != nil {
		return err
	}

	if len(failures.Texts) > 0 {
		return errors.New(strings.Join(failures.Texts, "\n"))
	}

	return nil
}

func (d *Driver) printLine(line forgeregistertypes.Line, err error) error {
	return d.printLines([]forgeregistertypes.Line{line}, err)
}

func (d *Driver) printLines(lines []forgeregistertypes.Line, err error) error {
	if err != nil {
		return err
	}

	var printed strings.Builder

	for _, line := range lines {
		printed.WriteString(line.Text + "\n")
	}

	if _, err := io.WriteString(d.deps.Out, printed.String()); err != nil {
		return fmt.Errorf("writing the report: %w", err)
	}

	return nil
}

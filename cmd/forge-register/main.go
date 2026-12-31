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

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/alexandremahdhaoui/forge-register/internal/adapter/dispatchadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/adapter/engineadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/adapter/gitprobeadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/adapter/httpadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/adapter/osvadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/adapter/registryadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/adapter/storeadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/controller/catalogcontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/controller/discoverycontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/controller/findingscontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/controller/registercontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/driver/clidriver"
	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
	"github.com/alexandremahdhaoui/forge-register/pkg/config"
	"github.com/alexandremahdhaoui/forge/pkg/engineversion"
)

var version = "dev"

func main() {
	var client *http.Client

	catalog := catalogcontroller.New(catalogcontroller.Ports{
		Now: time.Now,
		Open: func(cfg config.Register) (*registercontroller.Controller, storeadapter.Store, error) {
			timeLimit, err := cfg.Requests.LongestTime()
			if err != nil {
				return nil, nil, err
			}

			client = httpadapter.NewClient(timeLimit, cfg.Requests.MaxConsecutiveFailures)

			return build(cfg, client)
		},
		Dispatch: func(ctx context.Context, repo string, request regtypes.Request) error {
			return dispatchadapter.New(client, "", os.Getenv("GITHUB_TOKEN")).File(ctx, repo, request)
		},
		RemoteHead: func(ctx context.Context, url string) (string, error) {
			return gitprobeadapter.New().RemoteHead(ctx, url)
		},
	})

	driver := clidriver.New(clidriver.Deps{Out: os.Stdout, ReadFile: os.ReadFile, Catalog: catalog})

	if err := driver.Run(context.Background(), os.Args[1:]); err != nil {
		if errors.Is(err, catalogcontroller.ErrUsage) {
			fmt.Fprintln(os.Stderr, err)
			fmt.Fprintln(os.Stderr, clidriver.Usage())
			os.Exit(2)
		}

		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func build(cfg config.Register, client *http.Client) (*registercontroller.Controller, storeadapter.Store, error) {
	caller := engineadapter.NewMCPCaller(engineversion.GetEffectiveVersion(version), os.Stderr)
	store := storeadapter.New(caller, cfg.State.Engine, cfg.State.Spec)

	registries := registryadapter.New(client, registryadapter.BaseURLs{
		GoProxy: cfg.Registries.GoProxy,
		Crates:  cfg.Registries.Crates,
		PyPI:    cfg.Registries.PyPI,
		NPM:     cfg.Registries.NPM,
	})
	findings := findingscontroller.New(osvadapter.New(client, cfg.OSV.Base), func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "WARN "+format+"\n", args...)
	})

	controller := registercontroller.New(
		store,
		discoverycontroller.New(registries, findings),
		regtypes.Params{
			QuarantineDays:       cfg.Params.QuarantineDays,
			AdmissionMaxSeverity: regtypes.Severity(cfg.Params.AdmissionMaxSeverity),
			DeprecateAfterDays:   cfg.Params.DeprecateAfterDays,
			StaleAfterDays:       cfg.Params.StaleAfterDays,
			DeprecatedGraceDays:  cfg.Params.DeprecatedGraceDays,
			MaxTracksPerPackage:  cfg.Params.MaxTracksPerPackage,
		},
	)

	return controller, store, nil
}

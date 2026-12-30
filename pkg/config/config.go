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

package config

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/alexandremahdhaoui/forge/pkg/documentcontroller"
)

const (
	DefaultPath = "forge-register.yaml"

	builtInTimeLimit              = "30s"
	builtInMaxConsecutiveFailures = 3
)

var (
	uriPattern = regexp.MustCompile(`^(forge|alias)://.+`)

	ErrInvalid = errors.New("invalid register config")
)

type Register struct {
	Name       string     `json:"name"`
	State      State      `json:"state"`
	Registries Registries `json:"registries,omitempty"`
	OSV        OSV        `json:"osv,omitempty"`
	Requests   Requests   `json:"requests,omitempty"`
	Params     Params     `json:"params"`
}

type State struct {
	Engine string         `json:"engine"`
	Spec   map[string]any `json:"spec,omitempty"`
}

type Registries struct {
	GoProxy string `json:"goProxy,omitempty"`
	Crates  string `json:"crates,omitempty"`
	PyPI    string `json:"pypi,omitempty"`
	NPM     string `json:"npm,omitempty"`
}

type OSV struct {
	Base string `json:"base,omitempty"`
}

type Requests struct {
	TimeLimit              string `json:"timeLimit"`
	MaxConsecutiveFailures int    `json:"maxConsecutiveFailures"`
}

func (r Requests) LongestTime() (time.Duration, error) {
	limit, err := time.ParseDuration(r.TimeLimit)
	if err != nil {
		return 0, fmt.Errorf("requests.timeLimit %q is no length of time such as 30s or 1m30s", r.TimeLimit)
	}

	if limit <= 0 {
		return 0, errors.New("requests.timeLimit must be more than 0s")
	}

	return limit, nil
}

type Params struct {
	QuarantineDays       int    `json:"quarantineDays"`
	AdmissionMaxSeverity string `json:"admissionMaxSeverity"`
	DeprecateAfterDays   int    `json:"deprecateAfterDays"`
	StaleAfterDays       int    `json:"staleAfterDays"`
	DeprecatedGraceDays  int    `json:"deprecatedGraceDays"`
	MaxTracksPerPackage  int    `json:"maxTracksPerPackage"`
}

func Parse(data []byte) (Register, error) {
	r := Register{Requests: Requests{
		TimeLimit:              builtInTimeLimit,
		MaxConsecutiveFailures: builtInMaxConsecutiveFailures,
	}}

	if err := documentcontroller.DecodeStrict(DefaultPath, string(data), &r); err != nil {
		return Register{}, fmt.Errorf("parsing register config: %w", err)
	}

	if err := r.Validate(); err != nil {
		return Register{}, err
	}

	return r, nil
}

func (r Register) Validate() error {
	var problems []string

	if strings.TrimSpace(r.Name) == "" {
		problems = append(problems, "name is required")
	}

	if strings.TrimSpace(r.State.Engine) == "" {
		problems = append(problems, "state.engine is required")
	} else if strings.HasPrefix(r.State.Engine, "go://") {
		problems = append(problems, "state.engine: the go:// scheme is removed; use forge://")
	} else if !uriPattern.MatchString(r.State.Engine) {
		problems = append(problems, fmt.Sprintf(
			"state.engine %q is not a forge:// or alias:// URI", r.State.Engine))
	}

	switch r.Params.AdmissionMaxSeverity {
	case "critical", "high", "medium", "low":
	default:
		problems = append(problems, fmt.Sprintf(
			"params.admissionMaxSeverity %q is not critical, high, medium or low",
			r.Params.AdmissionMaxSeverity))
	}

	for name, v := range map[string]int{
		"params.quarantineDays":      r.Params.QuarantineDays,
		"params.deprecateAfterDays":  r.Params.DeprecateAfterDays,
		"params.staleAfterDays":      r.Params.StaleAfterDays,
		"params.deprecatedGraceDays": r.Params.DeprecatedGraceDays,
	} {
		if v < 0 {
			problems = append(problems, name+" cannot be negative")
		}
	}

	if r.Params.MaxTracksPerPackage < 1 {
		problems = append(problems, "params.maxTracksPerPackage must be at least 1")
	}

	if _, err := r.Requests.LongestTime(); err != nil {
		problems = append(problems, err.Error())
	}

	if r.Requests.MaxConsecutiveFailures < 1 {
		problems = append(problems, "requests.maxConsecutiveFailures must be at least 1")
	}

	if len(problems) > 0 {
		return fmt.Errorf("%w:\n  %s", ErrInvalid, strings.Join(problems, "\n  "))
	}

	return nil
}

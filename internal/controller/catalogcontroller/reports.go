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

package catalogcontroller

import (
	"context"
	"errors"
	"time"

	"github.com/alexandremahdhaoui/forge-register/internal/controller/registercontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/types/failuretypes"
	"github.com/alexandremahdhaoui/forge-register/internal/types/forgeregistertypes"
)

type work func(ctx context.Context, now time.Time) (registercontroller.Report, error)

func (c *controller) Process(ctx context.Context, input forgeregistertypes.Call, failures *failuretypes.Failures) ([]forgeregistertypes.Line, error) {
	opened, err := c.open(input.Config)
	if err != nil {
		return nil, err
	}

	return opened.report(ctx, "process", opened.controller.Process, failures)
}

func (c *controller) Evaluate(ctx context.Context, input forgeregistertypes.Call, failures *failuretypes.Failures) ([]forgeregistertypes.Line, error) {
	opened, err := c.open(input.Config)
	if err != nil {
		return nil, err
	}

	return opened.report(ctx, "evaluate", opened.controller.Evaluate, failures)
}

func (c *controller) Apply(ctx context.Context, input forgeregistertypes.Call, failures *failuretypes.Failures) ([]forgeregistertypes.Line, error) {
	opened, err := c.open(input.Config)
	if err != nil {
		return nil, err
	}

	processed, err := opened.report(ctx, "process", opened.controller.Process, failures)
	if err != nil {
		return nil, err
	}

	evaluated, err := opened.report(ctx, "evaluate", opened.controller.Evaluate, failures)
	if err != nil {
		failures.FailAfter(err.Error())
	}

	return append(processed, evaluated...), nil
}

func (r register) report(ctx context.Context, name string, run work, failures *failuretypes.Failures) ([]forgeregistertypes.Line, error) {
	report, err := run(ctx, r.now)

	switch {
	case errors.Is(err, registercontroller.ErrRequestOpen):
		failures.FailAfter(err.Error())
	case err != nil:
		return nil, err
	}

	lines := []forgeregistertypes.Line{}

	for _, answer := range report.Verdicts {
		lines = append(lines, verdictLine(answer))
	}

	for _, failure := range report.Failed {
		lines = append(lines, linef("feed-failure %s", failure))
	}

	for _, unmeasured := range report.Unmeasured {
		lines = append(lines, linef("unmeasured %s", unmeasured))
	}

	if report.Internal > 0 {
		lines = append(lines, linef("internal packages that no public database was asked about: %d", report.Internal))
	}

	return append(lines, linef("%s: %d verdicts, %d adopted, %d aborted, %d unmeasured",
		name, len(report.Verdicts), report.Adopted, len(report.Failed), len(report.Unmeasured))), nil
}

func verdictLine(answer registercontroller.KeyedVerdict) forgeregistertypes.Line {
	return linef("%s %s: %s", answer.Verdict.Code, answer.Key, answer.Verdict.Message)
}

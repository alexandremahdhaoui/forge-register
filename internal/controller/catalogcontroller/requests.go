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
	"fmt"
	"strings"

	"github.com/alexandremahdhaoui/forge-register/internal/controller/registercontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/types/forgeregistertypes"
	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

func (c *controller) Add(ctx context.Context, input forgeregistertypes.NewRequest) (forgeregistertypes.Line, error) {
	opened, err := c.open(input.Config)
	if err != nil {
		return forgeregistertypes.Line{}, err
	}

	ecosystem, name, err := splitPackage("add", input.Package)
	if err != nil {
		return forgeregistertypes.Line{}, err
	}

	if strings.TrimSpace(input.Reason) == "" {
		return forgeregistertypes.Line{}, fmt.Errorf("%w: a request with no --reason is a config error, not a warning", ErrUsage)
	}

	request := regtypes.Request{
		Type: regtypes.RequestAdmission, Package: name, Ecosystem: ecosystem,
		Track: input.Track, Version: input.Version, Requester: input.Requester,
		Reason: input.Reason, CreatedAt: opened.now,
	}

	if input.Dispatch != "" {
		if err := c.ports.Dispatch(ctx, input.Dispatch, request); err != nil {
			return forgeregistertypes.Line{}, err
		}

		return linef("dispatched %s:%s to %s. its request workflow files it and the pipeline answers.",
			ecosystem, name, input.Dispatch), nil
	}

	key := registercontroller.RequestKey(request, opened.now)
	if err := opened.store.PutRequest(ctx, key, request); err != nil {
		return forgeregistertypes.Line{}, err
	}

	return linef("filed %s. the pipeline answers it on its next run.", key), nil
}

func (c *controller) Publish(ctx context.Context, input forgeregistertypes.Publication) (forgeregistertypes.Line, error) {
	opened, err := c.open(input.Config)
	if err != nil {
		return forgeregistertypes.Line{}, err
	}

	ecosystem, name, err := splitPackage("publish", input.Package)
	if err != nil {
		return forgeregistertypes.Line{}, err
	}

	if strings.TrimSpace(input.Provenance) == "" {
		return forgeregistertypes.Line{}, fmt.Errorf("%w: publish is the proof door; --provenance names the revision that proved it", ErrUsage)
	}

	answer, err := opened.controller.Publish(ctx, ecosystem, name, input.Version, input.Source, input.Provenance, opened.now)
	if err != nil {
		return forgeregistertypes.Line{}, err
	}

	return verdictLine(answer), nil
}

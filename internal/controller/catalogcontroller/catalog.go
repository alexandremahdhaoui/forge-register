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
	"fmt"
	"strings"
	"time"

	"github.com/alexandremahdhaoui/forge-register/internal/adapter/storeadapter"
	"github.com/alexandremahdhaoui/forge-register/internal/controller/registercontroller"
	"github.com/alexandremahdhaoui/forge-register/internal/types/failuretypes"
	"github.com/alexandremahdhaoui/forge-register/internal/types/forgeregistertypes"
	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
	"github.com/alexandremahdhaoui/forge-register/pkg/config"
)

var ErrUsage = errors.New("usage")

type Controller interface {
	Add(ctx context.Context, input forgeregistertypes.NewRequest) (forgeregistertypes.Line, error)
	Apply(ctx context.Context, input forgeregistertypes.Call, failures *failuretypes.Failures) ([]forgeregistertypes.Line, error)
	Evaluate(ctx context.Context, input forgeregistertypes.Call, failures *failuretypes.Failures) ([]forgeregistertypes.Line, error)
	Process(ctx context.Context, input forgeregistertypes.Call, failures *failuretypes.Failures) ([]forgeregistertypes.Line, error)
	Publish(ctx context.Context, input forgeregistertypes.Publication) (forgeregistertypes.Line, error)
	Status(ctx context.Context, input forgeregistertypes.Call, failures *failuretypes.Failures) ([]forgeregistertypes.Line, error)
	Validate(ctx context.Context, input forgeregistertypes.Call) ([]forgeregistertypes.Line, error)
}

type Ports struct {
	Now        func() time.Time
	Open       func(settings config.Register) (*registercontroller.Controller, storeadapter.Store, error)
	Dispatch   func(ctx context.Context, repository string, request regtypes.Request) error
	RemoteHead func(ctx context.Context, address string) (string, error)
}

type controller struct {
	ports Ports
}

type register struct {
	controller *registercontroller.Controller
	store      storeadapter.Store
	now        time.Time
}

func New(ports Ports) Controller { return &controller{ports: ports} }

func (c *controller) open(document forgeregistertypes.Document) (register, error) {
	settings, err := config.Parse(document.Content)
	if err != nil {
		return register{}, err
	}

	index, store, err := c.ports.Open(settings)
	if err != nil {
		return register{}, fmt.Errorf("wiring %s: %w", settings.Name, err)
	}

	return register{controller: index, store: store, now: c.ports.Now()}, nil
}

func splitPackage(command, given string) (ecosystem, name string, err error) {
	ecosystem, name, found := strings.Cut(given, ":")
	if !found {
		return "", "", fmt.Errorf("%w: %s needs <ecosystem>:<package>, got %q", ErrUsage, command, given)
	}

	return ecosystem, name, nil
}

func linef(format string, values ...any) forgeregistertypes.Line {
	return forgeregistertypes.Line{Text: fmt.Sprintf(format, values...)}
}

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

package feedtypes

import (
	"time"

	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

type Query struct {
	Ecosystem string
	Package   string
	Version   string
}

type Record struct {
	ID          string
	Severity    regtypes.Severity
	Withdrawn   bool
	Aliases     []string
	PublishedAt time.Time
	Affected    []Affected
}

type Affected struct {
	Name      string
	Ecosystem string
	Versions  []string
	Ranges    []Range
	Imports   []string
}

type Range struct {
	Type   string
	Events []Event
}

type Event struct {
	Introduced   string
	Fixed        string
	LastAffected string
	Limit        string
}

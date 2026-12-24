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

package policycontroller

import (
	"strings"

	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

var (
	CompareVersions = regtypes.CompareVersions
	InPrefix        = regtypes.InPrefix
	IsPrerelease    = regtypes.IsPrerelease
	MajorOf         = regtypes.MajorOf
)

func isPrerelease(version string) bool { return regtypes.IsPrerelease(version) }

func compareTotal(a, b string) int {
	if c := CompareVersions(a, b); c != 0 {
		return c
	}

	return strings.Compare(a, b)
}

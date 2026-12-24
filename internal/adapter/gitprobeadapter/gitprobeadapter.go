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

// Package gitprobeadapter asks a remote repository one question: where
// is HEAD. The status verb uses it to say when an internal track has
// fallen behind the repo it catalogs - staleness a consumer otherwise
// discovers only when a resolved tuple fails to build.
package gitprobeadapter

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// Prober answers a remote's HEAD sha.
type Prober struct{}

// New builds the prober.
func New() Prober {
	return Prober{}
}

// RemoteHead answers the full sha the remote's HEAD points at.
func (Prober) RemoteHead(ctx context.Context, url string) (string, error) {
	out, err := exec.CommandContext(ctx, "git", "ls-remote", url, "HEAD").Output()
	if err != nil {
		return "", fmt.Errorf("asking %s for HEAD: %w", url, err)
	}

	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return "", fmt.Errorf("asking %s for HEAD: empty answer", url)
	}

	return fields[0], nil
}

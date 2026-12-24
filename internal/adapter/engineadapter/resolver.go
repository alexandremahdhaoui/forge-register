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

package engineadapter

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	SchemeGo    = "forge://"
	SchemeAlias = "alias://"

	defaultModule = "github.com/alexandremahdhaoui/forge-register"
)

var (
	ErrScheme = errors.New("engine must start with forge:// or alias://")
	ErrAlias  = errors.New("alias:// must be resolved before calling an engine")
)

type Command struct {
	Path string
	Args []string
}

type Resolver struct {
	SourceDir string
	LookPath  func(string) (string, error)
}

func NewResolver(sourceDir string) *Resolver {
	return &Resolver{SourceDir: sourceDir, LookPath: exec.LookPath}
}

func (r *Resolver) Resolve(uri string) (Command, error) {
	switch {
	case strings.HasPrefix(uri, SchemeAlias):
		return Command{}, fmt.Errorf("resolving %q: %w", uri, ErrAlias)
	case !strings.HasPrefix(uri, SchemeGo):
		return Command{}, fmt.Errorf("resolving %q: %w", uri, ErrScheme)
	}

	ref := strings.TrimPrefix(uri, SchemeGo)
	if ref == "" {
		return Command{}, fmt.Errorf("resolving %q: %w", uri, ErrScheme)
	}

	module, version := splitVersion(ref)
	name := filepath.Base(module)

	if r.LookPath != nil {
		if path, err := r.LookPath(name); err == nil {
			return Command{Path: path}, nil
		}
	}

	if r.SourceDir != "" {
		local := filepath.Join(r.SourceDir, "cmd", name)
		if info, err := os.Stat(local); err == nil && info.IsDir() {
			return Command{Path: "go", Args: []string{"run", "./cmd/" + name}}, nil
		}
	}

	if !strings.Contains(module, "/") {
		module = defaultModule + "/cmd/" + module
	}

	if version == "" {
		version = "latest"
	}

	return Command{Path: "go", Args: []string{"run", module + "@" + version}}, nil
}

func splitVersion(ref string) (string, string) {
	at := strings.LastIndex(ref, "@")
	if at <= 0 {
		return ref, ""
	}

	return ref[:at], ref[at+1:]
}

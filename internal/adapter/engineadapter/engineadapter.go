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
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/alexandremahdhaoui/forge/pkg/enginestart"
	"github.com/alexandremahdhaoui/forge/pkg/mcputil"
)

type Caller interface {
	Call(ctx context.Context, uri, tool string, in, out any) error
}

type MCPCaller struct {
	Resolve func(uri, version string) (enginestart.Program, error)
	version string
	stderr  io.Writer
}

var _ Caller = (*MCPCaller)(nil)

func NewMCPCaller(version string, stderr io.Writer) *MCPCaller {
	if stderr == nil {
		stderr = io.Discard
	}

	return &MCPCaller{Resolve: enginestart.Resolve, version: version, stderr: stderr}
}

func (c *MCPCaller) Call(ctx context.Context, uri, tool string, in, out any) error {
	program, err := c.Resolve(uri, c.version)
	if err != nil {
		return err
	}

	cmd := exec.CommandContext(ctx, program.Path, append(program.Args, "--mcp")...)
	cmd.Env = os.Environ()
	cmd.Stderr = c.stderr

	client := mcp.NewClient(&mcp.Implementation{Name: "forge-ci", Version: c.version}, nil)

	session, err := client.Connect(ctx, mcputil.EngineCommand(cmd), nil)
	if err != nil {
		return fmt.Errorf("connecting to engine %s: %w", uri, err)
	}

	defer func() { _ = session.Close() }()

	args2, err := toArguments(in)
	if err != nil {
		return fmt.Errorf("encoding arguments for %s %s: %w", uri, tool, err)
	}

	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args2})
	if err != nil {
		return fmt.Errorf("calling %s on %s: %w", tool, uri, err)
	}

	if result.IsError {
		return fmt.Errorf("calling %s on %s: %s", tool, uri, firstText(result))
	}

	if out == nil {
		return nil
	}

	if result.StructuredContent == nil {
		return fmt.Errorf("calling %s on %s: engine returned no structured content", tool, uri)
	}

	raw, err := json.Marshal(result.StructuredContent)
	if err != nil {
		return fmt.Errorf("re-encoding result of %s on %s: %w", tool, uri, err)
	}

	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decoding result of %s on %s: %w", tool, uri, err)
	}

	return nil
}

func toArguments(in any) (map[string]any, error) {
	if in == nil {
		return map[string]any{}, nil
	}

	if m, ok := in.(map[string]any); ok {
		return m, nil
	}

	raw, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}

	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}

	return m, nil
}

func firstText(result *mcp.CallToolResult) string {
	for _, c := range result.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			return t.Text
		}
	}

	return "engine reported an error with no message"
}

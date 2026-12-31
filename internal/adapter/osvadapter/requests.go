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

package osvadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const longestRefusal = 4096

func (h *HTTP) getJSON(ctx context.Context, address, id string, answer any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return fmt.Errorf("building request for %s: %w", id, err)
	}

	return h.do(request, "reading vulnerability "+id, "reading vulnerability "+id+" from "+address, "decoding vulnerability "+id, answer)
}

func (h *HTTP) postJSON(ctx context.Context, address string, body, answer any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("encoding request for %s: %w", address, err)
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("building request for %s: %w", address, err)
	}

	request.Header.Set("Content-Type", "application/json")

	return h.do(request, "posting "+address, "posting "+address, "decoding "+address, answer)
}

func (h *HTTP) do(request *http.Request, action, actionWithAddress, decoding string, answer any) error {
	request.Header.Set("User-Agent", userAgent)

	response, err := h.client.Do(request)
	if err != nil {
		return fmt.Errorf("%s: %w", action, err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		return statusError(actionWithAddress, response)
	}

	raw, err := io.ReadAll(response.Body)
	if err != nil {
		return fmt.Errorf("%s: %w", action, err)
	}

	if err := json.Unmarshal(raw, answer); err != nil {
		return fmt.Errorf("%s: %w", decoding, err)
	}

	return nil
}

func statusError(action string, response *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(response.Body, longestRefusal))
	said := strings.TrimSpace(string(body))

	var parsed struct {
		Message string `json:"message"`
	}

	if json.Unmarshal(body, &parsed) == nil && parsed.Message != "" {
		said = parsed.Message
	}

	if said == "" {
		said = "no message"
	}

	isRefused := response.StatusCode >= http.StatusBadRequest && response.StatusCode < http.StatusInternalServerError &&
		response.StatusCode != http.StatusTooManyRequests
	if isRefused {
		return fmt.Errorf("%w: %s: status %d: %s", ErrClientRequest, action, response.StatusCode, said)
	}

	return fmt.Errorf("%s: status %d: %s", action, response.StatusCode, said)
}

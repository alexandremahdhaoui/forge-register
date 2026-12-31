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
	"context"
	"errors"
	"net/http"
	"sync"

	"github.com/alexandremahdhaoui/forge-register/internal/types/feedtypes"
)

const (
	userAgent     = "forge-register (+https://github.com/alexandremahdhaoui/forge-register)"
	publicAddress = "https://api.osv.dev"
)

var ErrClientRequest = errors.New("the feed refused the request")

type Feed interface {
	RecordIDs(ctx context.Context, queries []feedtypes.Query) ([][]string, error)
	Record(ctx context.Context, id string) (feedtypes.Record, error)
}

type HTTP struct {
	client *http.Client
	base   string

	mu      sync.Mutex
	records map[string]feedtypes.Record
}

var _ Feed = (*HTTP)(nil)

func New(client *http.Client, base string) *HTTP {
	if client == nil {
		client = http.DefaultClient
	}

	if base == "" {
		base = publicAddress
	}

	return &HTTP{client: client, base: base, records: map[string]feedtypes.Record{}}
}

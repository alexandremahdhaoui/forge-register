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
	"fmt"
	"slices"

	"github.com/alexandremahdhaoui/forge-register/internal/types/feedtypes"
)

const (
	maxPages           = 64
	maxQueriesPerBatch = 1000
)

type batchQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version,omitempty"`
	PageToken string `json:"page_token,omitempty"`
}

type batchResult struct {
	Vulns []struct {
		ID string `json:"id"`
	} `json:"vulns"`
	NextPageToken string `json:"next_page_token"`
}

func (h *HTTP) RecordIDs(ctx context.Context, queries []feedtypes.Query) ([][]string, error) {
	ids := make([][]string, 0, len(queries))

	for chunk := range slices.Chunk(queries, maxQueriesPerBatch) {
		idsOfTheChunk, err := h.idsOfOneBatch(ctx, chunk)
		if err != nil {
			return nil, err
		}

		ids = append(ids, idsOfTheChunk...)
	}

	return ids, nil
}

func (h *HTTP) idsOfOneBatch(ctx context.Context, queries []feedtypes.Query) ([][]string, error) {
	ids := make([][]string, len(queries))
	page := make([]batchQuery, len(queries))
	places := make([]int, len(queries))

	for i, query := range queries {
		page[i].Package.Name, page[i].Package.Ecosystem, page[i].Version = query.Package, query.Ecosystem, query.Version
		places[i] = i
	}

	for range maxPages {
		var answer struct {
			Results []batchResult `json:"results"`
		}

		if err := h.postJSON(ctx, h.base+"/v1/querybatch", map[string]any{"queries": page}, &answer); err != nil {
			return nil, err
		}

		if len(answer.Results) != len(page) {
			return nil, fmt.Errorf("the feed answered %d of %d queries", len(answer.Results), len(page))
		}

		var (
			nextPage   []batchQuery
			nextPlaces []int
		)

		for i, result := range answer.Results {
			for _, vuln := range result.Vulns {
				ids[places[i]] = append(ids[places[i]], vuln.ID)
			}

			if result.NextPageToken != "" {
				next := page[i]
				next.PageToken = result.NextPageToken
				nextPage, nextPlaces = append(nextPage, next), append(nextPlaces, places[i])
			}
		}

		if len(nextPage) == 0 {
			return ids, nil
		}

		page, places = nextPage, nextPlaces
	}

	return nil, fmt.Errorf("the feed kept paging past %d rounds", maxPages)
}

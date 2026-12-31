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
	"time"

	"github.com/alexandremahdhaoui/forge-register/internal/types/feedtypes"
	"github.com/alexandremahdhaoui/forge-register/internal/types/regtypes"
)

type wireRecord struct {
	Withdrawn        string   `json:"withdrawn"`
	Published        string   `json:"published"`
	Aliases          []string `json:"aliases"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []wireAffected `json:"affected"`
}

type wireAffected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Versions []string `json:"versions"`
	Ranges   []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced   string `json:"introduced"`
			Fixed        string `json:"fixed"`
			LastAffected string `json:"last_affected"`
			Limit        string `json:"limit"`
		} `json:"events"`
	} `json:"ranges"`
	EcosystemSpecific struct {
		Imports []struct {
			Path string `json:"path"`
		} `json:"imports"`
	} `json:"ecosystem_specific"`
}

func (h *HTTP) Record(ctx context.Context, id string) (feedtypes.Record, error) {
	h.mu.Lock()
	known, isKnown := h.records[id]
	h.mu.Unlock()

	if isKnown {
		return known, nil
	}

	var body wireRecord
	if err := h.getJSON(ctx, h.base+"/v1/vulns/"+id, id, &body); err != nil {
		return feedtypes.Record{}, err
	}

	record := recordOf(id, body)

	h.mu.Lock()
	h.records[id] = record
	h.mu.Unlock()

	return record, nil
}

func recordOf(id string, body wireRecord) feedtypes.Record {
	record := feedtypes.Record{
		ID: id, Withdrawn: body.Withdrawn != "", Aliases: body.Aliases, Severity: severityOf(body),
	}

	if published, err := time.Parse(time.RFC3339, body.Published); err == nil {
		record.PublishedAt = published
	}

	for _, affected := range body.Affected {
		record.Affected = append(record.Affected, affectedOf(affected))
	}

	return record
}

func severityOf(body wireRecord) regtypes.Severity {
	if severity := severityOfWord(body.DatabaseSpecific.Severity); severity != "" {
		return severity
	}

	for _, given := range body.Severity {
		if severity, isScored := severityOfVector(given.Type, given.Score); isScored {
			return severity
		}
	}

	return ""
}

func affectedOf(body wireAffected) feedtypes.Affected {
	affected := feedtypes.Affected{Name: body.Package.Name, Ecosystem: body.Package.Ecosystem, Versions: body.Versions}

	for _, given := range body.Ranges {
		versions := feedtypes.Range{Type: given.Type}
		for _, event := range given.Events {
			versions.Events = append(versions.Events, feedtypes.Event(event))
		}

		affected.Ranges = append(affected.Ranges, versions)
	}

	for _, scope := range body.EcosystemSpecific.Imports {
		affected.Imports = append(affected.Imports, scope.Path)
	}

	return affected
}

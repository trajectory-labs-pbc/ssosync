// Copyright (c) 2020, Amazon.com, Inc.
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

package google

import (
	"reflect"
	"testing"
)

func set(emails ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(emails))
	for _, e := range emails {
		m[e] = struct{}{}
	}
	return m
}

func TestParseAccessAttributeMap(t *testing.T) {
	if _, err := ParseAccessAttributeMap(`{"schemaName":"","entries":[]}`); err == nil {
		t.Fatal("expected error for empty schemaName")
	}
	if _, err := ParseAccessAttributeMap(`{"schemaName":"s","entries":[]}`); err == nil {
		t.Fatal("expected error for empty entries")
	}
	if _, err := ParseAccessAttributeMap(`{"schemaName":"s","entries":[{"groupEmail":"g@x","field":"f"}]}`); err == nil {
		t.Fatal("expected error for entry missing value")
	}
	m, err := ParseAccessAttributeMap(`{"schemaName":"awsAccessControl","displayName":"AWS Access Control","entries":[{"groupEmail":"g@x","field":"f","value":"v"}]}`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if m.SchemaName != "awsAccessControl" || len(m.Entries) != 1 || m.Entries[0].Value != "v" {
		t.Fatalf("bad parse: %+v", m)
	}
}

func TestComputeAttributeWrites(t *testing.T) {
	fields := []string{"luthienDbRead", "datalakeWrite"}
	valueOf := map[string]string{"luthienDbRead": "luthien-read-only", "datalakeWrite": "dpi-verifiers"}
	members := map[string]map[string]struct{}{
		"luthienDbRead": set("a@x", "b@x"),
		"datalakeWrite": set("a@x"),
	}
	current := map[string]map[string]struct{}{
		"luthienDbRead": set("b@x"), // b already correct
		"datalakeWrite": set("c@x"), // c is stale -> must clear
	}

	got := computeAttributeWrites(fields, valueOf, members, current)
	want := map[string]map[string]interface{}{
		// a: newly in both groups -> set both
		"a@x": {"luthienDbRead": "luthien-read-only", "datalakeWrite": "dpi-verifiers"},
		// c: no longer a datalake member -> clear both fields
		"c@x": {"luthienDbRead": nil, "datalakeWrite": nil},
		// b: already correct on luthienDbRead, not in datalakeWrite -> omitted
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("computeAttributeWrites mismatch:\n got: %#v\nwant: %#v", got, want)
	}
}

func TestComputeAttributeWritesNoop(t *testing.T) {
	fields := []string{"f"}
	valueOf := map[string]string{"f": "v"}
	members := map[string]map[string]struct{}{"f": set("a@x")}
	current := map[string]map[string]struct{}{"f": set("a@x")}
	if got := computeAttributeWrites(fields, valueOf, members, current); len(got) != 0 {
		t.Fatalf("expected no writes when state matches, got %#v", got)
	}
}

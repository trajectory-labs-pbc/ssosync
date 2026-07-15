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
	"encoding/json"
	"errors"
	"fmt"

	log "github.com/sirupsen/logrus"
	admin "google.golang.org/api/admin/directory/v1"
	"google.golang.org/api/googleapi"
)

// Google Workspace can emit only a single group-membership attribute in a SAML
// assertion, and AWS session tags are single-valued, so group membership cannot
// drive multi-dimensional ABAC directly. Instead, this projects each relevant
// Google group's membership onto its own custom user-schema STRING field. A
// custom SAML app then maps each field to an
// https://aws.amazon.com/SAML/Attributes/AccessControl:<TagKey> assertion, which
// IAM Identity Center passes through as a single-valued session tag.

// AccessMappingEntry projects one Google group's membership onto one custom
// user-schema field: members of GroupEmail get Field set to Value; everyone else
// who currently carries Field=Value has it cleared.
type AccessMappingEntry struct {
	GroupEmail string `json:"groupEmail"`
	Field      string `json:"field"`
	Value      string `json:"value"`
}

// AccessAttributeMap is the parsed ACCESS_ATTRIBUTE_MAP config: a single custom
// schema and the group->field->value projections within it.
type AccessAttributeMap struct {
	SchemaName  string               `json:"schemaName"`
	DisplayName string               `json:"displayName"`
	Entries     []AccessMappingEntry `json:"entries"`
}

// ParseAccessAttributeMap parses and validates the JSON projection config.
func ParseAccessAttributeMap(raw string) (AccessAttributeMap, error) {
	var m AccessAttributeMap
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return m, fmt.Errorf("parse access attribute map: %w", err)
	}
	if m.SchemaName == "" {
		return m, errors.New("access attribute map: schemaName is required")
	}
	if len(m.Entries) == 0 {
		return m, errors.New("access attribute map: at least one entry is required")
	}
	for i, e := range m.Entries {
		if e.GroupEmail == "" || e.Field == "" || e.Value == "" {
			return m, fmt.Errorf("access attribute map: entry %d requires groupEmail, field and value", i)
		}
	}
	return m, nil
}

// fieldNames returns the unique field names referenced by the map, in order.
func (m AccessAttributeMap) fieldNames() []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(m.Entries))
	for _, e := range m.Entries {
		if _, ok := seen[e.Field]; ok {
			continue
		}
		seen[e.Field] = struct{}{}
		out = append(out, e.Field)
	}
	return out
}

// computeAttributeWrites is the pure projection core: given, per field, the set
// of member emails (desired to carry field=value) and the set of emails
// currently carrying field=value, it returns for each user whose attributes must
// change the COMPLETE desired custom-schema field map (field->value to set, or
// field->nil to clear). Users already in the correct state are omitted. Emitting
// the full desired field set per user keeps the result correct whether the
// Directory API merges or replaces a schema object on PATCH. It is deterministic
// and side-effect free so it can be unit tested without the API.
func computeAttributeWrites(
	fields []string,
	valueOf map[string]string,
	members map[string]map[string]struct{},
	current map[string]map[string]struct{},
) map[string]map[string]interface{} {
	touched := map[string]struct{}{}
	needs := map[string]bool{}
	for _, f := range fields {
		for e := range members[f] {
			touched[e] = struct{}{}
			if _, ok := current[f][e]; !ok {
				needs[e] = true // should carry field but does not
			}
		}
		for e := range current[f] {
			touched[e] = struct{}{}
			if _, ok := members[f][e]; !ok {
				needs[e] = true // carries field but should not
			}
		}
	}

	out := map[string]map[string]interface{}{}
	for e := range touched {
		if !needs[e] {
			continue
		}
		desired := make(map[string]interface{}, len(fields))
		for _, f := range fields {
			if _, ok := members[f][e]; ok {
				desired[f] = valueOf[f]
			} else {
				desired[f] = nil
			}
		}
		out[e] = desired
	}
	return out
}

// ProjectAccessAttributes ensures the custom schema exists, then reconciles each
// user's custom attributes so they reflect current Google group membership.
func (c *client) ProjectAccessAttributes(m AccessAttributeMap, userFilter string) error {
	if err := c.ensureAccessSchema(m); err != nil {
		return err
	}

	fields := m.fieldNames()
	valueOf := make(map[string]string, len(m.Entries))
	for _, e := range m.Entries {
		valueOf[e.Field] = e.Value
	}

	members := make(map[string]map[string]struct{})
	current := make(map[string]map[string]struct{})
	for _, e := range m.Entries {
		mem, err := c.groupMemberEmails(e.GroupEmail)
		if err != nil {
			return fmt.Errorf("access projection: members of %s: %w", e.GroupEmail, err)
		}
		members[e.Field] = mergeInto(members[e.Field], mem)

		tagged, err := c.usersWithAttribute(m.SchemaName, e.Field, e.Value, userFilter)
		if err != nil {
			return fmt.Errorf("access projection: users with %s.%s: %w", m.SchemaName, e.Field, err)
		}
		current[e.Field] = mergeInto(current[e.Field], tagged)
	}

	writes := computeAttributeWrites(fields, valueOf, members, current)
	for email, desired := range writes {
		if err := c.patchUserAccessAttributes(email, m.SchemaName, desired); err != nil {
			return fmt.Errorf("access projection: patch %s: %w", email, err)
		}
		log.WithFields(log.Fields{"user": email, "schema": m.SchemaName}).Info("projected access attributes")
	}
	log.WithField("updated", len(writes)).Info("access attribute projection complete")
	return nil
}

// groupMemberEmails returns the primary emails of active USER members of a group
// (keyed by group email or id).
func (c *client) groupMemberEmails(groupKey string) (map[string]struct{}, error) {
	members, err := c.GetGroupMembers(&admin.Group{Id: groupKey})
	if err != nil {
		return nil, err
	}
	out := make(map[string]struct{}, len(members))
	for _, m := range members {
		if m.Type != "USER" || m.Email == "" {
			continue
		}
		if m.Status != "" && m.Status != "ACTIVE" {
			continue
		}
		out[m.Email] = struct{}{}
	}
	return out, nil
}

// usersWithAttribute returns the primary emails of users whose indexed custom
// field currently equals value.
func (c *client) usersWithAttribute(schema, field, value, userFilter string) (map[string]struct{}, error) {
	users, err := c.GetUsers(fmt.Sprintf("%s.%s=%s", schema, field, value), userFilter)
	if err != nil {
		return nil, err
	}
	out := make(map[string]struct{}, len(users))
	for _, u := range users {
		if u.PrimaryEmail != "" {
			out[u.PrimaryEmail] = struct{}{}
		}
	}
	return out, nil
}

// patchUserAccessAttributes writes the full desired custom-schema field map for
// one user in a single PATCH (values set fields; nil clears them).
func (c *client) patchUserAccessAttributes(userKey, schema string, desired map[string]interface{}) error {
	body, err := json.Marshal(desired)
	if err != nil {
		return err
	}
	_, err = c.service.Users.Patch(userKey, &admin.User{
		CustomSchemas: map[string]googleapi.RawMessage{schema: googleapi.RawMessage(body)},
	}).Do()
	return err
}

// ensureAccessSchema creates the custom schema if absent, or adds any missing
// fields to an existing one. Fields are indexed STRINGs so they are queryable.
func (c *client) ensureAccessSchema(m AccessAttributeMap) error {
	existing, err := c.getSchema(m.SchemaName)
	if err != nil {
		return err
	}

	if existing == nil {
		fields := make([]*admin.SchemaFieldSpec, 0, len(m.Entries))
		for _, name := range m.fieldNames() {
			fields = append(fields, accessField(name))
		}
		display := m.DisplayName
		if display == "" {
			display = m.SchemaName
		}
		_, err = c.service.Schemas.Insert(c.customerID, &admin.Schema{
			SchemaName:  m.SchemaName,
			DisplayName: display,
			Fields:      fields,
		}).Do()
		return err
	}

	have := make(map[string]struct{}, len(existing.Fields))
	for _, f := range existing.Fields {
		have[f.FieldName] = struct{}{}
	}
	fields := existing.Fields
	added := false
	for _, name := range m.fieldNames() {
		if _, ok := have[name]; ok {
			continue
		}
		fields = append(fields, accessField(name))
		added = true
	}
	if !added {
		return nil
	}
	_, err = c.service.Schemas.Update(c.customerID, m.SchemaName, &admin.Schema{
		SchemaName: m.SchemaName,
		Fields:     fields,
	}).Do()
	return err
}

// getSchema returns the schema, or (nil, nil) if it does not exist.
func (c *client) getSchema(name string) (*admin.Schema, error) {
	s, err := c.service.Schemas.Get(c.customerID, name).Do()
	if err != nil {
		var gerr *googleapi.Error
		if errors.As(err, &gerr) && gerr.Code == 404 {
			return nil, nil
		}
		return nil, err
	}
	return s, nil
}

// accessField is a single-valued, indexed STRING custom field.
func accessField(name string) *admin.SchemaFieldSpec {
	indexed := true
	return &admin.SchemaFieldSpec{
		FieldName:      name,
		DisplayName:    name,
		FieldType:      "STRING",
		MultiValued:    false,
		Indexed:        &indexed,
		ReadAccessType: "ADMINS_AND_SELF",
	}
}

func mergeInto(dst, src map[string]struct{}) map[string]struct{} {
	if dst == nil {
		dst = make(map[string]struct{}, len(src))
	}
	for k := range src {
		dst[k] = struct{}{}
	}
	return dst
}

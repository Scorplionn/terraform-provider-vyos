// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package provider

import (
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/Scorplionn/terraform-provider-vyos/internal/vyosapi"
)

// The flat map is split by the kind of each node as the catalog says: a
// leaf takes the value, a multi or a tag node takes a JSON array, an empty
// string is a flag. The state keeps the arrays as written.
func TestResourceDeclarationDeclaredByKind(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	created := h.create(map[string]any{
		"path": "system",
		"declaration": map[string]string{
			"host-name":     "edge-01",
			"name-server":   `["8.8.8.8","192.0.2.53"]`,
			"syslog":        "",
			"syslog remote": `["192.0.2.99"]`,
		},
	})
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	if got := h.fr.show("system"); got != `{"host-name":"edge-01","name-server":["192.0.2.53","8.8.8.8"],"syslog":{"remote":{"192.0.2.99":{}}}}` {
		t.Errorf("the router has %s", got)
	}
	var m configTreeModel
	created.State.Get(h.ctx, &m)
	nodes := knownStringMap(m.Declaration)
	if nodes["host-name"] != "edge-01" {
		t.Errorf("the leaf in the state: %q", nodes["host-name"])
	}
	// As written, not sorted: the state after apply must be the plan, and
	// the plan of an argument that is not computed is its configuration.
	if nodes["name-server"] != `["8.8.8.8","192.0.2.53"]` {
		t.Errorf("the multi in the state: %s", nodes["name-server"])
	}
	if nodes["syslog remote"] != `["192.0.2.99"]` {
		t.Errorf("the tag in the state: %s", nodes["syslog remote"])
	}
	if nodes["syslog"] != "" {
		t.Errorf("the flag in the state: %q", nodes["syslog"])
	}
}

// An entry of nodes may not name a node another argument declares.
func TestResourceDeclarationRefusesADeclaredTwice(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	created := h.create(map[string]any{
		"path":        "system",
		"values":      map[string]string{"host-name": "edge-01"},
		"declaration": map[string]string{"host-name": "edge-01"},
	})
	if !created.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(created.Diagnostics), "Declared twice") {
		t.Errorf("Create() = %v, want a refusal", created.Diagnostics)
	}
}

// The catalog has to know the node, or the kind — and with it where the
// value belongs — is not known.
func TestResourceDeclarationRefusesWhatTheCatalogDoesNotKnow(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	created := h.create(map[string]any{
		"path":        "system",
		"declaration": map[string]string{"nosuch thing": ""},
	})
	if !created.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(created.Diagnostics), "not in the catalog") {
		t.Errorf("Create() = %v, want a refusal", created.Diagnostics)
	}
}

// A multi node takes a JSON array in nodes, not a bare string.
func TestResourceDeclarationRefusesAMultiWithoutAnArray(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	created := h.create(map[string]any{
		"path":        "system",
		"declaration": map[string]string{"name-server": "192.0.2.53"},
	})
	if !created.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(created.Diagnostics), "Not a JSON array") {
		t.Errorf("Create() = %v, want a refusal", created.Diagnostics)
	}
}

// A container has no value of its own.
func TestResourceDeclarationRefusesAContainerValue(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	created := h.create(map[string]any{
		"path":        "system",
		"declaration": map[string]string{"syslog": "something"},
	})
	if !created.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(created.Diagnostics), "takes no value") {
		t.Errorf("Create() = %v, want a refusal", created.Diagnostics)
	}
}

// Without the catalog the kind is not known, and the flat map cannot be
// split.
func TestResourceDeclarationNeedsTheCatalog(t *testing.T) {
	h := newHarnessAt(t, `{"system":{"host-name":"vyos"}}`, "2026.12.21", nil)
	created := h.create(map[string]any{
		"path":        "system",
		"declaration": map[string]string{"host-name": "edge-01"},
	})
	if !created.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(created.Diagnostics), "The node catalog is required") {
		t.Errorf("Create() = %v, want a refusal", created.Diagnostics)
	}
}

// One way to declare a node that only has to exist: flags. An empty value
// in values or secrets is refused.
func TestResourceEmptyValueIsAFlag(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	created := h.create(map[string]any{
		"path":   "system",
		"values": map[string]string{"host-name": ""},
	})
	if !created.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(created.Diagnostics), "An empty value is a flag") {
		t.Errorf("Create() = %v, want a refusal", created.Diagnostics)
	}
	created = h.create(map[string]any{
		"path":    "system",
		"secrets": map[string]string{"host-name": ""},
	})
	if !created.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(created.Diagnostics), "An empty value is a flag") {
		t.Errorf("Create() with a secret = %v, want a refusal", created.Diagnostics)
	}
}

// The arguments a secret or its traces reach the state through are
// sensitive: a plan and the CLI output keep their values hidden.
func TestResourceSensitiveArguments(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	for _, attr := range []string{attrSecrets, attrSecretsWO, attrWODigests} {
		if !h.sch.Attributes[attr].IsSensitive() {
			t.Errorf("%s is not marked sensitive", attr)
		}
	}
}

// A declaration with the provider not configured yet — tofu validate, or a
// configure deferred over unknown arguments — waits: no error, and nothing
// split.
func TestResourceDeclarationWaitsForTheRouter(t *testing.T) {
	r := &configTreeResource{}
	m := configTreeModel{
		Path: types.StringValue("system"),
		Mode: types.StringValue("declared"),
		Declaration: types.MapValueMust(types.StringType, map[string]attr.Value{
			"host-name": types.StringValue("edge-01"),
		}),
	}
	spec, diags := r.declaration(m, types.MapNull(types.StringType))
	if diags.HasError() {
		t.Fatalf("declaration() without a router: %v", diags)
	}
	if len(spec.Values) != 0 || len(spec.Lists) != 0 || len(spec.Flags) != 0 {
		t.Errorf("the declaration was split without the catalog: %v", spec.Values)
	}
}

// An array in another order than the router's keeps its order in the state:
// read back it is the same set, so nothing changes at the next plan. Values
// the router holds that were not declared come back sorted, and the next plan
// shows the declared array going back.
func TestResourceDeclarationKeepsTheOrderWritten(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	args := map[string]any{
		"path": "system",
		"declaration": map[string]string{
			"name-server": `["8.8.8.8","192.0.2.53"]`,
		},
	}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	read := h.read(created.State)
	if read.Diagnostics.HasError() {
		t.Fatalf("Read(): %v", read.Diagnostics)
	}
	var m configTreeModel
	read.State.Get(h.ctx, &m)
	if got := knownStringMap(m.Declaration)["name-server"]; got != `["8.8.8.8","192.0.2.53"]` {
		t.Errorf("read back, the same values in another order: %s", got)
	}

	if err := h.fr.Change([]vyosapi.Operation{
		{Op: "set", Path: []string{"system", "name-server"}, Value: "198.51.100.1"},
	}); err != nil {
		t.Fatalf("Change(): %v", err)
	}
	read = h.read(read.State)
	if read.Diagnostics.HasError() {
		t.Fatalf("Read(): %v", read.Diagnostics)
	}
	read.State.Get(h.ctx, &m)
	if got := knownStringMap(m.Declaration)["name-server"]; got != `["192.0.2.53","198.51.100.1","8.8.8.8"]` {
		t.Errorf("read back, a value the router holds besides: %s", got)
	}
}

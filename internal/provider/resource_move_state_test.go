// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package provider

import (
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

// moved runs the resource's MoveState movers as the framework does, in
// order, until one answers with a state or an error.
func (h *harness) moved(sourceType, raw string) *resource.MoveStateResponse {
	h.t.Helper()
	resp := &resource.MoveStateResponse{}
	req := resource.MoveStateRequest{
		SourceTypeName: sourceType,
		SourceRawState: &tfprotov6.RawState{JSON: []byte(raw)},
	}
	for _, mv := range h.res.MoveState(h.ctx) {
		mv.StateMover(h.ctx, req, resp)
		if resp.Diagnostics.HasError() || !resp.TargetState.Raw.IsNull() {
			return resp
		}
	}
	return resp
}

// A tree of the earlier provider moves over as path alone, in subtree mode:
// the refresh that follows reads the router, and the transition apply adds
// what the new configuration declares, without touching the rest.
func TestResourceMoveFromBlockTree(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos","syslog":{"remote":{"192.0.2.99":{"port":"514"}}}}}`, nil)
	moved := h.moved("vyos_config_block_tree",
		`{"path":"system","mode":"subtree","configs":{"host-name":"vyos"},"ignore_keys":["system host-name hw-id"]}`)
	if moved.Diagnostics.HasError() {
		t.Fatalf("MoveState(): %v", moved.Diagnostics)
	}
	var m configTreeModel
	moved.TargetState.Get(h.ctx, &m)
	if m.Path.ValueString() != "system" || m.Mode.ValueString() != "subtree" || m.ID.ValueString() != "system" {
		t.Errorf("the moved state: path %q, mode %q, id %q", m.Path.ValueString(), m.Mode.ValueString(), m.ID.ValueString())
	}
	if !m.Values.IsNull() || !m.Lists.IsNull() || !m.Flags.IsNull() {
		t.Error("the moved state carries declarations; it is to carry the path alone")
	}

	read := h.read(moved.TargetState)
	if read.Diagnostics.HasError() {
		t.Fatalf("Read() after the move: %v", read.Diagnostics)
	}
	updated := h.update(map[string]any{
		"path":   "system",
		"values": map[string]string{"host-name": "edge-01"},
	}, read.State)
	if updated.Diagnostics.HasError() {
		t.Fatalf("Update() after the move: %v", updated.Diagnostics)
	}
	if got := h.fr.show("system"); got != `{"host-name":"edge-01","syslog":{"remote":{"192.0.2.99":{"port":"514"}}}}` {
		t.Errorf("the router has %s after the transition", got)
	}
}

// A single value of the earlier provider moves over as the path it hangs
// under.
func TestResourceMoveFromValue(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	moved := h.moved("vyos_config", `{"key":"system host-name","value":"vyos"}`)
	if moved.Diagnostics.HasError() {
		t.Fatalf("MoveState(): %v", moved.Diagnostics)
	}
	var m configTreeModel
	moved.TargetState.Get(h.ctx, &m)
	if m.Path.ValueString() != "system" || m.Mode.ValueString() != "declared" {
		t.Errorf("the moved state: path %q, mode %q", m.Path.ValueString(), m.Mode.ValueString())
	}
	updated := h.update(map[string]any{
		"path":   "system",
		"values": map[string]string{"host-name": "vyos"},
	}, moved.TargetState)
	if updated.Diagnostics.HasError() {
		t.Fatalf("Update() after the move: %v", updated.Diagnostics)
	}
	if got := h.fr.show("system"); got != `{"host-name":"vyos"}` {
		t.Errorf("the router has %s after the transition", got)
	}
}

// The movers pass an unknown source type along unanswered.
func TestResourceMoveSkipsAnUnknownSource(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	moved := h.moved("something_else", `{"path":"system"}`)
	if moved.Diagnostics.HasError() {
		t.Errorf("MoveState() of an unknown source: %v", moved.Diagnostics)
	}
	if !moved.TargetState.Raw.IsNull() {
		t.Error("an unknown source was answered with a state")
	}
}

func TestResourceMoveRefusesAnEmptySourceState(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	moved := h.moved("vyos_config_block_tree", "")
	if !moved.Diagnostics.HasError() {
		t.Error("MoveState() of an empty source state is not refused")
	}
}

func TestResourceMoveRefusesAMissingPath(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	moved := h.moved("vyos_config_block_tree", `{"configs":{"host-name":"vyos"}}`)
	if !moved.Diagnostics.HasError() {
		t.Error("MoveState() of a source state without a path is not refused")
	}
}

func TestResourceMoveRefusesAnEmptyKey(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	moved := h.moved("vyos_config", `{"key":"","value":"vyos"}`)
	if !moved.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(moved.Diagnostics), "not a configuration path") {
		t.Errorf("MoveState() of an empty key = %v, want a refusal", moved.Diagnostics)
	}
}

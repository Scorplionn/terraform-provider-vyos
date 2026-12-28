// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/Scorplionn/terraform-provider-vyos/internal/vyosapi"
)

// requirePlanned fails unless the state after an apply is the plan: what the
// plan knows, the state holds; what it left unknown, the apply decided.
func requirePlanned(t *testing.T, plan tfsdk.Plan, state tfsdk.State) {
	t.Helper()
	var planned, held map[string]tftypes.Value
	if err := plan.Raw.As(&planned); err != nil {
		t.Fatalf("the plan: %v", err)
	}
	if err := state.Raw.As(&held); err != nil {
		t.Fatalf("the state: %v", err)
	}
	for name, v := range planned {
		if v.IsKnown() && !v.Equal(held[name]) {
			t.Errorf("%s is planned as %s, and the state holds %s after the apply", name, v, held[name])
		}
	}
}

// plannedOf reads the plan as the resource writes it.
func plannedOf(t *testing.T, ctx context.Context, p tfsdk.Plan) configTreeModel {
	t.Helper()
	var m configTreeModel
	if d := p.Get(ctx, &m); d.HasError() {
		t.Fatalf("plan does not fit the model: %v", d)
	}
	return m
}

// A subtree resource with something foreign under its path — seen by the
// refresh, kept in the state — is a change of its own: the plan removes it,
// with nothing else declared differently. The apply makes the plan, and the
// next plan is the state again.
func TestPlanRemovesForeignNodes(t *testing.T) {
	h := newHarness(t, `{"vpn":{"ipsec":{}}}`, nil)
	args := map[string]any{"path": "vpn", "mode": "subtree", "ignore_keys": []string{"ipsec"}}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	// Nothing foreign: the plan is the state, and Terraform has nothing to do.
	plan := h.modifyPlan(args, created.State)
	if plan.Diagnostics.HasError() || !plan.Plan.Raw.Equal(created.State.Raw) {
		t.Fatalf("the plan with nothing foreign is not the state: %v", plan.Diagnostics)
	}

	if err := h.fr.Change([]vyosapi.Operation{{Op: "set", Path: []string{"vpn", "bgp"}}}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	read := h.read(created.State)
	if read.Diagnostics.HasError() {
		t.Fatalf("Read(): %v", read.Diagnostics)
	}
	if f := strSet(modelOf(t, h.ctx, read.State).Foreign); !slices.Equal(f, []string{"bgp"}) {
		t.Fatalf("foreign = %v after the refresh, want bgp", f)
	}

	before := len(h.fr.Commands())
	plan = h.modifyPlan(args, read.State)
	if plan.Diagnostics.HasError() {
		t.Fatalf("the plan: %v", plan.Diagnostics)
	}
	if w := plan.Diagnostics.Warnings(); len(w) != 0 {
		t.Errorf("the plan of an unchanged description says %v, want nothing: foreign is shown by the plan", w)
	}
	m := plannedOf(t, h.ctx, plan.Plan)
	if f := strSet(m.Foreign); len(f) != 0 {
		t.Errorf("the plan keeps %v as foreign, want the node removed", f)
	}
	if plan.Plan.Raw.Equal(read.State.Raw) {
		t.Error("the plan is the state: it would have nothing to do")
	}
	// The update writes secrets_wo_keys from the configuration and decides
	// the digests: the keys are planned as the configuration has them — this
	// resource keeps none — and the digests stay unknown.
	if m.SecretsWOKeys.IsUnknown() || len(strSet(m.SecretsWOKeys)) != 0 || !m.SecretsWODigests.IsUnknown() {
		t.Errorf("secrets_wo_keys %s, secrets_wo_digests %s in the plan, want the configuration's keys and unknown digests", m.SecretsWOKeys, m.SecretsWODigests)
	}
	if sent := h.fr.Commands()[before:]; len(sent) != 0 {
		t.Errorf("the plan sent %v", sent)
	}

	// The apply makes the plan: the node is gone, and the state is the plan.
	upd := h.update(args, read.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	requirePlanned(t, plan.Plan, upd.State)
	if got := h.fr.show("vpn"); got != `{"ipsec":{}}` {
		t.Errorf("the router has %s, want bgp gone and ipsec kept", got)
	}

	// Nothing foreign again: the plan is the state.
	read = h.read(upd.State)
	if plan := h.modifyPlan(args, read.State); plan.Diagnostics.HasError() || !plan.Plan.Raw.Equal(read.State.Raw) {
		t.Errorf("the plan after the removal is not the state: %v", plan.Diagnostics)
	}
}

// With write-only secrets, the apply that removes the foreign node writes
// secrets_wo_keys from the configuration and decides the digests: the keys
// are planned as the configuration has them, and the digests are unknown. A
// new secrets_wo_version is a change of its own; the foreign node is planned
// away all the same, and the digests stay unknown with it too.
func TestPlanRemovesForeignNodesOfAResourceWithSecrets(t *testing.T) {
	h := newHarness(t, `{"system":{}}`, nil)
	args := map[string]any{
		"path":        "system",
		"mode":        "subtree",
		"secrets_wo":  map[string]string{"proxy password": "one-secret"},
		attrWOVersion: "1",
	}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	foreign := []vyosapi.Operation{{Op: "set", Path: []string{"system", "domain-name"}, Value: "example.net"}}
	if err := h.fr.Change(foreign); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	read := h.read(created.State)
	if f := strSet(modelOf(t, h.ctx, read.State).Foreign); !slices.Equal(f, []string{"domain-name"}) {
		t.Fatalf("foreign = %v after the refresh, want domain-name alone: the secret's node is not foreign", f)
	}

	plan := h.modifyPlan(args, read.State)
	if plan.Diagnostics.HasError() {
		t.Fatalf("the plan: %v", plan.Diagnostics)
	}
	m := plannedOf(t, h.ctx, plan.Plan)
	if f := strSet(m.Foreign); len(f) != 0 {
		t.Errorf("the plan keeps %v as foreign, want the node removed", f)
	}
	if m.SecretsWOKeys.IsUnknown() || !slices.Equal(strSet(m.SecretsWOKeys), []string{"proxy password"}) || !m.SecretsWODigests.IsUnknown() {
		t.Errorf("secrets_wo_keys %s, secrets_wo_digests %s in the plan, want the configuration's keys and unknown digests", m.SecretsWOKeys, m.SecretsWODigests)
	}
	upd := h.update(args, read.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	requirePlanned(t, plan.Plan, upd.State)
	if f := strSet(modelOf(t, h.ctx, upd.State).SecretsWOKeys); !slices.Equal(f, []string{"proxy password"}) {
		t.Errorf("the paths of the write-only secrets = %v, want the secret kept", f)
	}
	if got := h.fr.show("system"); got != `{"proxy":{"password":"one-secret"}}` {
		t.Errorf("the router has %s, want the foreign node gone and the secret kept", got)
	}

	// A new version changes the plan on its own.
	if err := h.fr.Change(foreign); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	read = h.read(upd.State)
	again := map[string]any{
		"path":        "system",
		"mode":        "subtree",
		"secrets_wo":  map[string]string{"proxy password": "one-secret"},
		attrWOVersion: "2",
	}
	plan = h.modifyPlan(again, read.State)
	if plan.Diagnostics.HasError() {
		t.Fatalf("the plan: %v", plan.Diagnostics)
	}
	m = plannedOf(t, h.ctx, plan.Plan)
	if f := strSet(m.Foreign); len(f) != 0 {
		t.Errorf("with a new secrets_wo_version the plan keeps %v as foreign, want the node removed", f)
	}
	if f := strSet(m.SecretsWOKeys); !slices.Equal(f, []string{"proxy password"}) {
		t.Errorf("the paths of the write-only secrets = %v in the plan, want the configuration's", f)
	}
	if !m.SecretsWODigests.IsUnknown() {
		t.Errorf("the digests of the write-only secrets = %s in the plan, want them unknown: a new version sends everything", m.SecretsWODigests)
	}
}

// A write-only secret given up without a new secrets_wo_version changes
// nothing a plan can see of the secret itself. With a foreign node to remove,
// the apply runs and takes the secret's node away: the plan writes the keys
// as the configuration has them, leaves the digests unknown, and the state
// after the apply is the plan.
func TestPlanTakesAGivenUpSecretAlongWithTheForeignRemoval(t *testing.T) {
	h := newHarness(t, `{"system":{}}`, nil)
	created := h.create(map[string]any{
		"path":        "system",
		"mode":        "subtree",
		"secrets_wo":  map[string]string{"host-name": "one-secret", "proxy password": "other-secret"},
		attrWOVersion: "1",
	})
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	if err := h.fr.Change([]vyosapi.Operation{{Op: "set", Path: []string{"system", "domain-name"}, Value: "example.net"}}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	read := h.read(created.State)
	if f := strSet(modelOf(t, h.ctx, read.State).Foreign); !slices.Equal(f, []string{"domain-name"}) {
		t.Fatalf("foreign = %v after the refresh, want domain-name alone", f)
	}

	given := map[string]any{
		"path":        "system",
		"mode":        "subtree",
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "1",
	}
	plan := h.modifyPlan(given, read.State)
	if plan.Diagnostics.HasError() {
		t.Fatalf("the plan: %v", plan.Diagnostics)
	}
	m := plannedOf(t, h.ctx, plan.Plan)
	if len(strSet(m.Foreign)) != 0 || m.SecretsWOKeys.IsUnknown() ||
		!slices.Equal(strSet(m.SecretsWOKeys), []string{"host-name"}) || !m.SecretsWODigests.IsUnknown() {
		t.Fatalf("the plan has foreign %v, secrets_wo_keys %s, secrets_wo_digests %s; want it removed, the configuration's keys, and unknown digests",
			strSet(m.Foreign), m.SecretsWOKeys, m.SecretsWODigests)
	}
	upd := h.update(given, read.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	requirePlanned(t, plan.Plan, upd.State)
	held := modelOf(t, h.ctx, upd.State)
	if f := strSet(held.SecretsWOKeys); !slices.Equal(f, []string{"host-name"}) {
		t.Errorf("the paths of the write-only secrets = %v, want the given-up one gone", f)
	}
	if d := strMap(held.SecretsWODigests); len(d) != 1 || d["host-name"] == "" {
		t.Errorf("the digests of the write-only secrets = %v, want the given-up one gone", d)
	}
	if got := h.fr.show("system"); got != `{"host-name":"one-secret"}` {
		t.Errorf("the router has %s, want the foreign node and the given-up secret gone", got)
	}
}

// A write-only secret changed on the router, by hand or taken away, is set
// back from secrets_wo without a new secrets_wo_version, and the plan warns
// of it, naming the node. The foreign node is planned away all the same, and
// the next plan is the state again.
func TestPlanSendsBackASecretChangedOnTheRouter(t *testing.T) {
	h := newHarness(t, `{"system":{}}`, nil)
	args := map[string]any{
		"path":        "system",
		"mode":        "subtree",
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "1",
	}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	for name, change := range map[string][]vyosapi.Operation{
		"deleted": {{Op: "delete", Path: []string{"system", "host-name"}}},
		"changed": {{Op: "set", Path: []string{"system", "host-name"}, Value: "by hand"}},
	} {
		if err := h.fr.Change(change); err != nil {
			t.Fatalf("Change() error: %v", err)
		}
		read := h.read(created.State)
		if read.Diagnostics.HasError() {
			t.Fatalf("Read(): %v", read.Diagnostics)
		}
		before := len(h.fr.Commands())
		plan := h.modifyPlan(args, read.State)
		if plan.Diagnostics.HasError() {
			t.Fatalf("the plan of a secret %s on the router: %v", name, plan.Diagnostics)
		}
		w := plan.Diagnostics.Warnings()
		summary := fmt.Sprintf("Write-only secrets under %q were changed on the router and will be set again: host-name", "system")
		if len(w) != 1 || w[0].Summary() != summary {
			t.Fatalf("the plan of a secret %s on the router says %v, want one warning %q", name, plan.Diagnostics, summary)
		}
		m := plannedOf(t, h.ctx, plan.Plan)
		if f := strSet(m.Foreign); len(f) != 0 {
			t.Errorf("the plan keeps %v as foreign, want the node removed", f)
		}
		if f := strSet(m.SecretsWOKeys); !slices.Equal(f, []string{"host-name"}) {
			t.Errorf("the paths of the write-only secrets = %v in the plan, want the configuration's", f)
		}
		if !m.SecretsWODigests.IsUnknown() {
			t.Errorf("the digests of the write-only secrets = %s in the plan, want them unknown", m.SecretsWODigests)
		}
		if strings.Contains(fmt.Sprintf("%#v", plan.Plan.Raw), "one-secret") {
			t.Error("the write-only secret is in the plan")
		}

		// The apply sets the secret back, and the next plan is the state.
		upd := h.update(args, read.State)
		if upd.Diagnostics.HasError() {
			t.Fatalf("Update(): %v", upd.Diagnostics)
		}
		requirePlanned(t, plan.Plan, upd.State)
		if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"set system host-name one-secret"}) {
			t.Errorf("the router got %v, want the secret set back alone", sent)
		}
		if got := h.fr.show("system"); got != `{"host-name":"one-secret"}` {
			t.Errorf("the router has %s, want the value from secrets_wo", got)
		}
		read = h.read(upd.State)
		if plan := h.modifyPlan(args, read.State); plan.Diagnostics.HasError() || !plan.Plan.Raw.Equal(read.State.Raw) {
			t.Errorf("the plan after the secret was set back is not the state: %v", plan.Diagnostics)
		}
	}
}

// A plan whose foreign is not known is planned empty all the same: after
// the apply there is none.
func TestPlanRemovesAnUnknownForeign(t *testing.T) {
	h := newHarness(t, `{"vpn":{"ipsec":{}}}`, nil)
	args := map[string]any{"path": "vpn", "mode": "subtree", "ignore_keys": []string{"ipsec"}}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	// The plan as it is proposed with foreign unknown.
	planRaw := h.planValue(args)
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: h.sch, Raw: planRaw}}
	h.res.ModifyPlan(h.ctx, resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: h.sch, Raw: h.configValue(args)},
		State:  created.State,
		Plan:   tfsdk.Plan{Schema: h.sch, Raw: planRaw},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("the plan: %v", resp.Diagnostics)
	}
	if m := plannedOf(t, h.ctx, resp.Plan); m.Foreign.IsUnknown() || len(strSet(m.Foreign)) != 0 {
		t.Errorf("the plan keeps %s as foreign, want it empty", m.Foreign)
	}
}

// A declared-mode resource reports nothing as foreign, and its plan is the
// state.
func TestPlanLeavesADeclaredResourceAlone(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	args := map[string]any{"path": "system", "values": map[string]string{"host-name": "r1"}}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	if err := h.fr.Change([]vyosapi.Operation{{Op: "set", Path: []string{"system", "time-zone"}, Value: "UTC"}}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	read := h.read(created.State)
	if f := strSet(modelOf(t, h.ctx, read.State).Foreign); len(f) != 0 {
		t.Fatalf("foreign = %v in declared mode, want none", f)
	}
	if plan := h.modifyPlan(args, read.State); plan.Diagnostics.HasError() || !plan.Plan.Raw.Equal(read.State.Raw) {
		t.Errorf("the plan of a declared resource is not the state: %v", plan.Diagnostics)
	}
}

// A plan that creates a subtree resource over configuration the router
// already has warns of it, naming the nodes in the summary; a node that is
// declared or ignored is not named. The apply refuses, as before.
func TestPlanWarnsOfForeignUnderAResourceBeingCreated(t *testing.T) {
	h := newHarness(t, `{"vpn":{"bgp":{},"ipsec":{}}}`, nil)
	args := map[string]any{"path": "vpn", "mode": "subtree", "flags": []string{"ipsec"}}
	plan := h.modifyPlan(args, h.nullState())
	w := plan.Diagnostics.Warnings()
	if plan.Diagnostics.HasError() || len(w) != 1 || w[0].Summary() != "vpn already has configuration that is not declared: bgp" {
		t.Fatalf("the plan of a resource being created says %v, want one warning naming bgp", plan.Diagnostics)
	}
	for _, want := range []string{"bgp", "terraform import vyos_config_tree.<name> vpn"} {
		if !strings.Contains(w[0].Detail(), want) {
			t.Errorf("the warning does not say %q:\n%s", want, w[0].Detail())
		}
	}
	if strings.Contains(w[0].Detail(), "ipsec") {
		t.Errorf("the warning names the declared node:\n%s", w[0].Detail())
	}
	if sent := h.fr.Commands(); len(sent) != 0 {
		t.Errorf("the plan sent %v", sent)
	}

	// The apply refuses over it.
	created := h.create(args)
	if !created.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(created.Diagnostics), "Configuration is already there") {
		t.Errorf("Create() = %v, want it refused", created.Diagnostics)
	}

	// What is ignored is not foreign, and nothing is removed in declared mode.
	for name, quiet := range map[string]map[string]any{
		"ignored":  {"path": "vpn", "mode": "subtree", "ignore_keys": []string{"bgp"}},
		"declared": {"path": "vpn"},
	} {
		plan := h.modifyPlan(quiet, h.nullState())
		if said := fmt.Sprint(plan.Diagnostics); said != "[]" {
			t.Errorf("with the node %s, the plan says %s, want nothing", name, said)
		}
	}
}

// With more nodes than a summary can hold, the summary counts the rest; the
// detail says them all.
func TestPlanWarnsOfManyForeignNodes(t *testing.T) {
	h := newHarness(t, `{"system":{"config-management":{},"console":{},"domain-name":"x","domain-search":{},"host-name":"x","ip":{},
		"login":{},"name-server":"x","ntp":{},"proxy":{},"syslog":{},"time-zone":"x"}}`, nil)
	plan := h.modifyPlan(map[string]any{"path": "system", "mode": "subtree"}, h.nullState())
	w := plan.Diagnostics.Warnings()
	if plan.Diagnostics.HasError() || len(w) != 1 {
		t.Fatalf("the plan says %v, want one warning", plan.Diagnostics)
	}
	if want := "system already has configuration that is not declared: config-management, console, domain-name, domain-search, host-name, ip, login, name-server, ntp, proxy, and 2 more"; w[0].Summary() != want {
		t.Errorf("the summary is %q, want %q", w[0].Summary(), want)
	}
	for _, want := range []string{"proxy", "syslog", "time-zone"} {
		if !strings.Contains(w[0].Detail(), want) {
			t.Errorf("the warning does not say %q:\n%s", want, w[0].Detail())
		}
	}
}

// Nothing is said of what is not known yet — the mode, the path, a value
// from a resource not applied, a secret — nor without a router, nor from a
// router that cannot be read: the apply checks again.
func TestPlanWaitsToWarnOfForeign(t *testing.T) {
	h := newHarness(t, `{"vpn":{"bgp":{}}}`, nil)
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	for name, args := range map[string]map[string]any{
		"an unknown mode":  {"path": "vpn", "mode": unknown},
		"an unknown path":  {"path": unknown, "mode": "subtree"},
		"an unknown value": {"path": "vpn", "mode": "subtree", "values": map[string]any{"ipsec": unknown}},
		"an unknown secret": {"path": "vpn", "mode": "subtree", "secrets_wo": map[string]any{"ipsec interface": unknown},
			attrWOVersion: "1"},
	} {
		plan := h.modifyPlan(args, h.nullState())
		if said := fmt.Sprint(plan.Diagnostics); said != "[]" {
			t.Errorf("with %s, the plan says %s, want nothing", name, said)
		}
	}

	// On an existing resource: what is not known yet may declare anything,
	// so a changed description says nothing of what it makes foreign.
	h = newHarness(t, `{"vpn":{"ipsec":{}}}`, nil)
	created := h.create(map[string]any{"path": "vpn", "mode": "subtree", "ignore_keys": []string{"ipsec"}})
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	plan := h.modifyPlan(map[string]any{"path": "vpn", "mode": "subtree", "values": map[string]any{"ipsec": unknown}}, created.State)
	if said := fmt.Sprint(plan.Diagnostics); said != "[]" {
		t.Errorf("with an unknown value on an existing resource, the plan says %s, want nothing", said)
	}

	// Without a router: tofu validate, or a configure deferred over unknown
	// arguments.
	h.res.router = nil
	plan = h.modifyPlan(map[string]any{"path": "vpn", "mode": "subtree"}, h.nullState())
	if said := fmt.Sprint(plan.Diagnostics); said != "[]" {
		t.Errorf("without a router the plan says %s, want nothing", said)
	}
}

// A router that cannot be read is not warned of at a create: the apply
// reads again and says. The same for a changed description on an existing
// resource: what it makes foreign is the apply's to name.
func TestPlanWarnsNothingOfASilentRouter(t *testing.T) {
	h := newHarness(t, `{"vpn":{"bgp":{}}}`, nil)
	h.fr.srv.Close()
	plan := h.modifyPlan(map[string]any{"path": "vpn", "mode": "subtree"}, h.nullState())
	if said := fmt.Sprint(plan.Diagnostics); said != "[]" {
		t.Errorf("the plan says %s, want nothing", said)
	}

	h = newHarness(t, `{"vpn":{"ipsec":{}}}`, nil)
	created := h.create(map[string]any{"path": "vpn", "mode": "subtree", "ignore_keys": []string{"ipsec"}})
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	h.fr.srv.Close()
	plan = h.modifyPlan(map[string]any{"path": "vpn", "mode": "subtree"}, created.State)
	if said := fmt.Sprint(plan.Diagnostics); said != "[]" {
		t.Errorf("the plan says %s, want nothing", said)
	}
}

// A subtree resource that declares nothing is a guard. It is created where
// the router has nothing but ignore_keys, sends no command, stays in the
// state while the path is like that, and destroys without a command. What
// appears beside an ignored node goes; the node, what is under it and the
// nodes above it stay.
func TestResourceGuard(t *testing.T) {
	const held = `{"ipsec":{"interface":["eth0"]}}`
	h := newHarness(t, `{"vpn":{"ipsec":{"interface":["eth0"]}}}`, nil)
	args := map[string]any{"path": "vpn", "mode": "subtree", "ignore_keys": []string{"ipsec"}}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	m := modelOf(t, h.ctx, created.State)
	if m.ID.ValueString() != "vpn" || m.Path.ValueString() != "vpn" || m.Mode.ValueString() != "subtree" || len(strSet(m.Foreign)) != 0 {
		t.Errorf("the state after create: id %q, path %q, mode %q, foreign %v", m.ID, m.Path, m.Mode, strSet(m.Foreign))
	}
	if sent := h.fr.Commands(); len(sent) != 0 {
		t.Errorf("the create sent %v", sent)
	}

	// It stays in the state: the refresh and the plan change nothing.
	read := h.read(created.State)
	if read.Diagnostics.HasError() || !read.State.Raw.Equal(created.State.Raw) {
		t.Fatalf("after reading back the state changed: %v", read.Diagnostics)
	}
	if plan := h.modifyPlan(args, created.State); plan.Diagnostics.HasError() || !plan.Plan.Raw.Equal(created.State.Raw) {
		t.Errorf("the plan is not the state: %v", plan.Diagnostics)
	}

	// What appears beside the ignored node is foreign, and goes at the
	// apply; the ignored node, with what is under it, stays.
	if err := h.fr.Change([]vyosapi.Operation{{Op: "set", Path: []string{"vpn", "bgp"}}}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	read = h.read(created.State)
	if f := strSet(modelOf(t, h.ctx, read.State).Foreign); !slices.Equal(f, []string{"bgp"}) {
		t.Fatalf("foreign = %v, want bgp alone: the ignored node and what is under it are nobody's", f)
	}
	upd := h.update(args, read.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if got := h.fr.show("vpn"); got != held {
		t.Errorf("the router has %s, want the node beside the ignored one gone", got)
	}

	// Destroy takes nothing: the guard declared nothing.
	before := len(h.fr.Commands())
	if d := h.destroy(upd.State); d.Diagnostics.HasError() {
		t.Fatalf("Destroy(): %v", d.Diagnostics)
	}
	if sent := h.fr.Commands()[before:]; len(sent) != 0 {
		t.Errorf("the destroy sent %v", sent)
	}
	if got := h.fr.show("vpn"); got != held {
		t.Errorf("the router has %s after destroy, want ignore_keys left alone", got)
	}
}

// A description that changes can make more configuration foreign than the
// state holds: the state's foreign was counted against the description as it
// was. A typo in ignore_keys, or a change of the mode, would have the apply
// remove a whole section with nothing in the plan to say of it, so the plan
// warns, naming the nodes. What the state holds as foreign is the plan's to
// show, and what the old description declared is the change itself.
func TestPlanWarnsOfForeignAChangedDescriptionBrings(t *testing.T) {
	h := newHarness(t, `{"vpn":{"ipsec":{}}}`, nil)
	args := map[string]any{"path": "vpn", "mode": "subtree", "ignore_keys": []string{"ipsec"}}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	// The line the plan takes out of ignore_keys is all it shows of it; the
	// warning names what the apply would remove because of it.
	const summary = "Applying this plan removes configuration the plan does not show: ipsec"
	plan := h.modifyPlan(map[string]any{"path": "vpn", "mode": "subtree"}, created.State)
	w := plan.Diagnostics.Warnings()
	if plan.Diagnostics.HasError() || len(w) != 1 || w[0].Summary() != summary {
		t.Fatalf("the plan says %v, want one warning %q", plan.Diagnostics, summary)
	}
	if !strings.Contains(w[0].Detail(), "in ignore_keys, in the declaration, or in mode") {
		t.Errorf("the warning does not say where to look:\n%s", w[0].Detail())
	}

	// What the state holds as foreign is named by the plan, not the warning.
	if err := h.fr.Change([]vyosapi.Operation{{Op: "set", Path: []string{"vpn", "bgp"}}}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	read := h.read(created.State)
	if f := strSet(modelOf(t, h.ctx, read.State).Foreign); !slices.Equal(f, []string{"bgp"}) {
		t.Fatalf("foreign = %v after the refresh, want bgp alone", f)
	}
	plan = h.modifyPlan(map[string]any{"path": "vpn", "mode": "subtree"}, read.State)
	if w := plan.Diagnostics.Warnings(); len(w) != 1 || w[0].Summary() != summary {
		t.Fatalf("the plan says %v, want one warning of ipsec alone: bgp is named by foreign", plan.Diagnostics)
	}
	if f := strSet(plannedOf(t, h.ctx, plan.Plan).Foreign); len(f) != 0 {
		t.Errorf("the plan keeps %v as foreign, want it removed", f)
	}

	// Changing the mode to subtree measures everything under the path
	// against the declaration: what is not declared goes, and the plan says
	// so before the apply does.
	h = newHarness(t, systemStart, nil)
	created = h.create(map[string]any{"path": "system", "values": map[string]string{"host-name": "r1"}})
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	plan = h.modifyPlan(map[string]any{"path": "system", "mode": "subtree", "values": map[string]string{"host-name": "r1"}}, created.State)
	w = plan.Diagnostics.Warnings()
	if plan.Diagnostics.HasError() || len(w) != 1 ||
		w[0].Summary() != "Applying this plan removes configuration the plan does not show: domain-name, name-server" {
		t.Fatalf("the plan of the mode change says %v, want one warning of domain-name and name-server", plan.Diagnostics)
	}
}

// What the old description declared, the configuration gives up in the plan
// itself, as the line it took away; a write-only secret given up without a
// new version is taken by its kept path. Neither is warned of, and neither
// is a description that has not changed.
func TestPlanSaysNothingOfRemovalsTheConfigurationShows(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos","domain-name":"example.net"}}`, nil)
	created := h.create(map[string]any{
		"path":   "system",
		"mode":   "subtree",
		"values": map[string]string{"host-name": "vyos", "domain-name": "example.net"},
	})
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	plan := h.modifyPlan(map[string]any{"path": "system", "mode": "subtree", "values": map[string]string{"host-name": "vyos"}}, created.State)
	if w := plan.Diagnostics.Warnings(); len(w) != 0 {
		t.Errorf("the plan of a given-up declaration says %v, want nothing: the configuration shows the line", w)
	}

	// The same for a whole node given up: the removal is of the node above
	// the declared one, which the declaration never named.
	h = newHarness(t, `{"system":{"host-name":"vyos","proxy":{"port":"3128"}}}`, nil)
	created = h.create(map[string]any{
		"path":   "system",
		"mode":   "subtree",
		"values": map[string]string{"host-name": "vyos", "proxy port": "3128"},
	})
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	plan = h.modifyPlan(map[string]any{"path": "system", "mode": "subtree", "values": map[string]string{"host-name": "vyos"}}, created.State)
	if w := plan.Diagnostics.Warnings(); len(w) != 0 {
		t.Errorf("the plan of a given-up node says %v, want nothing: the configuration shows its lines", w)
	}

	h = newHarness(t, `{"system":{}}`, nil)
	created = h.create(map[string]any{
		"path":        "system",
		"mode":        "subtree",
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "1",
	})
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	plan = h.modifyPlan(map[string]any{"path": "system", "mode": "subtree", attrWOVersion: "1"}, created.State)
	if w := plan.Diagnostics.Warnings(); len(w) != 0 {
		t.Errorf("the plan of a given-up write-only secret says %v, want nothing", w)
	}
}

// A node ignored deeper down keeps the nodes above it; what appears beside
// it goes.
func TestResourceGuardIgnoresANodeDeeperDown(t *testing.T) {
	const held = `{"ipsec":{"interface":["eth0"]}}`
	h := newHarness(t, `{"vpn":{"ipsec":{"interface":["eth0"]}}}`, nil)
	args := map[string]any{"path": "vpn", "mode": "subtree", "ignore_keys": []string{"ipsec interface"}}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	if err := h.fr.Change([]vyosapi.Operation{{Op: "set", Path: []string{"vpn", "ipsec", "disable-uniqreqids"}}}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	read := h.read(created.State)
	if f := strSet(modelOf(t, h.ctx, read.State).Foreign); !slices.Equal(f, []string{"ipsec disable-uniqreqids"}) {
		t.Fatalf("foreign = %v, want ipsec disable-uniqreqids alone: the ignored node and its parent are nobody's", f)
	}
	upd := h.update(args, read.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if got := h.fr.show("vpn"); got != held {
		t.Errorf("the router has %s, want the node beside the ignored one gone and its parent kept", got)
	}
}

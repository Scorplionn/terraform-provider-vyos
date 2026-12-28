// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/Scorplionn/terraform-provider-vyos/internal/converge"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyosapi"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyossecret"
)

// These tests run the resource as Terraform does, protocol aside: Configure,
// schema, CRUD and ImportState on real tfsdk values. Terraform's own plan
// and state handling is not covered.

// harness is the provider and the resource wired to a fake router.
type harness struct {
	t   *testing.T
	ctx context.Context
	fr  *fakeAPI
	rt  *router
	res *configTreeResource
	sch rschema.Schema
	// warnings is what Configure had to say.
	warnings []string
}

// configureProvider runs the provider's Configure against the fake router.
func configureProvider(t *testing.T, fr *fakeAPI, in map[string]any) *provider.ConfigureResponse {
	t.Helper()
	withoutVYOSEnv(t)
	ctx := context.Background()
	p := New("test")()
	var ps provider.SchemaResponse
	p.Schema(ctx, provider.SchemaRequest{}, &ps)
	if ps.Diagnostics.HasError() {
		t.Fatalf("provider schema: %v", ps.Diagnostics)
	}
	ty := ps.Schema.Type().TerraformType(ctx).(tftypes.Object)
	// Defaults every test needs; a nil in args omits the argument, as a
	// user would.
	args := map[string]any{"url": fr.srv.URL, "key": "k", "ca_cert_pem": string(fr.ca())}
	for k, v := range in {
		if v == nil {
			delete(args, k)
			continue
		}
		args[k] = v
	}
	values := map[string]tftypes.Value{}
	for name, at := range ty.AttributeTypes {
		v, given := args[name]
		if !given {
			values[name] = tftypes.NewValue(at, nil)
			continue
		}
		val := valueOf(at, v)
		values[name] = val
	}
	resp := &provider.ConfigureResponse{}
	p.Configure(ctx, provider.ConfigureRequest{
		Config:           tfsdk.Config{Schema: ps.Schema, Raw: tftypes.NewValue(ty, values)},
		TerraformVersion: "1.11.0",
	}, resp)
	return resp
}

// newHarness wires the resource to the provider on a fake router that runs
// the given VyOS version.
func newHarnessAt(t *testing.T, conf, version string, args map[string]any) *harness {
	t.Helper()
	h := &harness{t: t, ctx: context.Background(), fr: newFakeRouterAt(t, conf, version)}
	pc := configureProvider(t, h.fr, args)
	if pc.ResourceData == nil {
		t.Fatalf("provider not configured: %v", pc.Diagnostics)
	}
	for _, w := range pc.Diagnostics.Warnings() {
		h.warnings = append(h.warnings, w.Summary()+": "+w.Detail())
	}
	h.rt = pc.ResourceData.(*router)

	h.res = &configTreeResource{}
	var rs resource.SchemaResponse
	h.res.Schema(h.ctx, resource.SchemaRequest{}, &rs)
	if rs.Diagnostics.HasError() {
		t.Fatalf("resource schema: %v", rs.Diagnostics)
	}
	h.sch = rs.Schema
	var rc resource.ConfigureResponse
	h.res.Configure(h.ctx, resource.ConfigureRequest{ProviderData: h.rt}, &rc)
	if rc.Diagnostics.HasError() {
		t.Fatalf("resource not configured: %v", rc.Diagnostics)
	}
	return h
}

func newHarness(t *testing.T, conf string, args map[string]any) *harness {
	return newHarnessAt(t, conf, "1.5.1", args)
}

// value makes the resource's Terraform value out of Go values; unset is
// null. In a plan, computed attributes are unknown, defaults are applied,
// and write-only attributes stay null, as Terraform keeps them out of
// plans; the resource reads them from the configuration.
func (h *harness) value(args map[string]any, plan bool) tftypes.Value {
	h.t.Helper()
	ty := h.sch.Type().TerraformType(h.ctx).(tftypes.Object)
	values := map[string]tftypes.Value{}
	for name, at := range ty.AttributeTypes {
		v, given := args[name]
		switch {
		case plan && h.sch.Attributes[name].IsWriteOnly():
			values[name] = tftypes.NewValue(at, nil)
			continue
		case name == "id" || name == attrForeign:
			if plan {
				values[name] = tftypes.NewValue(at, tftypes.UnknownValue)
			} else {
				values[name] = tftypes.NewValue(at, nil)
			}
			continue
		case name == attrMode && plan && !given:
			values[name] = tftypes.NewValue(at, string(converge.Declared))
			continue
		case !given || v == nil:
			values[name] = tftypes.NewValue(at, nil)
			continue
		}
		values[name] = valueOf(at, v)
	}
	return tftypes.NewValue(ty, values)
}

// configValue is the value as the configuration has it.
func (h *harness) configValue(args map[string]any) tftypes.Value {
	return h.value(args, false)
}

// planValue is the value as the plan has it.
func (h *harness) planValue(args map[string]any) tftypes.Value {
	return h.value(args, true)
}

// modifyPlan runs ModifyPlan as Terraform would: plan from args, computed attributes from the state.
func (h *harness) modifyPlan(args map[string]any, state tfsdk.State) *resource.ModifyPlanResponse {
	h.t.Helper()
	ty := h.sch.Type().TerraformType(h.ctx).(tftypes.Object)
	var plan, prior map[string]tftypes.Value
	if err := h.planValue(args).As(&plan); err != nil {
		h.t.Fatalf("the values of the plan: %v", err)
	}
	if err := state.Raw.As(&prior); err != nil {
		h.t.Fatalf("the values of the state: %v", err)
	}
	// Computed attributes the configuration leaves out come from the state;
	// of a resource that has no state yet there is nothing to take.
	for name := range plan {
		if given, set := args[name]; h.sch.Attributes[name].IsComputed() && (!set || given == nil) {
			if held, ok := prior[name]; ok {
				plan[name] = held
			}
		}
	}
	// The framework hands ModifyPlan the plan it has built, and reads the
	// response's plan as the final one: write into the same value, or the
	// changes made here would not reach the response.
	planRaw := tftypes.NewValue(ty, plan)
	resp := &resource.ModifyPlanResponse{
		Plan: tfsdk.Plan{Schema: h.sch, Raw: planRaw},
	}
	h.res.ModifyPlan(h.ctx, resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: h.sch, Raw: h.configValue(args)},
		State:  state,
		Plan:   tfsdk.Plan{Schema: h.sch, Raw: planRaw},
	}, resp)
	return resp
}

// nullState is the empty state the framework hands a resource.
func (h *harness) nullState() tfsdk.State {
	return tfsdk.State{Schema: h.sch, Raw: tftypes.NewValue(h.sch.Type().TerraformType(h.ctx), nil)}
}

// create runs Create with the configuration and the plan made from args.
func (h *harness) create(args map[string]any) *resource.CreateResponse {
	resp := &resource.CreateResponse{State: h.nullState()}
	h.res.Create(h.ctx, resource.CreateRequest{
		Config: tfsdk.Config{Schema: h.sch, Raw: h.configValue(args)},
		Plan:   tfsdk.Plan{Schema: h.sch, Raw: h.planValue(args)},
	}, resp)
	return resp
}

func (h *harness) read(state tfsdk.State) *resource.ReadResponse {
	resp := &resource.ReadResponse{State: h.nullState()}
	h.res.Read(h.ctx, resource.ReadRequest{State: state}, resp)
	return resp
}

func (h *harness) update(args map[string]any, state tfsdk.State) *resource.UpdateResponse {
	resp := &resource.UpdateResponse{State: h.nullState()}
	h.res.Update(h.ctx, resource.UpdateRequest{
		Config: tfsdk.Config{Schema: h.sch, Raw: h.configValue(args)},
		Plan:   tfsdk.Plan{Schema: h.sch, Raw: h.planValue(args)},
		State:  state,
	}, resp)
	return resp
}

func (h *harness) destroy(state tfsdk.State) *resource.DeleteResponse {
	resp := &resource.DeleteResponse{}
	h.res.Delete(h.ctx, resource.DeleteRequest{State: state}, resp)
	return resp
}

// import runs ImportState and, as Terraform does right after, Read.
func (h *harness) imported(id string) *resource.ImportStateResponse {
	resp := &resource.ImportStateResponse{State: h.nullState()}
	h.res.ImportState(h.ctx, resource.ImportStateRequest{ID: id}, resp)
	if resp.Diagnostics.HasError() {
		return resp
	}
	rr := h.read(resp.State)
	resp.Diagnostics.Append(rr.Diagnostics...)
	resp.State = rr.State
	return resp
}

func (h *harness) validate(args map[string]any) *resource.ValidateConfigResponse {
	resp := &resource.ValidateConfigResponse{}
	h.res.ValidateConfig(h.ctx, resource.ValidateConfigRequest{
		Config: tfsdk.Config{Schema: h.sch, Raw: h.configValue(args)},
	}, resp)
	return resp
}

// modelOf reads the state as the resource writes it.
func modelOf(t *testing.T, ctx context.Context, s tfsdk.State) configTreeModel {
	t.Helper()
	var m configTreeModel
	if d := s.Get(ctx, &m); d.HasError() {
		t.Fatalf("state does not fit the model: %v", d)
	}
	return m
}

func strMap(m types.Map) map[string]string {
	out := map[string]string{}
	for k, v := range m.Elements() {
		out[k] = v.(types.String).ValueString()
	}
	return out
}

func listMap(m types.Map) map[string][]string {
	out := map[string][]string{}
	for k, v := range m.Elements() {
		var values []string
		_ = v.(types.Set).ElementsAs(context.Background(), &values, false)
		out[k] = values
	}
	return out
}

func strSet(s types.Set) []string {
	var out []string
	for _, v := range s.Elements() {
		out = append(out, v.(types.String).ValueString())
	}
	sort.Strings(out)
	return out
}

const systemStart = `{"system":{"host-name":"vyos","name-server":["1.1.1.1","8.8.8.8"],"domain-name":"example.net"}}`

var systemArgs = map[string]any{
	"path":   "system",
	"values": map[string]string{"host-name": "r1"},
	"lists":  map[string][]string{"name-server": {"9.9.9.9"}},
}

func TestResourceCreateWritesOneCommitAndKeepsTheRest(t *testing.T) {
	h := newHarness(t, systemStart, nil)
	resp := h.create(systemArgs)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", resp.Diagnostics)
	}
	m := modelOf(t, h.ctx, resp.State)
	if m.ID.ValueString() != "system" || m.Path.ValueString() != "system" || m.Mode.ValueString() != "declared" {
		t.Errorf("ID %q, path %q, mode %q", m.ID, m.Path, m.Mode)
	}
	if v := strMap(m.Values); len(v) != 1 || v["host-name"] != "r1" {
		t.Errorf("values = %v", v)
	}
	if l := listMap(m.Lists); len(l["name-server"]) != 1 || l["name-server"][0] != "9.9.9.9" {
		t.Errorf("lists = %v", l)
	}
	if len(strSet(m.Foreign)) != 0 {
		t.Errorf("foreign = %v in declared mode", strSet(m.Foreign))
	}
	if !m.SecretsWO.IsNull() {
		t.Error("write-only secrets are in the state")
	}
	if got := h.fr.show("system"); got != `{"domain-name":"example.net","host-name":"r1","name-server":["9.9.9.9"]}` {
		t.Errorf("the router has %s: what is not declared must stay", got)
	}
	if got := h.fr.Commands(); strings.Join(got, ";") != "delete system name-server 1.1.1.1;delete system name-server 8.8.8.8;set system host-name r1;set system name-server 9.9.9.9" {
		t.Errorf("the router got %v", got)
	}
}

func TestResourceReadDoesNotDriftFromItself(t *testing.T) {
	// A successful apply must plan empty: reading back must reproduce the state.
	h := newHarness(t, systemStart, nil)
	created := h.create(systemArgs)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	read := h.read(created.State)
	if read.Diagnostics.HasError() {
		t.Fatalf("Read(): %v", read.Diagnostics)
	}
	if !read.State.Raw.Equal(created.State.Raw) {
		m1, m2 := modelOf(t, h.ctx, created.State), modelOf(t, h.ctx, read.State)
		t.Errorf("after reading back the state changed:\n  values %v → %v\n  lists %v → %v\n  flags %v → %v\n  foreign %v → %v",
			m1.Values, m2.Values, m1.Lists, m2.Lists, m1.Flags, m2.Flags, m1.Foreign, m2.Foreign)
	}
}

func TestResourceReadSeesWhatChangedOnTheRouter(t *testing.T) {
	h := newHarness(t, systemStart, nil)
	created := h.create(systemArgs)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	// Someone changed the host name and took the name servers away.
	if err := h.fr.Change([]vyosapi.Operation{
		{Op: "set", Path: []string{"system", "host-name"}, Value: "r2"},
		{Op: "delete", Path: []string{"system", "name-server"}},
	}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	m := modelOf(t, h.ctx, h.read(created.State).State)
	if v := strMap(m.Values); v["host-name"] != "r2" {
		t.Errorf("values = %v, want the router's host name r2", v)
	}
	if l := listMap(m.Lists); len(l["name-server"]) != 0 {
		t.Errorf("lists = %v, want no name server", l)
	}

	// Applying the declaration again brings the router back.
	upd := h.update(systemArgs, h.read(created.State).State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if got := h.fr.show("system"); got != `{"domain-name":"example.net","host-name":"r1","name-server":["9.9.9.9"]}` {
		t.Errorf("the router has %s", got)
	}
}

func TestResourceDeleteTakesOnlyWhatItDeclared(t *testing.T) {
	h := newHarness(t, systemStart, nil)
	created := h.create(systemArgs)
	if d := h.destroy(created.State); d.Diagnostics.HasError() {
		t.Fatalf("Delete(): %v", d.Diagnostics)
	}
	if got := h.fr.show("system"); got != `{"domain-name":"example.net"}` {
		t.Errorf("the router has %s: domain-name was never the resource's", got)
	}
	// Deleting again, or deleting what is gone already, is nothing.
	if d := h.destroy(created.State); d.Diagnostics.HasError() {
		t.Errorf("Delete() of what is gone: %v", d.Diagnostics)
	}
}

func TestResourceSubtree(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	args := map[string]any{
		"path":        "system",
		"mode":        "subtree",
		"values":      map[string]string{"host-name": "r1"},
		"ignore_keys": []string{"domain-name"},
	}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	if got := h.fr.show("system"); got != `{"host-name":"r1"}` {
		t.Errorf("the router has %s", got)
	}

	// A node that is nobody's, and one that is ignored.
	if err := h.fr.Change([]vyosapi.Operation{
		{Op: "set", Path: []string{"system", "time-zone"}, Value: "UTC"},
		{Op: "set", Path: []string{"system", "domain-name"}, Value: "example.net"},
	}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	m := modelOf(t, h.ctx, h.read(created.State).State)
	if f := strSet(m.Foreign); len(f) != 1 || f[0] != "time-zone" {
		t.Errorf("foreign = %v, want time-zone alone: domain-name is ignored", f)
	}
	upd := h.update(args, h.read(created.State).State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if got := h.fr.show("system"); got != `{"domain-name":"example.net","host-name":"r1"}` {
		t.Errorf("the router has %s: time-zone removed, domain-name kept", got)
	}
}

// Measured on a router: it orders a node's values itself, and order in the
// state broke every apply. A list is a set.
func TestResourceListsAreASet(t *testing.T) {
	h := newHarness(t, systemStart, nil)
	lists, ok := h.sch.Type().TerraformType(h.ctx).(tftypes.Object).AttributeTypes[attrLists].(tftypes.Map)
	if !ok {
		t.Fatalf("lists is %s, want a map", h.sch.Type().TerraformType(h.ctx).(tftypes.Object).AttributeTypes[attrLists])
	}
	if _, isSet := lists.ElementType.(tftypes.Set); !isSet {
		t.Fatalf("the values of a list are %s, want a set", lists.ElementType)
	}
	args := map[string]any{"path": "system", "lists": map[string][]string{"name-server": {"8.8.8.8", "1.1.1.1"}}}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	// The router already has both, in an order of its own: nothing to send.
	if sent := h.fr.Commands(); len(sent) != 0 {
		t.Errorf("the router got %q, want nothing: the values are all there", sent)
	}
	if got := listMap(modelOf(t, h.ctx, created.State).Lists)["name-server"]; !slices.Equal(got, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Errorf("name-server = %v in the state, want both values", got)
	}

	// The other order in the configuration is the same set.
	args["lists"] = map[string][]string{"name-server": {"1.1.1.1", "8.8.8.8"}}
	upd := h.update(args, created.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if sent := h.fr.Commands(); len(sent) != 0 {
		t.Errorf("the router got %q, want nothing: the order means nothing", sent)
	}

	// So is the router's own new order.
	if err := h.fr.Change([]vyosapi.Operation{
		{Op: "delete", Path: []string{"system", "name-server"}},
		{Op: "set", Path: []string{"system", "name-server"}, Value: "8.8.8.8"},
		{Op: "set", Path: []string{"system", "name-server"}, Value: "1.1.1.1"},
	}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	read := h.read(upd.State)
	if read.Diagnostics.HasError() {
		t.Fatalf("Read(): %v", read.Diagnostics)
	}
	if !read.State.Raw.Equal(upd.State.Raw) || len(h.fr.Commands()) != 0 {
		t.Errorf("the router's order changed the state:\n%v\n%v", upd.State.Raw, read.State.Raw)
	}
	// A value that is not there any more is a change, as ever.
	if err := h.fr.Change([]vyosapi.Operation{{Op: "delete", Path: []string{"system", "name-server", "8.8.8.8"}}}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	upd = h.update(args, h.read(upd.State).State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if sent := h.fr.Commands(); !slices.Equal(sent, []string{"set system name-server 8.8.8.8"}) {
		t.Errorf("the router got %q, want the missing value back", sent)
	}
}

func TestResourceRefusesToCreateSubtreeOverForeignConfiguration(t *testing.T) {
	h := newHarness(t, `{"system":{"domain-name":"example.net"}}`, nil)
	resp := h.create(map[string]any{"path": "system", "mode": "subtree", "values": map[string]string{"host-name": "r1"}})
	if !resp.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(resp.Diagnostics), "Configuration is already there") {
		t.Fatalf("Create() = %v, want it refused", resp.Diagnostics)
	}
	if !strings.Contains(fmt.Sprint(resp.Diagnostics), "terraform import vyos_config_tree.<name> system") {
		t.Errorf("the error does not say how to import: %v", resp.Diagnostics)
	}
	if got := h.fr.show("system"); got != `{"domain-name":"example.net"}` {
		t.Errorf("a refused create changed the router: %s", got)
	}
	if len(h.fr.Commands()) != 0 {
		t.Errorf("a refused create sent %v", h.fr.Commands())
	}
}

func TestResourceWriteOnlySecrets(t *testing.T) {
	h := newHarness(t, `{"system":{}}`, nil)
	args := map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "1",
	}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	if strings.Contains(fmt.Sprintf("%#v", created.State.Raw), "one-secret") {
		t.Error("the write-only secret is in the state")
	}
	if !modelOf(t, h.ctx, created.State).SecretsWO.IsNull() {
		t.Error("secrets_wo is not null in the state")
	}
	// The state keeps the paths the secrets were set at, not their values.
	if f := strSet(modelOf(t, h.ctx, created.State).SecretsWOKeys); len(f) != 1 || f[0] != "host-name" {
		t.Errorf("the paths of the write-only secrets = %v, want [host-name]", f)
	}
	if got := h.fr.show("system"); got != `{"host-name":"one-secret"}` {
		t.Errorf("the router has %s: the secret was not sent", got)
	}

	// The state keeps a salted digest of what the router holds, not the
	// value: too slow to check a guessed value against.
	if d := strMap(modelOf(t, h.ctx, created.State).SecretsWODigests); len(d) != 1 || !strings.HasPrefix(d["host-name"], "v1:") {
		t.Errorf("the digests of the write-only secrets = %v, want one of host-name", d)
	}

	// The node was taken away: the plan warns, and the update sets the
	// secret back without a new version, with the rest of the change.
	state := created.State
	if err := h.fr.Change([]vyosapi.Operation{{Op: "delete", Path: []string{"system", "host-name"}}}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	before := len(h.fr.Commands())
	if read := h.read(state); read.Diagnostics.HasError() {
		t.Errorf("a refresh over a changed secret fails: %v", read.Diagnostics)
	}
	args["values"] = map[string]string{"domain-name": "example.net"}
	plan := h.modifyPlan(args, state)
	if w := plan.Diagnostics.Warnings(); plan.Diagnostics.HasError() || len(w) != 1 ||
		w[0].Summary() != `Write-only secrets under "system" were changed on the router and will be set again: host-name` {
		t.Fatalf("the plan over a changed secret says %s, want one warning naming the node", fmt.Sprint(plan.Diagnostics))
	}
	upd := h.update(args, state)
	if upd.Diagnostics.HasError() {
		t.Fatalf("the update over a changed secret fails: %v", upd.Diagnostics)
	}
	if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"set system domain-name example.net", "set system host-name one-secret"}) {
		t.Errorf("the router got %v, want the name and the secret set back", sent)
	}
	requirePlanned(t, plan.Plan, upd.State)

	// A new version resends the secret, as it always did; its plan goes
	// through either way.
	args[attrWOVersion] = "2"
	if plan := h.modifyPlan(args, upd.State); plan.Diagnostics.HasError() {
		t.Errorf("the plan that sends the secret again fails: %v", plan.Diagnostics)
	}
	before = len(h.fr.Commands())
	upd = h.update(args, upd.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"set system host-name one-secret"}) {
		t.Errorf("the router got %v, want the secret sent again", sent)
	}

	// An undeclared secret goes at the next sending, by its kept path, unchecked.
	args["secrets_wo"] = map[string]string{"proxy password": "other-secret"}
	args[attrWOVersion] = "3"
	before = len(h.fr.Commands())
	upd = h.update(args, upd.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"delete system host-name", "set system proxy password other-secret"}) {
		t.Errorf("the router got %v, want the old secret taken and the new one sent", sent)
	}
	if f := strSet(modelOf(t, h.ctx, upd.State).SecretsWOKeys); len(f) != 1 || f[0] != "proxy password" {
		t.Errorf("the paths of the write-only secrets = %v, want [proxy password]", f)
	}
	if strings.Contains(fmt.Sprintf("%#v", upd.State.Raw), "other-secret") {
		t.Error("the new write-only secret is in the state")
	}
	// The digest of the secret that went went with it.
	if d := strMap(modelOf(t, h.ctx, upd.State).SecretsWODigests); len(d) != 1 || !strings.HasPrefix(d["proxy password"], "v1:") {
		t.Errorf("the digests of the write-only secrets = %v, want one of proxy password alone", d)
	}
	if read := h.read(upd.State); read.Diagnostics.HasError() {
		t.Errorf("Read() after the secrets were sent: %v", read.Diagnostics)
	}

	// Destroy removes by the kept paths alone; the fake's API keys stay,
	// as a real router's do.
	if d := h.destroy(upd.State); d.Diagnostics.HasError() {
		t.Fatalf("Destroy(): %v", d.Diagnostics)
	}
	if got := string(h.fr.Config()); got != `{"service":{"https":{"api":{"keys":{"id":{"provider":{"key":"k"}}}}}}}` {
		t.Errorf("after destroy the router has %s", got)
	}
}

func TestResourceSubtreeKeepsItsSecretAndEmptyFlags(t *testing.T) {
	h := newHarness(t, `{"system":{}}`, nil)
	args := map[string]any{
		"path":        "system",
		"mode":        "subtree",
		"flags":       []string{},
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "1",
	}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	if modelOf(t, h.ctx, created.State).Flags.IsNull() {
		t.Error("flags = [] became null in the state")
	}

	// A change that sends no secret leaves the secret where it is.
	args["values"] = map[string]string{"domain-name": "example.net"}
	before := len(h.fr.Commands())
	upd := h.update(args, created.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"set system domain-name example.net"}) {
		t.Errorf("the router got %v, want the name alone", sent)
	}
	if f := strSet(modelOf(t, h.ctx, upd.State).Foreign); len(f) != 0 {
		t.Errorf("foreign = %v, want none", f)
	}
}

// A secret lost on its own, with an empty plan: it is resent until the
// router holds it.
func TestResourceWriteOnlySecretLostOnItsOwnIsSentAgain(t *testing.T) {
	h := newHarness(t, `{"system":{}}`, nil)
	h.fr.DropNext(1)
	created := h.create(map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "1",
	})
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	if sent := h.fr.Commands(); !slices.Equal(sent, []string{"set system host-name one-secret", "set system host-name one-secret"}) {
		t.Errorf("the router got %q, want the secret sent twice: the first commit was lost", sent)
	}
	if got := h.fr.show("system"); got != `{"host-name":"one-secret"}` {
		t.Errorf("the router has %s", got)
	}
}

// An SNMPv3 passphrase is kept by the router as an engine-id key, not a
// hash; it is checked as such, with the user's auth type.
func TestResourceWriteOnlySecretTheRouterMakesAnSNMPv3KeyOf(t *testing.T) {
	const (
		auth  = "user monitor auth plaintext-password"
		priv  = "user monitor privacy plaintext-password"
		start = `{"service":{"snmp":{"v3":{"engineid":"000000000000000000000002"}}}}`
	)
	// The router's own keys for the passphrase maplesyrup: MD5, and SHA-1 for auth type sha.
	keys := map[string]string{"md5": "526f5eed9fcce26f8964c2930787d82b", "sha": "6695febc9288e36282235fc7151f128497b38f3f"}
	for authType, key := range keys {
		h := newHarness(t, start, nil)
		for _, p := range []string{auth, priv} {
			if err := h.fr.Rewrite("service snmp v3 "+p, "service snmp v3 "+strings.Replace(p, "plaintext-password", "encrypted-password", 1)); err != nil {
				t.Fatalf("Rewrite() error: %v", err)
			}
		}
		created := h.create(map[string]any{
			"path":  "service snmp v3",
			"lists": map[string][]string{"user": {"monitor"}},
			"values": map[string]string{
				"user monitor auth type": authType,
				"user monitor group":     "readonly",
			},
			"secrets_wo":  map[string]string{auth: "maplesyrup", priv: "maplesyrup"},
			attrWOVersion: "1",
		})
		if created.Diagnostics.HasError() {
			t.Fatalf("Create() with auth type %s: %v", authType, created.Diagnostics)
		}
		if w := created.Diagnostics.Warnings(); len(w) != 0 {
			t.Errorf("Create() with auth type %s warns %v, want the keys checked", authType, w)
		}
		shown := h.fr.show("service snmp v3 user monitor")
		if strings.Contains(shown, "maplesyrup") {
			t.Error("a passphrase is on the router as it was sent")
		}
		var user map[string]any
		if err := json.Unmarshal([]byte(shown), &user); err != nil {
			t.Fatalf("the router shows %s", shown)
		}
		for _, node := range []string{"auth", "privacy"} {
			if got := user[node].(map[string]any)["encrypted-password"]; got != key {
				t.Errorf("with auth type %s the %s key = %v, want the router's %s", authType, node, got, key)
			}
		}
		if d := strMap(modelOf(t, h.ctx, created.State).SecretsWODigests); len(d) != 2 || d[auth] == "" || d[priv] == "" {
			t.Errorf("the digests of the write-only secrets = %v, want one of each passphrase", d)
		}
		if d := h.destroy(created.State); d.Diagnostics.HasError() {
			t.Fatalf("Destroy(): %v", d.Diagnostics)
		}
		if got := string(h.fr.Config()); got != `{"service":{"https":{"api":{"keys":{"id":{"provider":{"key":"k"}}}}},"snmp":{"v3":{"engineid":"000000000000000000000002"}}}}` {
			t.Errorf("after destroy the router has %s", got)
		}
	}
}

// keepsHashOf checks the router shows only the hash of the password sent.
func keepsHashOf(t *testing.T, h *harness, user, password string) {
	t.Helper()
	var authentication map[string]any
	shown := h.fr.show("system login user " + user + " authentication")
	if err := json.Unmarshal([]byte(shown), &authentication); err != nil || len(authentication) != 1 {
		t.Fatalf("the router shows %s under %s's authentication, want the hash alone", shown, user)
	}
	hash, _ := authentication["encrypted-password"].(string)
	if matches, known := vyossecret.SHA512CryptMatches(password, hash); !known || !matches {
		t.Errorf("the router keeps %q under %s's encrypted-password, want the hash of the password sent", hash, user)
	}
}

// Measured on a router: the commit replaces plaintext-password with a hash
// beside where it was. The secret is sent, never compared; the hash it made
// is the resource's to remove with the secret.
func TestResourceWriteOnlySecretTheRouterRewrites(t *testing.T) {
	const (
		plain     = "user standuser authentication plaintext-password"
		hash      = "user standuser authentication encrypted-password"
		withAdmin = `{"system":{"login":{"user":{"admin":{}}}}}`
	)
	rewrite := func(h *harness) {
		t.Helper()
		if err := h.fr.Rewrite("system login "+plain, "system login "+hash); err != nil {
			t.Fatalf("Rewrite() error: %v", err)
		}
	}
	args := func(mode string) map[string]any {
		a := map[string]any{
			"path":        "system login",
			"secrets_wo":  map[string]string{plain: "s3cret"},
			attrWOVersion: "1",
		}
		if mode == "subtree" {
			a["mode"] = mode
			a["lists"] = map[string][]string{"user": {"standuser"}}
		} else {
			a["flags"] = []string{"user standuser"}
			a["values"] = map[string]string{"user standuser full-name": "Stand User"}
		}
		return a
	}

	// Declared: sent once, with the first plan, and never again.
	h := newHarness(t, withAdmin, nil)
	rewrite(h)
	created := h.create(args(""))
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	// The router keeps the hash of the password, never the password.
	keepsHashOf(t, h, "standuser", "s3cret")
	if got := h.fr.show("system login"); !strings.HasPrefix(got, `{"user":{"admin":{},"standuser":{"authentication":{"encrypted-password":"$6$rounds=1000$`) || !strings.HasSuffix(got, `"},"full-name":"Stand User"}}}`) {
		t.Errorf("the router has %s", got)
	}
	want := []string{"set system login user standuser", "set system login user standuser full-name Stand User",
		"set system login " + plain + " s3cret"}
	if sent := h.fr.Commands(); !slices.Equal(sent, want) {
		t.Errorf("the router got %q, want %q", sent, want)
	}
	if strings.Contains(fmt.Sprintf("%v", created.State.Raw), "s3cret") {
		t.Error("the secret is in the state")
	}
	read := h.read(created.State)
	if read.Diagnostics.HasError() {
		t.Fatalf("Read(): %v", read.Diagnostics)
	}
	if !read.State.Raw.Equal(created.State.Raw) || len(h.fr.Commands()) != len(want) {
		t.Errorf("a refresh changed the state or the router:\n%v\n%q", read.State.Raw, h.fr.Commands())
	}

	// Destroy takes the user, hash and all: one command.
	if d := h.destroy(created.State); d.Diagnostics.HasError() {
		t.Fatalf("Destroy(): %v", d.Diagnostics)
	}
	if got := string(h.fr.Config()); got != `{"service":{"https":{"api":{"keys":{"id":{"provider":{"key":"k"}}}}}},"system":{"login":{"user":{"admin":{}}}}}` {
		t.Errorf("after destroy the router has %s", got)
	}
	if sent := h.fr.Commands()[len(want):]; !slices.Equal(sent, []string{"delete system login user standuser"}) {
		t.Errorf("destroy sent %q, want the user gone in one command", sent)
	}

	// A secret no longer declared takes its hash with it.
	h = newHarness(t, withAdmin, nil)
	rewrite(h)
	created = h.create(args(""))
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	before := len(h.fr.Commands())
	a := args("")
	delete(a, "secrets_wo")
	a[attrWOVersion] = "2"
	upd := h.update(a, created.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"delete system login user standuser authentication"}) {
		t.Errorf("the router got %q, want the hash's node gone", sent)
	}
	if got := h.fr.show("system login user standuser"); got != `{"full-name":"Stand User"}` {
		t.Errorf("the user is %s, want no password", got)
	}
	if f := strSet(modelOf(t, h.ctx, upd.State).SecretsWOKeys); len(f) != 0 {
		t.Errorf("the paths of the write-only secrets = %v, want none", f)
	}

	// Subtree: the hash is what came of the declaration, not a stranger's.
	h = newHarness(t, `{}`, nil)
	rewrite(h)
	created = h.create(args("subtree"))
	if created.Diagnostics.HasError() {
		t.Fatalf("Create() in subtree mode: %v", created.Diagnostics)
	}
	keepsHashOf(t, h, "standuser", "s3cret")
	if got := h.fr.show("system login"); !strings.HasPrefix(got, `{"user":{"standuser":{"authentication":{"encrypted-password":"$6$rounds=1000$`) || !strings.HasSuffix(got, `"}}}}`) {
		t.Errorf("the router has %s", got)
	}
	m := modelOf(t, h.ctx, created.State)
	if f := strSet(m.Foreign); len(f) != 0 {
		t.Errorf("foreign = %v, want nothing: the hash is no stranger's", f)
	}
	if n := len(h.fr.Commands()); n != 2 {
		t.Errorf("the router got %q, want the user and the password once", h.fr.Commands())
	}
	if d := h.destroy(created.State); d.Diagnostics.HasError() {
		t.Fatalf("Destroy(): %v", d.Diagnostics)
	}
	if got := string(h.fr.Config()); got != `{"service":{"https":{"api":{"keys":{"id":{"provider":{"key":"k"}}}}}}}` {
		t.Errorf("after destroy the router has %s", got)
	}
}

func TestResourceSecretsAreKeptApartFromValues(t *testing.T) {
	h := newHarness(t, systemStart, nil)
	args := map[string]any{
		"path":    "system",
		"secrets": map[string]string{"host-name": "r1"},
		"values":  map[string]string{"domain-name": "example.org"},
	}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	m := modelOf(t, h.ctx, created.State)
	if v, s := strMap(m.Values), strMap(m.Secrets); len(v) != 1 || v["domain-name"] != "example.org" || len(s) != 1 || s["host-name"] != "r1" {
		t.Errorf("values %v, secrets %v", v, s)
	}
	// Sensitivity is in the schema; the state holds the value as it is.
	if !h.sch.Attributes[attrSecrets].IsSensitive() {
		t.Error("secrets are not marked sensitive in the schema")
	}
	if !h.sch.Attributes[attrSecretsWO].IsSensitive() || !h.sch.Attributes[attrSecretsWO].IsWriteOnly() {
		t.Error("secrets_wo is not marked sensitive and write-only in the schema")
	}
	if h.sch.Attributes[attrSecrets].IsWriteOnly() {
		t.Error("secrets are marked write-only: they are kept, to compare with the router")
	}
}

func TestResourceImport(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos","name-server":["1.1.1.1"],"login":{"user":{"admin":{"level":"admin"}}}}}`, nil)
	m := modelOf(t, h.ctx, h.imported("system").State)
	if m.Path.ValueString() != "system" || m.Mode.ValueString() != "declared" || m.ID.ValueString() != "system" {
		t.Errorf("path %q, mode %q, id %q", m.Path, m.Mode, m.ID)
	}
	if v := strMap(m.Values); len(v) != 2 || v["host-name"] != "vyos" || v["login user admin level"] != "admin" {
		t.Errorf("values = %v", v)
	}
	if l := listMap(m.Lists); len(l["name-server"]) != 1 {
		t.Errorf("lists = %v", l)
	}
	// The whole configuration is imported as root.
	h = newHarness(t, `{"interfaces":{"dummy":{"dum0":{}}}}`, nil)
	m = modelOf(t, h.ctx, h.imported(rootID).State)
	if !m.Path.IsNull() && m.Path.ValueString() != "" || m.ID.ValueString() != rootID {
		t.Errorf("path %q, id %q", m.Path, m.ID)
	}
	// The fake's seeded API key is a secret: its value is nowhere, its path
	// is in secrets_wo_keys, and a digest of what the router holds is kept.
	if v := strMap(m.Values); len(v) != 0 {
		t.Errorf("values = %v, want none: the key is a secret", v)
	}
	if f := strSet(m.SecretsWOKeys); !slices.Equal(f, []string{"service https api keys id provider key"}) {
		t.Errorf("secrets_wo_keys = %v, want the key's path", f)
	}
	if d := strMap(m.SecretsWODigests); len(d) != 1 || d["service https api keys id provider key"] == "" {
		t.Errorf("secrets_wo_digests = %v, want one of the key", d)
	}
	if !m.SecretsWO.IsNull() || !m.SecretsWOVersion.IsNull() {
		t.Errorf("secrets_wo %v, secrets_wo_version %v, want both null: nothing was sent", m.SecretsWO, m.SecretsWOVersion)
	}
	// interfaces dummy is a tag node; its bare value belongs to its list, not to flags.
	if l := listMap(m.Lists); len(l) != 2 || len(l["interfaces dummy"]) != 1 || l["interfaces dummy"][0] != "dum0" || len(l["service https api keys id"]) != 1 || l["service https api keys id"][0] != "provider" {
		t.Errorf("lists = %v, want interfaces dummy = [dum0] and the keys id = [provider]", l)
	}
	if f := strSet(m.Flags); len(f) != 0 {
		t.Errorf("flags = %v, want none", f)
	}
}

// Import must match what create would write, or every later plan changes
// what it should leave alone.
func TestResourceImportsWhatCreateWouldWrite(t *testing.T) {
	tests := []struct {
		name   string
		router string // what the router has, to be imported
		args   map[string]any
	}{
		{"a leaf, a multi node and a node that is only there",
			`{"system":{"host-name":"vyos","name-server":["1.1.1.1"],"console":{"powersave":{}}}}`,
			map[string]any{"path": "system",
				"values": map[string]string{"host-name": "vyos"},
				"lists":  map[string][]string{"name-server": {"1.1.1.1"}},
				"flags":  []string{"console powersave"}}},
		{"a tag node, with what is under its value",
			`{"system":{"syslog":{"remote":{"192.0.2.99":{"port":"514"}}}}}`,
			map[string]any{"path": "system syslog",
				"lists":  map[string][]string{"remote": {"192.0.2.99"}},
				"values": map[string]string{"remote 192.0.2.99 port": "514"}}},
		{"a tag node under a tag node",
			`{"protocols":{"static":{"route":{"10.0.0.0/8":{"next-hop":{"192.0.2.1":{}},"description":"lab"}}}}}`,
			map[string]any{"path": "protocols static",
				"lists": map[string][]string{"route": {"10.0.0.0/8"}, "route 10.0.0.0/8 next-hop": {"192.0.2.1"}},
				"values": map[string]string{
					"route 10.0.0.0/8 description": "lab"}}},
		// A value of a tag node with nothing under it is no flag of its own.
		{"a tag node whose value has nothing under it",
			`{"system":{"login":{"user":{"admin":{}}},"host-name":"vyos"}}`,
			map[string]any{"path": "system",
				"values": map[string]string{"host-name": "vyos"},
				"lists":  map[string][]string{"login user": {"admin"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			imported := newHarness(t, tt.router, nil).imported(tt.args["path"].(string))
			created := newHarness(t, `{}`, nil).create(tt.args)
			if imported.Diagnostics.HasError() || created.Diagnostics.HasError() {
				t.Fatalf("import: %v\ncreate: %v", imported.Diagnostics, created.Diagnostics)
			}
			if !imported.State.Raw.Equal(created.State.Raw) {
				t.Errorf("imported:\n%v\ncreate writes:\n%v", imported.State.Raw, created.State.Raw)
			}
		})
	}
}

func TestResourceChecksBeforeItWrites(t *testing.T) {
	h := newHarness(t, systemStart, nil)
	tests := []struct {
		name string
		args map[string]any
		want string
	}{
		{"a typo in a path", map[string]any{"path": "system", "values": map[string]string{"host-nosuch": "r1"}},
			"not in the VyOS node catalog"},
		{"a value on a node that has children", map[string]any{"path": "system", "values": map[string]string{"login": "x"}},
			"is a container node"},
		{"a list on a leaf", map[string]any{"path": "system", "lists": map[string][]string{"host-name": {"r1"}}},
			"is a leaf node"},
		{"a value in the path of a list", map[string]any{"path": "system", "lists": map[string][]string{"name-server 1.1.1.1": {"x"}}},
			"a value of the multi node"},
		{"the same node twice", map[string]any{"path": "system", "values": map[string]string{"host-name": "r1"},
			"secrets": map[string]string{"host-name": "r2"}}, "Declared twice"},
		{"a value over a child", map[string]any{"path": "system", "values": map[string]string{"login": "x", "login user": "y"}},
			"either has a value or children"},
		{"an unknown mode", map[string]any{"path": "system", "mode": "yolo"}, "Unknown mode"},
		{"an ignored node that is declared", map[string]any{"path": "system", "values": map[string]string{"domain-name": "x"},
			"ignore_keys": []string{"domain-name"}}, "ignored"},
		{"a tag value with a space in a list", map[string]any{"path": "system", "lists": map[string][]string{"login user": {"ad min"}}},
			"whitespace in it"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := h.validate(tt.args)
			if !v.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(v.Diagnostics), tt.want) {
				t.Errorf("ValidateConfig() = %v, want an error containing %q", v.Diagnostics, tt.want)
			}
			c := h.create(tt.args)
			if !c.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(c.Diagnostics), tt.want) {
				t.Errorf("Create() = %v, want an error containing %q", c.Diagnostics, tt.want)
			}
		})
	}
	if len(h.fr.Commands()) != 0 {
		t.Errorf("a refused declaration sent %v", h.fr.Commands())
	}
}

func TestResourceTellsWhenTheRouterDoesNotKeepAValue(t *testing.T) {
	// VyOS drops plaintext-password on commit, so the router never matches.
	h := newHarness(t, `{"system":{}}`, nil)
	h.fr.DropNext(100)
	resp := h.create(map[string]any{"path": "system", "values": map[string]string{"host-name": "r1"}})
	if !resp.Diagnostics.HasError() {
		t.Fatal("Create() succeeded although the router never came to match")
	}
	text := fmt.Sprint(resp.Diagnostics)
	for _, want := range []string{"does not match the declaration", "set system host-name r1", "secrets_wo"} {
		if !strings.Contains(text, want) {
			t.Errorf("the error does not say %q:\n%s", want, text)
		}
	}
	if n := len(h.fr.Commands()); n != maxAttempts-1 {
		t.Errorf("the router got %d commands, want the one command in %d commits", n, maxAttempts-1)
	}
}

// Measured on a router: destroying a resource owning the API keys removes
// the provider's key and nothing can be read back after. Not a commit
// failure: the resource must leave the state, or no later run could clean up.
func TestResourceDestroyThatTakesTheProvidersKeyAway(t *testing.T) {
	h := newHarness(t, `{}`, nil)
	if err := h.fr.KeyIsAt("service https api keys id main key"); err != nil {
		t.Fatalf("KeyIsAt() error: %v", err)
	}
	created := h.create(map[string]any{
		"path":        "service https api",
		"lists":       map[string][]string{"keys id": {"main"}},
		"secrets_wo":  map[string]string{"keys id main key": "k"},
		attrWOVersion: "1",
	})
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	if got := h.fr.show("service https api"); got != `{"keys":{"id":{"main":{"key":"k"}}}}` {
		t.Fatalf("the router has %s", got)
	}

	h.rt.save = true
	destroyed := h.destroy(created.State)
	if destroyed.Diagnostics.HasError() {
		t.Fatalf("Destroy(): %v", destroyed.Diagnostics)
	}
	w := destroyed.Diagnostics.Warnings()
	if len(w) != 1 || w[0].Summary() != noticeKeyTakenSummary || !strings.Contains(w[0].Detail(), "service https api keys id main key") {
		t.Errorf("Destroy() warnings = %v, want one saying that the router could not be read back and why", destroyed.Diagnostics)
	}
	if h.fr.Saves() != 0 {
		t.Errorf("the router was asked to save %d times: it has no key to be asked with", h.fr.Saves())
	}
	if got := h.fr.show("service https api"); got != "<nothing>" {
		t.Errorf("the router still has %s", got)
	}
	if _, err := h.rt.read(h.ctx, []string{"service"}); !vyosapi.KeyRejected(err) {
		t.Errorf("reading after destroy = %v, want the key refused", err)
	}
}

func TestProviderConfigureRefusesWhatItCannotWorkWith(t *testing.T) {
	fr := newFakeRouter(t, `{}`)
	tests := []struct {
		name    string
		args    map[string]any
		wantErr string
	}{
		{"no key", map[string]any{"key": nil}, "No API key"},
		{"an address without a scheme", map[string]any{"url": "192.0.2.10"}, "no scheme or host"},
		{"an address nothing listens at", map[string]any{"url": "https://127.0.0.1:1"}, "Cannot reach the VyOS API"},
		{"a limit that is not a duration", map[string]any{"timeouts": map[string]any{"read": "soon"}}, "Not a duration"},
		{"an unknown catalog mode", map[string]any{"catalog_mode": "maybe"}, "Unknown catalog mode"},
		{"a catalog file that is not there", map[string]any{"catalog_file": "/nonexistent/catalog.json"}, "Cannot use catalog_file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := configureProvider(t, fr, tt.args)
			if resp.ResourceData != nil || !strings.Contains(fmt.Sprint(resp.Diagnostics), tt.wantErr) {
				t.Errorf("Configure() = %v (router %v), want an error containing %q", resp.Diagnostics, resp.ResourceData, tt.wantErr)
			}
		})
	}
}

func TestProviderTellsAnUntrustedCertificate(t *testing.T) {
	fr := newFakeRouter(t, `{}`)
	resp := configureProvider(t, fr, map[string]any{"ca_cert_pem": nil})
	text := fmt.Sprint(resp.Diagnostics)
	if resp.ResourceData != nil || !strings.Contains(text, "Cannot reach the VyOS API") {
		t.Fatalf("Configure() = %v, want it to refuse a router whose certificate is not trusted", resp.Diagnostics)
	}
	for _, want := range []string{"ca_cert_pem", "tls_server_name", "insecure_skip_verify"} {
		if !strings.Contains(text, want) {
			t.Errorf("the message does not mention %s:\n%s", want, text)
		}
	}
	// Said to skip verification, it goes through, and says nothing.
	resp = configureProvider(t, fr, map[string]any{"ca_cert_pem": nil, "insecure_skip_verify": true})
	if resp.ResourceData == nil {
		t.Errorf("Configure() with insecure_skip_verify = %v", resp.Diagnostics)
	}
}

func TestProviderUsesTheCatalogAsFarAsItMay(t *testing.T) {
	typo := map[string]any{"path": "system", "values": map[string]string{"host-nosuch": "r1"}}

	h := newHarnessAt(t, systemStart, "1.5-rolling-202612160443", nil)
	if h.rt.tree == nil || h.rt.strict || len(h.warnings) != 1 || !strings.Contains(h.warnings[0], "Node catalog of another VyOS version") {
		t.Errorf("a rolling build: tree %v, strict %v, warnings %v", h.rt.tree != nil, h.rt.strict, h.warnings)
	}
	if resp := h.create(typo); resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 1 {
		t.Errorf("with a catalog of another version a typo is a warning, not an error: %v", resp.Diagnostics)
	}

	h = newHarnessAt(t, systemStart, "1.5.1", nil)
	if h.rt.tree == nil || !h.rt.strict || len(h.warnings) != 0 {
		t.Errorf("the router's own catalog: tree %v, strict %v, warnings %v", h.rt.tree != nil, h.rt.strict, h.warnings)
	}

	h = newHarnessAt(t, systemStart, "1.4.5", nil)
	if h.rt.tree != nil || len(h.warnings) != 1 || !strings.Contains(h.warnings[0], "No node catalog for this VyOS version") {
		t.Errorf("a version without a catalog: tree %v, warnings %v", h.rt.tree != nil, h.warnings)
	}
	if resp := h.create(typo); resp.Diagnostics.HasError() {
		t.Errorf("without a catalog nothing is checked before writing: %v", resp.Diagnostics)
	}

	h = newHarnessAt(t, systemStart, "current", nil)
	if h.rt.tree != nil || len(h.warnings) != 1 || !strings.Contains(h.warnings[0], "not a version the provider can read") {
		t.Errorf("a version that cannot be read: tree %v, warnings %v", h.rt.tree != nil, h.warnings)
	}

	h = newHarnessAt(t, systemStart, "1.5.1", map[string]any{"catalog_mode": "off"})
	if h.rt.tree != nil || len(h.warnings) != 0 {
		t.Errorf("catalog off: tree %v, warnings %v", h.rt.tree != nil, h.warnings)
	}
}

func TestProviderSavesWhenAsked(t *testing.T) {
	h := newHarness(t, systemStart, map[string]any{"save": true})
	created := h.create(systemArgs)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	if h.fr.Saves() != 1 {
		t.Errorf("the router saved %d times, want once after the write", h.fr.Saves())
	}
	h.fr.FailSave()
	if d := h.destroy(created.State); d.Diagnostics.HasError() || d.Diagnostics.WarningsCount() != 1 {
		t.Errorf("a save that fails is said, as a warning: %v", d.Diagnostics)
	}
}

// newUnconfigured wires the resource without a router, as during validation.
func newUnconfigured(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, ctx: context.Background(), res: &configTreeResource{}}
	var rs resource.SchemaResponse
	h.res.Schema(h.ctx, resource.SchemaRequest{}, &rs)
	if rs.Diagnostics.HasError() {
		t.Fatalf("resource schema: %v", rs.Diagnostics)
	}
	h.sch = rs.Schema
	return h
}

func TestValidateBeforeTheProviderIsConfigured(t *testing.T) {
	// Validation runs before the provider is configured: no router, no
	// catalog. Self-contained checks run, catalog checks wait, writes are
	// refused.
	h := newUnconfigured(t)

	// Only the catalog could refuse this one.
	typo := map[string]any{"path": "system", "values": map[string]string{"host-nosuch": "r1"}}
	if v := h.validate(typo); v.Diagnostics.HasError() {
		t.Errorf("a path only the catalog could refuse is refused without one: %v", v.Diagnostics)
	}

	// Wrong whatever the router says.
	broken := map[string]any{"path": "system", "values": map[string]string{"login": "x", "login user": "y"}}
	v := h.validate(broken)
	if !v.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(v.Diagnostics), "contradicts itself") {
		t.Errorf("ValidateConfig() = %v, want the contradiction refused", v.Diagnostics)
	}

	if c := h.create(typo); !c.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(c.Diagnostics), "Provider is not configured") {
		t.Errorf("Create() = %v, want it refused", c.Diagnostics)
	}
}

func TestValidateWithAnUnknownPath(t *testing.T) {
	// A path computed from values known only later - every path at
	// `validate` of a module whose paths are variables, as with
	// for_each = var.paths - is unknown, not empty: a subtree resource with
	// it is not the whole configuration.
	h := newUnconfigured(t)
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)

	sub := map[string]any{"path": unknown, "mode": "subtree", "values": map[string]string{"description": "x"}}
	if v := h.validate(sub); v.Diagnostics.HasError() {
		t.Errorf("a subtree resource with an unknown path is refused: %v", v.Diagnostics)
	}

	// What it declares is still checked.
	broken := map[string]any{"path": unknown, "mode": "subtree", "values": map[string]string{"login": "x", "login user": "y"}}
	if v := h.validate(broken); !v.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(v.Diagnostics), "contradicts itself") {
		t.Errorf("ValidateConfig() = %v, want the contradiction refused", v.Diagnostics)
	}

	// The empty path is still the whole configuration.
	root := map[string]any{"path": "", "mode": "subtree", "values": map[string]string{"description": "x"}}
	if v := h.validate(root); !v.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(v.Diagnostics), "cannot be owned in subtree mode") {
		t.Errorf("ValidateConfig() = %v, want the whole configuration refused", v.Diagnostics)
	}
}

// withoutVYOSEnv keeps the provider's environment variables out of a test.
func withoutVYOSEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"VYOS_URL", "VYOS_KEY", "VYOS_CA_CERT_PEM", "VYOS_CA_CERT_FILE", "VYOS_TLS_SERVER_NAME",
		"VYOS_INSECURE_SKIP_VERIFY", "VYOS_SAVE", "VYOS_CATALOG_FILE", "VYOS_CATALOG_MODE", "VYOS_TIMEOUTS_READ", "VYOS_TIMEOUTS_WRITE"} {
		old, had := os.LookupEnv(name)
		if err := os.Unsetenv(name); err != nil {
			t.Fatalf("unset %s: %v", name, err)
		}
		if had {
			t.Cleanup(func() { _ = os.Setenv(name, old) })
		}
	}
}

// Values, list values, flags and write-only secret nodes no longer declared
// go off the router in the update; what other declarations keep stays.
func TestResourceUpdateTakesWhatIsNoLongerDeclared(t *testing.T) {
	h := newHarness(t, `{"system":{}}`, nil)
	created := h.create(map[string]any{
		"path":        "system",
		"values":      map[string]string{"host-name": "r1", "time-zone": "UTC"},
		"lists":       map[string][]string{"name-server": {"192.0.2.53", "198.51.100.53"}},
		"flags":       []string{"login user admin"},
		"secrets_wo":  map[string]string{"domain-name": "one-secret"},
		attrWOVersion: "1",
	})
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	if got := h.fr.show("system"); got != `{"domain-name":"one-secret","host-name":"r1","login":{"user":{"admin":{}}},"name-server":["192.0.2.53","198.51.100.53"],"time-zone":"UTC"}` {
		t.Fatalf("the router has %s", got)
	}

	// Same version: the secret is not resent, but its node goes with the
	// given-up secret and the state keeps none of it.
	upd := h.update(map[string]any{
		"path":        "system",
		"values":      map[string]string{"host-name": "r1"},
		"lists":       map[string][]string{"name-server": {"192.0.2.53"}},
		attrWOVersion: "1",
	}, created.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if got := h.fr.show("system"); got != `{"host-name":"r1","name-server":["192.0.2.53"]}` {
		t.Errorf("the router has %s, want what the update declares alone", got)
	}
	m := modelOf(t, h.ctx, upd.State)
	if f := strSet(m.SecretsWOKeys); len(f) != 0 {
		t.Errorf("the paths of the write-only secrets = %v, want none", f)
	}
	if d := strMap(m.SecretsWODigests); len(d) != 0 {
		t.Errorf("the digests of the write-only secrets = %v, want none", d)
	}
	if read := h.read(upd.State); read.Diagnostics.HasError() {
		t.Errorf("Read() after the nodes went: %v", read.Diagnostics)
	}

	// One value of a list given up: the other stays, the node keeps it.
	h = newHarness(t, `{"system":{}}`, nil)
	created = h.create(map[string]any{
		"path":  "system",
		"lists": map[string][]string{"name-server": {"192.0.2.53", "198.51.100.53"}},
	})
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	upd = h.update(map[string]any{
		"path":  "system",
		"lists": map[string][]string{"name-server": {"192.0.2.53"}},
	}, created.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if got := h.fr.show("system"); got != `{"name-server":["192.0.2.53"]}` {
		t.Errorf("the router has %s, want the one name server left", got)
	}
}

// An ID with nothing under it is refused: a typo would import a resource over nothing.
func TestResourceImportOfNothingThereIsRefused(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	resp := h.imported("interfaces ethernet eth9")
	if !resp.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(resp.Diagnostics), "Nothing to import") {
		t.Errorf("ImportState() = %v, want a refusal", resp.Diagnostics)
	}
}

// Multi node values may contain spaces, as an openvpn-option does. Tag node
// values may not: a tag value is a path component.
func TestResourceListValuesWithSpaces(t *testing.T) {
	h := newHarness(t, `{"interfaces":{"openvpn":{}}}`, nil)
	created := h.create(map[string]any{
		"path":  "interfaces openvpn",
		"lists": map[string][]string{"openvpn0 openvpn-option": {"--tls-version-min 1.2", "--verb 3"}},
	})
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	if got := h.fr.show("interfaces openvpn openvpn0"); got != `{"openvpn-option":["--tls-version-min 1.2","--verb 3"]}` {
		t.Errorf("the router has %s", got)
	}
	if read := h.read(created.State); read.Diagnostics.HasError() {
		t.Errorf("Read(): %v", read.Diagnostics)
	}
}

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

	"github.com/hashicorp/terraform-plugin-framework/diag"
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

// The tests here run the resource the way Terraform does, with the
// protocol left out: the provider's Configure, the resource's schema and
// its Create, Read, Update, Delete and ImportState, on real tfsdk values.
// What they do not cover is Terraform itself: what it makes of the plan
// and the state is the protocol's business.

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
	// The router's address, the key and the router's certificate, as every
	// test needs them; a nil in args leaves an argument out, as a user
	// would, with the default to show for it.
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

// value makes the resource's Terraform value out of Go values. What is not
// given is null. In a plan the computed attributes are unknown and the
// schema's default fills in what the configuration leaves out; in a
// configuration both are null. Terraform keeps a write-only value out of
// the plan and of the state, so in a plan it is null here too: the resource
// has to take it from the configuration.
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

// modifyPlan is what Terraform asks of the plan it made for the resource
// with the configuration of args over the state: the plan is the
// configuration, with the computed attributes as the state has them.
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
	for name := range plan {
		if h.sch.Attributes[name].IsComputed() {
			// Of a resource that has no state yet there is nothing to take.
			if v, ok := prior[name]; ok {
				plan[name] = v
			}
		}
	}
	resp := &resource.ModifyPlanResponse{}
	h.res.ModifyPlan(h.ctx, resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: h.sch, Raw: h.configValue(args)},
		State:  state,
		Plan:   tfsdk.Plan{Schema: h.sch, Raw: tftypes.NewValue(ty, plan)},
	}, resp)
	return resp
}

// nullState is the state the framework hands a resource: its schema, and
// nothing in it yet.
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
	// The plan after a successful apply must be empty: reading what was
	// just written has to give the state that was just written.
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

// Measured on a router: it names the values of a node in an order of its
// own. With the order a part of the state, every apply ended in "inconsistent
// result after apply". A list is a set.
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
	// What the state keeps is where the secrets were set, not what they are:
	// destroy is told nothing else.
	if f := strSet(modelOf(t, h.ctx, created.State).SecretsWOKeys); len(f) != 1 || f[0] != "host-name" {
		t.Errorf("the paths of the write-only secrets = %v, want [host-name]", f)
	}
	if got := h.fr.show("system"); got != `{"host-name":"one-secret"}` {
		t.Errorf("the router has %s: the secret was not sent", got)
	}

	// The state keeps a digest of what the router holds of the secret, and
	// of the value itself nothing: a digest is no use to try a value
	// against, being slow and salted.
	if d := strMap(modelOf(t, h.ctx, created.State).SecretsWODigests); len(d) != 1 || !strings.HasPrefix(d["host-name"], "v1:") {
		t.Errorf("the digests of the write-only secrets = %v, want one of host-name", d)
	}

	// Someone took the node away. The value is in no state to be sent
	// again from, so the resource cannot put it back by itself; what it
	// can do is refuse to go on as if nothing had happened. A plan that
	// sends no secret fails, and so does an update that would write
	// anything over the changed secret. A refresh goes on all the same:
	// an error there would stop the apply that changes the version before
	// the update that sends the secret again could be reached.
	state := created.State
	if err := h.fr.Change([]vyosapi.Operation{{Op: "delete", Path: []string{"system", "host-name"}}}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	before := len(h.fr.Commands())
	if read := h.read(state); read.Diagnostics.HasError() {
		t.Errorf("a refresh over a changed secret fails: %v", read.Diagnostics)
	}
	args["values"] = map[string]string{"domain-name": "example.net"}
	changedOnRouter(t, h.modifyPlan(args, state).Diagnostics, "host-name")
	upd := h.update(args, state)
	changedOnRouter(t, upd.Diagnostics, "host-name")
	if sent := h.fr.Commands()[before:]; len(sent) != 0 {
		t.Errorf("the router got %v, want nothing written over a changed secret", sent)
	}

	// A new version sends the secret, and with the node back the update
	// goes on: the plan for it is let through, changed secret or not.
	args[attrWOVersion] = "2"
	if plan := h.modifyPlan(args, state); plan.Diagnostics.HasError() {
		t.Errorf("the plan that sends the secret again fails: %v", plan.Diagnostics)
	}
	upd = h.update(args, state)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"set system domain-name example.net", "set system host-name one-secret"}) {
		t.Errorf("the router got %v, want the name and the secret sent again", sent)
	}

	// A secret no longer declared goes with the next sending, by the path
	// the state kept: its value is not known, so it is not compared.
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

	// Destroy is told nothing of the configuration: what the secrets set
	// is known by the paths alone, and goes. The API keys of the fake
	// stay, as a real router's keys stay.
	if d := h.destroy(upd.State); d.Diagnostics.HasError() {
		t.Fatalf("Destroy(): %v", d.Diagnostics)
	}
	if got := string(h.fr.Config()); got != `{"service":{"https":{"api":{"keys":{"id":{"provider":{"key":"k"}}}}}}}` {
		t.Errorf("after destroy the router has %s", got)
	}
}

// changedOnRouter checks that the diagnostics are the error of a plan that
// found the write-only secrets at the paths changed on the router, and
// that they say the way out.
func changedOnRouter(t *testing.T, diags diag.Diagnostics, paths ...string) {
	t.Helper()
	if !diags.HasError() {
		t.Fatalf("the run went on although a write-only secret was changed on the router: %v", diags)
	}
	text := fmt.Sprint(diags)
	for _, want := range append([]string{"A write-only secret was changed on the router", "Change secrets_wo_version"}, paths...) {
		if !strings.Contains(text, want) {
			t.Errorf("the error does not say %q:\n%s", want, text)
		}
	}
}

// A write-only secret lost on its own, with an empty plan: reading cannot
// show that it was lost rather than never sent, so nothing is held of it,
// and it is sent again until the router holds it.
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

// What the router makes of an SNMPv3 user's passphrase is a key of the
// engine identifier, not a password hash. The resource checks it as that:
// with the auth type the user has.
func TestResourceWriteOnlySecretTheRouterMakesAnSNMPv3KeyOf(t *testing.T) {
	const (
		auth  = "user monitor auth plaintext-password"
		priv  = "user monitor privacy plaintext-password"
		start = `{"service":{"snmp":{"v3":{"engineid":"000000000000000000000002"}}}}`
	)
	// The keys are the router's own, of the passphrase maplesyrup: with
	// MD5, and with SHA-1 for a user whose auth type is sha.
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

// keepsHashOf checks that what the router shows under a login user's
// authentication is the hash of the password the resource sent, and
// nothing else.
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

// What the router does to plaintext-password, as measured on one: the
// commit takes the value and puts a hash beside where it was. The secret
// is sent and never compared, so it is never "still different". What the
// router made of it is the resource's as much as its own value would have
// been: it goes with the secret, or the user would stay on the router with
// a password after the resource is destroyed.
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
	// Sensitivity is a property of the schema, which is what Terraform is
	// told; the state holds the value as it is.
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
	// The seed, the key the fake authenticates with, is what the router
	// has, and is adopted as it is.
	if v := strMap(m.Values); len(v) != 1 || v["service https api keys id provider key"] != "k" {
		t.Errorf("values = %v, want the API key the fake authenticates with", v)
	}
	// interfaces dummy is a tag node with one value, and nothing is under
	// the value: the value is declared by the tag node's list, and is no
	// flag of its own.
	if l := listMap(m.Lists); len(l) != 2 || len(l["interfaces dummy"]) != 1 || l["interfaces dummy"][0] != "dum0" || len(l["service https api keys id"]) != 1 || l["service https api keys id"][0] != "provider" {
		t.Errorf("lists = %v, want interfaces dummy = [dum0] and the keys id = [provider]", l)
	}
	if f := strSet(m.Flags); len(f) != 0 {
		t.Errorf("flags = %v, want none", f)
	}
}

// What is imported has to be what create would have written for the same
// configuration. Otherwise the plan after an import changes what it
// should leave alone, on and on.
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
	// What happens to plaintext-password on a VyOS router: the commit
	// drops it, so the router never has what was declared.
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

// Measured on a router: a resource that owns the API's keys, destroyed,
// takes the key the provider signs with away. Nothing can be read back
// then. It is no failure of the commit, and the resource must not stay in
// the state for it: no later run could read the router to take it out.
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

// newUnconfigured wires the resource without a router, as while Terraform
// validates a configuration: the provider is configured only afterwards.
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
	// Terraform validates the configuration, and only then asks for the
	// provider to be configured: there is no router and no catalog yet.
	// What needs neither is checked; what needs the catalog waits for it;
	// and writing is refused, not attempted.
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

// What a resource declared and no longer declares goes off the router when
// what it declares now is brought about: the values, the values of a list,
// a flag, and the node of a write-only secret with what the router made of
// it. What other declarations keep stays.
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

	// The update declares less, and names the version as it was: the
	// secret is not sent again, but its node goes with the secret given
	// up, and the state keeps none of it.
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

// An ID the router has nothing under is refused: a typo in it would
// otherwise be imported as a resource over nothing.
func TestResourceImportOfNothingThereIsRefused(t *testing.T) {
	h := newHarness(t, `{"system":{"host-name":"vyos"}}`, nil)
	resp := h.imported("interfaces ethernet eth9")
	if !resp.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(resp.Diagnostics), "Nothing to import") {
		t.Errorf("ImportState() = %v, want a refusal", resp.Diagnostics)
	}
}

// The values of a multi node may have spaces in them, as an openvpn-option
// does. The value of a tag node is refused for it: it is a component of
// the path.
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

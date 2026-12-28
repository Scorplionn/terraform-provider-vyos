// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package provider

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
	"github.com/Scorplionn/terraform-provider-vyos/internal/converge"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyosapi"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyossecret"
)

// ready reports a resource that has a router.
func (r *configTreeResource) ready(diags *diag.Diagnostics) bool {
	if r.router == nil {
		diags.AddError("Provider is not configured",
			"The vyos provider has no router to talk to. Configure the provider before using this resource.")
		return false
	}
	return true
}

// checked turns the model into a spec, refusing contradictions and paths the
// catalog does not know. wo are the write-only secrets, in the configuration
// alone (Terraform keeps them out of plan and state); null sends none. They
// are sent once, as commands, never compared as values: the router rewrites
// or drops them on commit, and what it makes of them is the resource's to remove.
func (r *configTreeResource) checked(ctx context.Context, m configTreeModel, wo types.Map) (converge.Spec, []vyosapi.Operation, diag.Diagnostics) {
	all, diags := r.declaration(m, wo)
	if diags.HasError() {
		return all, nil, diags
	}
	// Without the path, unknown at validate or plan time, the catalog would be
	// asked about wrong relative paths, and the spec, which has no path then,
	// would read as the whole configuration and be refused as such.
	if m.Path.IsUnknown() {
		checkedContents(all, &diags)
		return all, nil, diags
	}
	checked(r.router, all, &diags)

	spec := all
	spec.Values = maps.Clone(all.Values)
	spec.WriteOnly = woPaths(wo)
	var once []vyosapi.Operation
	for _, rel := range spec.WriteOnly {
		value := spec.Values[rel]
		delete(spec.Values, rel)
		parts, _ := catalog.SplitPath(rel) // declaration() has refused what is not a path
		once = append(once, vyosapi.Operation{Op: "set", Path: append(append([]string{}, spec.Path...), parts...), Value: value})
	}
	return spec, once, diags
}

func (r *configTreeResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m configTreeModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	_, _, diags := r.checked(ctx, m, m.SecretsWO)
	resp.Diagnostics.Append(diags...)
}

func (r *configTreeResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if !r.ready(&resp.Diagnostics) {
		return
	}
	var plan, config configTreeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	spec, once, diags := r.checked(ctx, plan, config.SecretsWO)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	unlock, err := r.router.lockWrite(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Cannot write the router's configuration", err.Error())
		return
	}
	defer unlock()

	if spec.Mode == converge.Subtree {
		// A subtree create removes undeclared nodes; import first to see the full change.
		facts, err := r.router.readSteadily(ctx, spec.Path)
		if err != nil {
			resp.Diagnostics.AddError("Cannot read the router's configuration", err.Error())
			return
		}
		if foreign := foreignNodes(spec, facts, r.router.kindOf); len(foreign) > 0 {
			resp.Diagnostics.AddError("Configuration is already there", fmt.Sprintf(
				"The router has the following under %s, which this resource does not declare. Creating it in subtree mode would remove it. "+
					"Import the resource first to see the whole change in the plan:\n\n  terraform import vyos_config_tree.<name> %s\n\n  %s",
				describePath(spec.Path), idFor(spec.Path), strings.Join(foreign, "\n  ")))
			return
		}
	}

	secret := newSecrets(once)
	facts, notice, err := r.router.run(ctx, spec.Path, func(f converge.Facts) (converge.Plan, error) {
		return converge.Diff(spec, f, r.router.kindOf)
	}, secret)
	if err != nil {
		summary, detail := writeFailed(err)
		resp.Diagnostics.AddError(summary, detail)
		return
	}
	r.router.settled(ctx, notice, &resp.Diagnostics)
	state := asDeclared(plan, spec)
	if notice == "" {
		var d diag.Diagnostics
		state, d = r.observed(ctx, plan, spec, facts)
		resp.Diagnostics.Append(d...)
	}
	keepWO(ctx, &state, woPaths(config.SecretsWO), &resp.Diagnostics)
	keepDigests(ctx, &state, digestsOf(spec.Path, secret, notice == ""), &resp.Diagnostics)
	r.unchecked(ctx, spec.Path, secret, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
	}
}

// asDeclared is the state of a resource the router could not be read back
// for: what was declared, and the ID.
func asDeclared(m configTreeModel, spec converge.Spec) configTreeModel {
	out := m
	out.ID = types.StringValue(idFor(spec.Path))
	out.SecretsWO = types.MapNull(types.StringType)
	out.Foreign = types.SetValueMust(types.StringType, []attr.Value{})
	return out
}

func (r *configTreeResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !r.ready(&resp.Diagnostics) {
		return
	}
	var state configTreeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// A state of only an ID is one just imported: the router's configuration
	// becomes the declaration, for the user to cut down.
	if state.Path.IsNull() {
		if state.ID.IsNull() || state.ID.IsUnknown() {
			return
		}
		p, diags := idPath(state.ID)
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		facts, err := r.router.readSteadily(ctx, p)
		if err != nil {
			resp.Diagnostics.AddError("Cannot read the router's configuration", err.Error())
			return
		}
		// A typo'd ID would otherwise import a resource over nothing.
		if facts.Empty() {
			resp.Diagnostics.AddError("Nothing to import",
				fmt.Sprintf("The router has nothing under %s, so there is no configuration to import: "+
					"the ID is meant to be a path the router has configuration under, such as %s.", describePath(p), describePath(p)))
			return
		}
		adopted, diags := adoptedModel(ctx, p, facts, r.router.kindOf)
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		resp.Diagnostics.Append(resp.State.Set(ctx, adopted)...)
		resp.Diagnostics.AddWarning("Imported as the router has it",
			"The state now holds everything under the path as the router has it, in declared mode, and without secrets being told apart. "+
				"Copy what the resource should own into the configuration, move secrets to secrets or secrets_wo, "+
				"and leave out what other resources own. The next plan shows exactly what that changes.")
		return
	}

	// Write-only secrets are not checked here: a Read error would stop the
	// apply that changes secrets_wo_version before the update that resends
	// them. ModifyPlan checks them.
	spec, diags := r.declaration(state, types.MapNull(types.StringType))
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	// The nodes the secrets were set at are the resource's, not foreign.
	spec.WriteOnly = knownStrings(state.SecretsWOKeys)
	facts, err := r.router.readSteadily(ctx, spec.Path)
	if err != nil {
		resp.Diagnostics.AddError("Cannot read the router's configuration", err.Error())
		return
	}
	current, diags := r.observed(ctx, state, spec, facts)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, current)...)
}

// ModifyPlan plans the removal of what a subtree resource does not declare,
// and fails a plan whose write-only secret digests no longer match the
// router, naming the nodes; the state is left as it is. A plan that changes
// secrets_wo_version goes through, as it resends the secrets and is the way
// out. This runs before the apply as well as before the plan, so the router
// is read here, not what Read saw.
func (r *configTreeResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	// Nothing is known without a router; a destroy has no plan.
	if r.router == nil || req.Plan.Raw.IsNull() {
		return
	}
	var plan configTreeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// A resource being created has no state; what the router has under its
	// path is said before the apply refuses over it.
	if req.State.Raw.IsNull() {
		r.warnForeignUnder(ctx, req, plan, resp)
		return
	}
	var state configTreeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if state.Path.IsUnknown() || plan.Path.IsUnknown() {
		return
	}
	r.planForeign(ctx, req, plan, state, resp)

	if !plan.SecretsWOVersion.Equal(state.SecretsWOVersion) {
		return
	}
	digests := knownStringMap(state.SecretsWODigests)
	if len(digests) == 0 {
		return
	}
	spec, diags := r.declaration(state, types.MapNull(types.StringType))
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	facts, err := r.router.readSteadily(ctx, spec.Path)
	if err != nil {
		// The update reads the router again before it writes, and says then.
		resp.Diagnostics.AddWarning("A write-only secret cannot be checked against the router",
			"The router's configuration could not be read, so whether a write-only secret was changed on the router is not known:\n"+err.Error()+
				"\n\nThe apply checks again before it writes anything.")
		return
	}
	if gone := drifted(spec.Path, digests, facts); len(gone) > 0 {
		secretChanged(&resp.Diagnostics, gone)
	}
}

// planForeign plans the removal of what the router has under a subtree
// resource's path that the resource does not declare. The refresh wrote it
// to the state, as foreign, and the next apply removes it: a plan is the
// next apply, so foreign is planned empty. Left as the state has it, the
// plan would be the state, have nothing to do, and the removal would wait
// for a change of its own. Only the state is asked; the router is not read.
//
// What else that apply makes of the resource is not known here: the update
// writes secrets_wo_keys anew, null when it keeps none, and may take a
// write-only secret's node and digest away, one the configuration gave up
// without a new secrets_wo_version, which no plan shows. The framework
// leaves computed attributes unknown when the plan changes on its own; a
// change of foreign's alone is not one yet, so secrets_wo_keys and
// secrets_wo_digests are made unknown here.
//
// A description that changes can make more configuration foreign than the
// state holds: the state's foreign was counted against the old description.
// What the new one makes foreign is warned of; see warnOfNewForeign.
func (r *configTreeResource) planForeign(ctx context.Context, req resource.ModifyPlanRequest, plan, state configTreeModel, resp *resource.ModifyPlanResponse) {
	if plan.Mode.IsNull() || plan.Mode.IsUnknown() || plan.Mode.ValueString() != string(converge.Subtree) {
		return
	}
	// An unknown foreign has nothing to take from; after the apply there is
	// none, whatever it held.
	if len(state.Foreign.Elements()) > 0 || plan.Foreign.IsUnknown() {
		plan.Foreign = types.SetValueMust(types.StringType, []attr.Value{})
		if changedAlone(req.Plan.Raw, req.State.Raw, attrForeign) {
			plan.SecretsWOKeys = types.SetUnknown(types.StringType)
			plan.SecretsWODigests = types.MapUnknown(types.StringType)
		}
		resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
	}
	r.warnOfNewForeign(ctx, req, plan, state, resp)
}

// warnOfNewForeign warns of what a changed description makes foreign. The
// state's foreign was counted against the description as it was: dropping a
// line from ignore_keys, or changing the mode to subtree, has the apply count
// against the new one and remove what it names — a typo would take a whole
// section away with nothing in the plan to say of it. The router is read, and
// what the new description makes foreign is named; what the state holds as
// foreign is left out, the plan shows it going, and so is what the old
// description declared, for that removal is the change of the configuration
// itself, shown by the plan as the line it took away. It is a warning, not a
// change of the plan: the plan is made of the refreshed state, and writing
// what the router has now into it could diverge before the apply. What is
// not known yet may declare any node, a router that cannot be read is the
// apply's to name, and a description that has not changed makes nothing new.
func (r *configTreeResource) warnOfNewForeign(ctx context.Context, req resource.ModifyPlanRequest, plan, state configTreeModel, resp *resource.ModifyPlanResponse) {
	// What is not known yet may declare any node.
	for _, v := range []attr.Value{plan.Values, plan.Lists, plan.Flags, plan.Declaration, plan.Secrets, plan.IgnoreKeys} {
		if notKnownYet(ctx, v) {
			return
		}
	}
	var config configTreeModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() || notKnownYet(ctx, config.SecretsWO) {
		return
	}
	same := plan.Mode.Equal(state.Mode) && plan.Values.Equal(state.Values) && plan.Lists.Equal(state.Lists) &&
		plan.Flags.Equal(state.Flags) && plan.Declaration.Equal(state.Declaration) &&
		plan.Secrets.Equal(state.Secrets) && plan.IgnoreKeys.Equal(state.IgnoreKeys)
	if same {
		return
	}
	// What is wrong with the description is said by validate and by the apply.
	before, diags := r.declaration(state, types.MapNull(types.StringType))
	if diags.HasError() {
		return
	}
	spec, _, diags := r.checked(ctx, plan, config.SecretsWO)
	if diags.HasError() {
		return
	}
	facts, err := r.router.readSteadily(ctx, spec.Path)
	if err != nil {
		return
	}
	declared := map[string]bool{}
	for k := range before.Values {
		declared[k] = true
	}
	for k := range before.Lists {
		declared[k] = true
	}
	for k := range before.Flags {
		declared[k] = true
	}
	for _, k := range knownStrings(state.SecretsWOKeys) {
		declared[k] = true
	}
	held := map[string]bool{}
	for _, k := range knownStrings(state.Foreign) {
		held[k] = true
	}
	var extra []string
	for _, k := range foreignNodes(spec, facts, r.router.kindOf) {
		if !held[k] && !declared[k] {
			extra = append(extra, k)
		}
	}
	if len(extra) == 0 {
		return
	}
	resp.Diagnostics.AddWarning(
		fmt.Sprintf("Applying this plan removes configuration the plan does not show: %s", named(extra)),
		fmt.Sprintf("The description of the resource about %s has changed, and what is foreign under it is measured against the new one now: "+
			"the apply removes the nodes above, and the plan does not show them removed. What the state holds as foreign goes as the plan shows it. "+
			"If the removal is not meant, take back the change that made them foreign — in ignore_keys, in the declaration, or in mode.",
			describePath(spec.Path)))
}

// changedAlone reports whether the plan is the state but for one attribute.
func changedAlone(plan, state tftypes.Value, attribute string) bool {
	var planned, held map[string]tftypes.Value
	if err := plan.As(&planned); err != nil {
		return false
	}
	if err := state.As(&held); err != nil {
		return false
	}
	for name, v := range planned {
		if name != attribute && !v.Equal(held[name]) {
			return false
		}
	}
	return true
}

// warnForeignUnder warns of what a create in subtree mode would remove: the
// apply refuses over it, and the plan is where that is seen first. Without
// the router, with values not known yet, or with a router that cannot be
// read, nothing is said: the apply checks again.
func (r *configTreeResource) warnForeignUnder(ctx context.Context, req resource.ModifyPlanRequest, plan configTreeModel, resp *resource.ModifyPlanResponse) {
	if plan.Mode.IsNull() || plan.Mode.IsUnknown() || plan.Mode.ValueString() != string(converge.Subtree) {
		return
	}
	var config configTreeModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// What is not known yet may declare any node.
	for _, v := range []attr.Value{plan.Path, plan.Values, plan.Lists, plan.Flags, plan.Declaration, plan.Secrets, plan.IgnoreKeys, config.SecretsWO} {
		if notKnownYet(ctx, v) {
			return
		}
	}
	// What is wrong with the declaration is said by validate and by the apply.
	spec, _, diags := r.checked(ctx, plan, config.SecretsWO)
	if diags.HasError() {
		return
	}
	facts, err := r.router.readSteadily(ctx, spec.Path)
	if err != nil {
		return
	}
	foreign := foreignNodes(spec, facts, r.router.kindOf)
	if len(foreign) == 0 {
		return
	}
	resp.Diagnostics.AddWarning(
		fmt.Sprintf("%s already has configuration that is not declared: %s", idFor(spec.Path), named(foreign)),
		fmt.Sprintf("The router has the following under %s, which this resource does not declare. "+
			"Creating it in subtree mode would remove it, so the apply refuses if it is still there: "+
			"import the resource first to see the whole change in the plan.\n\n  terraform import vyos_config_tree.<name> %s\n\n  %s",
			describePath(spec.Path), idFor(spec.Path), strings.Join(foreign, "\n  ")))
}

// named lists nodes for a summary: the first by name, then how many more
// there are. The detail says them all.
func named(nodes []string) string {
	const shown = 10
	if len(nodes) <= shown {
		return strings.Join(nodes, ", ")
	}
	return fmt.Sprintf("%s, and %d more", strings.Join(nodes[:shown], ", "), len(nodes)-shown)
}

// notKnownYet reports whether any value under v is unknown, as one is that
// comes from a resource not applied yet.
func notKnownYet(ctx context.Context, v attr.Value) bool {
	raw, _ := v.ToTerraformValue(ctx)
	unknown := false
	_ = tftypes.Walk(raw, func(_ *tftypes.AttributePath, v tftypes.Value) (bool, error) {
		unknown = unknown || !v.IsKnown()
		return true, nil
	})
	return unknown
}

func (r *configTreeResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if !r.ready(&resp.Diagnostics) {
		return
	}
	var plan, state, config configTreeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Write-only secrets are sent only when secrets_wo_version changes; then
	// the ones no longer declared go, by the paths the state kept.
	wo, sent := types.MapNull(types.StringType), false
	if !plan.SecretsWOVersion.Equal(state.SecretsWOVersion) {
		wo, sent = config.SecretsWO, true
	}
	spec, once, diags := r.checked(ctx, plan, wo)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	// What is declared now, sent or not, is what given-up secrets are told apart from.
	if !sent {
		spec.WriteOnly = woPaths(config.SecretsWO)
	}
	kept := knownStrings(state.SecretsWOKeys)
	dropped := noLongerWO(state.SecretsWOKeys, config.SecretsWO)
	spec.Drop = dropped
	if sent {
		kept = woPaths(config.SecretsWO)
	} else {
		// The dropped paths are stale in the state; the nodes go and none is kept.
		kept = slices.DeleteFunc(kept, func(p string) bool { return dropped[p] })
	}
	// The nodes the resource gave up go off the router with this update, in the same commit.
	before, diags := r.declaration(state, types.MapNull(types.StringType))
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	before.WriteOnly = knownStrings(state.SecretsWOKeys)

	unlock, err := r.router.lockWrite(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Cannot write the router's configuration", err.Error())
		return
	}
	defer unlock()

	secret := newSecrets(once)
	// Digests are rechecked right before the first write: the router may have
	// changed since the plan, and an apply may run without a plan of its own.
	// Nothing is written over a changed secret.
	digests := carried(knownStringMap(state.SecretsWODigests), spec.Path, secret, dropped)
	if before, err := r.router.readSteadily(ctx, spec.Path); err != nil {
		resp.Diagnostics.AddError("Cannot read the router's configuration", err.Error())
		return
	} else if gone := drifted(spec.Path, digests, before); len(gone) > 0 {
		secretChanged(&resp.Diagnostics, gone)
		return
	}

	facts, notice, err := r.router.run(ctx, spec.Path, func(f converge.Facts) (converge.Plan, error) {
		return converge.Update(before, spec, f, r.router.kindOf)
	}, secret)
	if err != nil {
		summary, detail := writeFailed(err)
		resp.Diagnostics.AddError(summary, detail)
		return
	}
	r.router.settled(ctx, notice, &resp.Diagnostics)
	if notice == "" {
		for p, d := range digestsOf(spec.Path, secret, true) {
			digests[p] = d
		}
	}
	current := asDeclared(plan, spec)
	if notice == "" {
		var d diag.Diagnostics
		current, d = r.observed(ctx, plan, spec, facts)
		resp.Diagnostics.Append(d...)
	}
	keepWO(ctx, &current, kept, &resp.Diagnostics)
	keepDigests(ctx, &current, digests, &resp.Diagnostics)
	r.unchecked(ctx, spec.Path, secret, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, current)...)
}

// woPaths are the paths of the write-only secrets, sorted.
func woPaths(wo types.Map) []string {
	paths := make([]string, 0, len(wo.Elements()))
	for k := range wo.Elements() {
		paths = append(paths, k)
	}
	sort.Strings(paths)
	return paths
}

// noLongerWO is the recorded paths no longer declared; those nodes go, whatever they carry.
func noLongerWO(kept types.Set, wo types.Map) map[string]bool {
	now := wo.Elements()
	drop := map[string]bool{}
	for _, p := range knownStrings(kept) {
		if _, still := now[p]; !still {
			drop[p] = true
		}
	}
	return drop
}

// keepWO records the sent secrets' paths; their values are kept nowhere, and the paths drive destroy.
func keepWO(ctx context.Context, m *configTreeModel, paths []string, diags *diag.Diagnostics) {
	var d diag.Diagnostics
	m.SecretsWOKeys, d = types.SetValueFrom(ctx, types.StringType, paths)
	diags.Append(d...)
}

// droppedWO is every recorded path, for removal by path alone.
func droppedWO(kept types.Set) map[string]bool {
	drop := map[string]bool{}
	for _, p := range knownStrings(kept) {
		drop[p] = true
	}
	return drop
}

func (r *configTreeResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if !r.ready(&resp.Diagnostics) {
		return
	}
	var state configTreeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	spec, _, diags := r.checked(ctx, state, types.MapNull(types.StringType))
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Destroy is told nothing of the configuration; the secret nodes are known by their kept paths.
	spec.Drop = droppedWO(state.SecretsWOKeys)

	unlock, err := r.router.lockWrite(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Cannot write the router's configuration", err.Error())
		return
	}
	defer unlock()

	_, notice, err := r.router.run(ctx, spec.Path, func(f converge.Facts) (converge.Plan, error) {
		return converge.Removal(spec, f, r.router.kindOf)
	}, nil)
	if err != nil {
		summary, detail := writeFailed(err)
		resp.Diagnostics.AddError(summary, detail)
	}
	r.router.settled(ctx, notice, &resp.Diagnostics)
}

// digestsOf maps each sent secret's path, relative to base, to a digest of
// what the router holds of it, held or unchecked, so a later plan tells of
// a change in either. A gone secret and read false keep nothing.
func digestsOf(base []string, wo *secrets, read bool) map[string]string {
	digests := map[string]string{}
	if !read || wo == nil {
		return digests
	}
	for _, v := range wo.held {
		if v.State != vyossecret.Gone {
			digests[relativePath(base, v.Path)] = vyossecret.Digest(v.Shown)
		}
	}
	return digests
}

// carried keeps the digests of secrets neither sent now nor dropped.
func carried(digests map[string]string, base []string, wo *secrets, dropped map[string]bool) map[string]string {
	kept := map[string]string{}
	for p, d := range digests {
		if !dropped[p] {
			kept[p] = d
		}
	}
	if wo != nil {
		for _, op := range wo.ops {
			delete(kept, relativePath(base, catalog.JoinPath(op.Path)))
		}
	}
	return kept
}

// drifted is the paths whose kept digests no longer match what the router holds.
func drifted(base []string, digests map[string]string, facts converge.Facts) []string {
	var out []string
	for rel, digest := range digests {
		parts, err := catalog.SplitPath(rel)
		shown, held := "", false
		if err == nil {
			shown, held = vyossecret.Shows(catalog.JoinPath(append(append([]string{}, base...), parts...)), facts.Leaf)
		}
		if matches, known := vyossecret.DigestMatches(shown, digest); !held || !known || !matches {
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out
}

func keepDigests(ctx context.Context, m *configTreeModel, digests map[string]string, diags *diag.Diagnostics) {
	var d diag.Diagnostics
	m.SecretsWODigests, d = types.MapValueFrom(ctx, types.StringType, digests)
	diags.Append(d...)
}

// secretChanged fails a plan that found a write-only secret changed on the router.
func secretChanged(diags *diag.Diagnostics, paths []string) {
	diags.AddError("A write-only secret was changed on the router", fmt.Sprintf(
		"Under these nodes the router holds something else than what this resource last set, or nothing at all:\n\n  %s\n\n"+
			"The values are in no state, so they cannot be sent again from what the provider has. "+
			"Change secrets_wo_version to have secrets_wo sent again: with the value the router is to hold, "+
			"or with the value someone set on the router, to keep that.",
		strings.Join(paths, "\n  ")))
}

// unchecked warns of secrets whose value on the router cannot be told from the one sent.
func (r *configTreeResource) unchecked(ctx context.Context, base []string, wo *secrets, diags *diag.Diagnostics) {
	if wo == nil {
		return
	}
	var said []string
	for _, v := range wo.held {
		if v.State == vyossecret.Unchecked {
			said = append(said, relativePath(base, v.Path)+": "+v.Note)
		}
	}
	if len(said) == 0 {
		return
	}
	tflog.Warn(ctx, "a write-only secret is not checked against the router", map[string]any{"nodes": said})
	diags.AddWarning("A write-only secret is not checked against the router", fmt.Sprintf(
		"After the commit the router holds, under these nodes, a value that cannot be told from the value sent:\n\n  %s\n\n"+
			"From now on only that it stays as it is will be checked.",
		strings.Join(said, "\n  ")))
}

func (r *configTreeResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// foreignNodes lists what the router has under the path that the declaration does not cover.
func foreignNodes(spec converge.Spec, facts converge.Facts, kindOf converge.KindOf) []string {
	o, err := converge.Observe(spec, facts, kindOf)
	if err != nil {
		return nil
	}
	return o.Foreign
}

// observed builds the state: the declaration with each node as the router
// has it; a node it does not have is left out, so the next plan shows it
// made. Write-only secrets are in no state.
func (r *configTreeResource) observed(ctx context.Context, m configTreeModel, spec converge.Spec, facts converge.Facts) (configTreeModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	o, err := converge.Observe(spec, facts, r.router.kindOf)
	if err != nil {
		diags.AddError("The declaration contradicts itself", err.Error())
		return m, diags
	}
	out := m
	out.ID = types.StringValue(idFor(spec.Path))

	// Each argument gets its own declared nodes back; an unset one stays null.
	plain, secret := map[string]string{}, map[string]string{}
	for k := range knownStringMap(m.Values) {
		if v, ok := o.Values[k]; ok {
			plain[k] = v
		}
	}
	for k := range knownStringMap(m.Secrets) {
		if v, ok := o.Values[k]; ok {
			secret[k] = v
		}
	}
	// Empty, not nil: a nil slice makes a null set, and `flags = []` in the
	// configuration must stay an empty set.
	flags := []string{}
	for f := range o.Flags {
		flags = append(flags, f)
	}
	sort.Strings(flags)

	var d diag.Diagnostics
	if !m.Values.IsNull() {
		out.Values, d = types.MapValueFrom(ctx, types.StringType, plain)
		diags.Append(d...)
	}
	if !m.Secrets.IsNull() {
		out.Secrets, d = types.MapValueFrom(ctx, types.StringType, secret)
		diags.Append(d...)
	}
	if !m.Lists.IsNull() {
		out.Lists, d = types.MapValueFrom(ctx, stringSet, o.Lists)
		diags.Append(d...)
	}
	if !m.Flags.IsNull() {
		out.Flags, d = types.SetValueFrom(ctx, types.StringType, flags)
		diags.Append(d...)
	}
	if !m.Declaration.IsNull() {
		out.Declaration, d = r.observedDeclaration(ctx, m.Declaration, spec.Path, o)
		diags.Append(d...)
	}
	out.Foreign, d = types.SetValueFrom(ctx, types.StringType, append([]string{}, o.Foreign...))
	diags.Append(d...)
	out.SecretsWO = types.MapNull(types.StringType)
	return out, diags
}

// observedDeclaration is the declaration map as the router has it: a leaf the value the
// router holds; a multi or a tag node the array as declared when the router
// holds those values, its values sorted when it holds others; and a node the
// router does not have is left out, so the next plan shows it made.
func (r *configTreeResource) observedDeclaration(ctx context.Context, m types.Map, base []string, o converge.Observed) (types.Map, diag.Diagnostics) {
	var diags diag.Diagnostics
	known := knownStringMap(m)
	if r.router == nil || r.router.kindOf == nil || len(known) == 0 {
		return m, diags
	}
	els := map[string]attr.Value{}
	for k, v := range known {
		parts, err := catalog.SplitPath(k)
		if err != nil {
			els[k] = types.StringValue(v)
			continue
		}
		kind, ok := r.router.kindOf(append(append([]string{}, base...), parts...))
		if !ok {
			els[k] = types.StringValue(v)
			continue
		}
		switch {
		case v == "":
			if o.Flags[k] {
				els[k] = types.StringValue("")
			}
		case kind == catalog.KindLeaf:
			if got, held := o.Values[k]; held {
				els[k] = types.StringValue(got)
			}
		case kind == catalog.KindMulti || kind == catalog.KindTag:
			if vs, held := o.Lists[k]; held {
				if sameValues(v, vs) {
					els[k] = types.StringValue(v)
				} else {
					els[k] = types.StringValue(declarationJSON(vs))
				}
			}
		default:
			els[k] = types.StringValue(v)
		}
	}
	return types.MapValueMust(types.StringType, els), diags
}

// adoptedModel adopts the router's configuration as the state after an
// import: leaves to values, multi and tag nodes to lists, bare nodes to
// flags. An argument nothing went to stays null, or the next plan would
// change what was just imported.
func adoptedModel(ctx context.Context, p []string, f converge.Facts, kindOf converge.KindOf) (configTreeModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	values, lists := map[string]string{}, map[string][]string{}
	var flags []string
	f.EachLeaf(func(k, v string) { values[relativePath(p, k)] = v })
	f.EachMulti(func(k string, vs []string) { lists[relativePath(p, k)] = vs })
	tags := map[string]bool{}
	f.EachObject(func(k string, keys []string) {
		if converge.ListIsTag(k, f, kindOf) {
			tags[k] = true
			lists[relativePath(p, k)] = append([]string{}, keys...)
		}
	})
	f.EachObject(func(k string, keys []string) {
		if len(keys) != 0 || tags[k] {
			return
		}
		// An empty tag value is declared by the tag node's list, not a flag of its own.
		if parts, err := catalog.SplitPath(k); err == nil && len(parts) > 0 && tags[catalog.JoinPath(parts[:len(parts)-1])] {
			return
		}
		flags = append(flags, relativePath(p, k))
	})
	sort.Strings(flags)

	m := configTreeModel{
		ID:               types.StringValue(idFor(p)),
		Path:             types.StringValue(catalog.JoinPath(p)),
		Mode:             types.StringValue(string(converge.Declared)),
		Values:           types.MapNull(types.StringType),
		Lists:            types.MapNull(stringSet),
		Flags:            types.SetNull(types.StringType),
		Declaration:      types.MapNull(types.StringType),
		Secrets:          types.MapNull(types.StringType),
		SecretsWO:        types.MapNull(types.StringType),
		SecretsWOVersion: types.StringNull(),
		SecretsWODigests: types.MapNull(types.StringType),
		IgnoreKeys:       types.SetNull(types.StringType),
	}
	var d diag.Diagnostics
	// A write-only secret has nothing on the router to read; none is recorded.
	m.SecretsWOKeys, d = types.SetValueFrom(ctx, types.StringType, []string{})
	diags.Append(d...)
	m.SecretsWODigests, d = types.MapValueFrom(ctx, types.StringType, map[string]string{})
	diags.Append(d...)
	if len(values) > 0 {
		m.Values, d = types.MapValueFrom(ctx, types.StringType, values)
		diags.Append(d...)
	}
	if len(lists) > 0 {
		m.Lists, d = types.MapValueFrom(ctx, stringSet, lists)
		diags.Append(d...)
	}
	if len(flags) > 0 {
		m.Flags, d = types.SetValueFrom(ctx, types.StringType, flags)
		diags.Append(d...)
	}
	m.Foreign, d = types.SetValueFrom(ctx, types.StringType, []string{})
	diags.Append(d...)
	return m, diags
}

// idPath is the path an ID names; see idFor.
func idPath(id types.String) ([]string, diag.Diagnostics) {
	var diags diag.Diagnostics
	if id.ValueString() == rootID {
		return nil, diags
	}
	p, err := catalog.SplitPath(id.ValueString())
	if err != nil {
		diags.AddError("Not a path to import", fmt.Sprintf("The ID %q is not a configuration path, and not %q for the whole configuration.", id.ValueString(), rootID))
	}
	return p, diags
}

func describePath(p []string) string {
	if len(p) == 0 {
		return "the whole configuration"
	}
	return `"` + catalog.JoinPath(p) + `"`
}

// writeFailed names what went wrong with a write.
func writeFailed(err error) (summary, detail string) {
	if errors.Is(err, errStaleSession) {
		return "The router session does not see the active configuration", err.Error()
	}
	var not *NotConvergedError
	if errors.As(err, &not) {
		if not.Deferred {
			return "The router does not match the declaration after writing", not.Error()
		}
		if len(not.Secrets) > 0 {
			return "The router does not hold a write-only secret it was sent", not.Error()
		}
		return "The router does not match the declaration after writing",
			not.Error() + "\n\nThe router accepted the commands and still shows a difference. A value that VyOS rewrites or drops " +
				"when it commits can never be found as it was declared; such a value belongs in secrets_wo, which is not compared. " +
				"Anything else the router refuses is said in its own words above."
	}
	var unheld *SecretNotHeldError
	if errors.As(err, &unheld) {
		return "The router does not hold a write-only secret it was sent", unheld.Error()
	}
	var apiErr *vyosapi.Error
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest {
		return "The router rejected the configuration",
			apiErr.Message + "\n\nThe router's configuration is read again before the next attempt, and the plan is made from what the commit left behind."
	}
	return "Cannot write the router's configuration", err.Error()
}

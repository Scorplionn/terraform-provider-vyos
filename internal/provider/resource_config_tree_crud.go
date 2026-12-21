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

// checked turns the model into a declaration, refusing what cannot be: a
// declaration that contradicts itself, and, when there is a catalog, a
// path the catalog does not know. wo are the write-only secrets, which are
// in the configuration alone: Terraform keeps them out of the plan and of
// the state. Null sends none.
//
// The write-only secrets are checked with the rest, that they contradict
// nothing, and come apart again: they are commands to send, not values to
// compare. The router is never asked whether it has them, for it rewrites
// or drops such a value when it commits; so they are sent once, with the
// first plan, and what the declaration is compared with has none of them.
// What they declared is told to the engine all the same: what the router
// made of a secret is the resource's to take away, and nobody's stranger.
func (r *configTreeResource) checked(ctx context.Context, m configTreeModel, wo types.Map) (converge.Spec, []vyosapi.Operation, diag.Diagnostics) {
	all, diags := m.declaration(wo)
	if diags.HasError() {
		return all, nil, diags
	}
	// The other paths are relative to the path; without it the catalog
	// would be asked about the wrong ones. It is known when applied.
	if m.Path.IsUnknown() {
		checked(nil, all, &diags)
		return all, nil, diags
	}
	checked(r.router, all, &diags)

	spec := all
	spec.Values = maps.Clone(all.Values)
	spec.WriteOnly = woPaths(wo)
	var once []vyosapi.Operation
	for _, rel := range spec.WriteOnly {
		// As the arguments name it: relative to the path.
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
		// Creating in subtree mode removes what is not declared. Over a
		// path that has such configuration that is a decision to see in
		// full first, which is what importing is for.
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

	// A state that holds nothing but the ID is one just imported. The
	// router's configuration under the path becomes the declaration, for
	// the user to cut down to what the resource should own.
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
		// An ID with a typo in it would otherwise be imported as a resource
		// over nothing, and the state would hold an empty resource.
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

	// No write-only secrets: they are in no state, and nothing is written.
	// Whether the router still holds what it held of them is not asked here
	// but in ModifyPlan: an error in Read would stop the apply that changes
	// secrets_wo_version before the update that sends the secrets again,
	// which is the way out of that error, could be reached.
	spec, diags := state.declaration(types.MapNull(types.StringType))
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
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

// ModifyPlan is where a plan is told of a write-only secret that was
// changed on the router. What the router holds of each secret is kept in
// the state as a digest; the router is read against these digests, and a
// plan that finds them not matching fails, naming the nodes. The state is
// left as it is: the error is of the plan, and the resource stays.
//
// A plan that changes secrets_wo_version is left alone: it sends the
// secrets again, and the update checks what the router holds of them
// afterwards. So the plan that is the way out of this error goes through.
//
// This is called before the apply as well as before the plan, and for a
// plan made without a refresh: so the router is asked here, and not what
// Read saw.
func (r *configTreeResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	// Creating sends the secrets, and checks them when it does; destroying
	// writes nothing. Either comes as a state, or a plan, that is null.
	if r.router == nil || req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var plan, state configTreeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if state.Path.IsUnknown() || plan.Path.IsUnknown() {
		return
	}
	if !plan.SecretsWOVersion.Equal(state.SecretsWOVersion) {
		return
	}
	digests := knownStringMap(state.SecretsWODigests)
	if len(digests) == 0 {
		return
	}
	spec, diags := state.declaration(types.MapNull(types.StringType))
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	facts, err := r.router.readSteadily(ctx, spec.Path)
	if err != nil {
		// Not this plan's to say: the update reads the router again before
		// it writes, and says then.
		resp.Diagnostics.AddWarning("A write-only secret cannot be checked against the router",
			"The router's configuration could not be read, so whether a write-only secret was changed on the router is not known:\n"+err.Error()+
				"\n\nThe apply checks again before it writes anything.")
		return
	}
	if gone := drifted(spec.Path, digests, facts); len(gone) > 0 {
		secretChanged(&resp.Diagnostics, gone)
	}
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
	// The write-only secrets are nowhere to compare with. They are sent
	// when what says they changed has changed; then the ones no longer
	// declared go, by the paths the state kept of them. When the version
	// is the same, nothing of them is sent.
	wo, sent := types.MapNull(types.StringType), false
	if !plan.SecretsWOVersion.Equal(state.SecretsWOVersion) {
		wo, sent = config.SecretsWO, true
	}
	spec, once, diags := r.checked(ctx, plan, wo)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	// What the declaration names now, sent or not: it is what the secrets
	// given up are told apart from.
	if !sent {
		spec.WriteOnly = woPaths(config.SecretsWO)
	}
	kept := knownStrings(state.SecretsWOKeys)
	dropped := noLongerWO(state.SecretsWOKeys, config.SecretsWO)
	spec.Drop = dropped
	if sent {
		kept = woPaths(config.SecretsWO)
	} else {
		// The paths of the secrets that went are stale in the state: the
		// nodes are taken away, and the state keeps none of them.
		kept = slices.DeleteFunc(kept, func(p string) bool { return dropped[p] })
	}
	// What the resource declared before is what the state has: the nodes it
	// gave up go off the router with this update, in the same commit.
	before, diags := state.declaration(types.MapNull(types.StringType))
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
	// The secrets sent before and not now are to be still what the router
	// held then. The plan said so already (ModifyPlan); this is once more,
	// right before the first write, for what may have changed on the router
	// since the plan was made, and for an apply that comes without a plan
	// of its own. It comes before anything is written: over a changed
	// secret nothing else is to be written either.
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

// noLongerWO is what of the recorded write-only secrets is not declared
// any more: those nodes go, whatever they carry.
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

// keepWO records in the state the paths of the write-only secrets the
// resource has sent. Their values are kept nowhere, not in the state; the
// paths are, and are what the resource takes away when it is destroyed.
func keepWO(ctx context.Context, m *configTreeModel, paths []string, diags *diag.Diagnostics) {
	var d diag.Diagnostics
	m.SecretsWOKeys, d = types.SetValueFrom(ctx, types.StringType, paths)
	diags.Append(d...)
}

// droppedWO is every node the write-only secrets set, for the resource's
// removal: it is known by its path alone.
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
	// Terraform tells nothing of the configuration when a resource is
	// destroyed: the nodes the write-only secrets set are known by the
	// paths the state kept.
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

// digestsOf are the digests of what the router holds of the secrets sent,
// by path relative to base: of a secret it holds, and of a value of one it
// cannot check, for a later plan is to tell of a change in either. Of a
// secret of which it holds nothing there is nothing to keep. read false
// is a router that could not be read back: nothing is kept of them then.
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

// carried are the digests of the secrets that were sent before and are
// neither sent now nor taken away: what the router held of them is kept.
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

// drifted are the paths, relative to base, of the secrets whose digest is
// kept under which the router holds something else than what it held when
// the digest was made, or nothing at all.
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

// secretChanged is the error of a plan that found a write-only secret
// changed on the router, at the paths, which are relative to the path.
func secretChanged(diags *diag.Diagnostics, paths []string) {
	diags.AddError("A write-only secret was changed on the router", fmt.Sprintf(
		"Under these nodes the router holds something else than what this resource last set, or nothing at all:\n\n  %s\n\n"+
			"The values are in no state, so they cannot be sent again from what the provider has. "+
			"Change secrets_wo_version to have secrets_wo sent again: with the value the router is to hold, "+
			"or with the value someone set on the router, to keep that.",
		strings.Join(paths, "\n  ")))
}

// unchecked warns of the secrets of which what the router holds could not
// be told from the value sent.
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

// foreignNodes lists what the router has under the declaration's path that
// the declaration does not cover.
func foreignNodes(spec converge.Spec, facts converge.Facts, kindOf converge.KindOf) []string {
	o, err := converge.Observe(spec, facts, kindOf)
	if err != nil {
		return nil
	}
	return o.Foreign
}

// observed is the model for the state: the arguments as declared, with
// every node as the router has it. A node the router does not have is
// missing from its argument, so that the next plan shows it being made.
// The write-only secrets are in no state.
func (r *configTreeResource) observed(ctx context.Context, m configTreeModel, spec converge.Spec, facts converge.Facts) (configTreeModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	o, err := converge.Observe(spec, facts, r.router.kindOf)
	if err != nil {
		diags.AddError("The declaration contradicts itself", err.Error())
		return m, diags
	}
	out := m
	out.ID = types.StringValue(idFor(spec.Path))

	// One declaration was spread over arguments; each gets its own back.
	// An argument that was not given stays that way.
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
	var flags []string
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
	out.Foreign, d = types.SetValueFrom(ctx, types.StringType, append([]string{}, o.Foreign...))
	diags.Append(d...)
	out.SecretsWO = types.MapNull(types.StringType)
	return out, diags
}

// adoptedModel is the state of a resource just imported: everything under
// the path as the router has it. A leaf goes to values, a multi node and
// a tag node to lists (the values of a tag node are what declares it), and
// a node that is there on its own to flags. An argument nothing went to is
// left null, as it is after create for a configuration that leaves it out:
// otherwise the next plan would change what was just imported.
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
		// A value of a tag node with nothing under it is declared by the
		// list of the tag node, and is not a flag of its own.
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
		Secrets:          types.MapNull(types.StringType),
		SecretsWO:        types.MapNull(types.StringType),
		SecretsWOVersion: types.StringNull(),
		SecretsWODigests: types.MapNull(types.StringType),
		IgnoreKeys:       types.SetNull(types.StringType),
	}
	var d diag.Diagnostics
	// Nothing of a write-only secret is on the router to be read: none
	// is recorded, as after a create that sends none.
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

// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
	"github.com/Scorplionn/terraform-provider-vyos/internal/converge"
)

// Names of the arguments, for diagnostics that point at one.
const (
	attrPath       = "path"
	attrMode       = "mode"
	attrValues     = "values"
	attrLists      = "lists"
	attrFlags      = "flags"
	attrSecrets    = "secrets"
	attrSecretsWO  = "secrets_wo"
	attrWOKeys     = "secrets_wo_keys"
	attrWOVersion  = "secrets_wo_version"
	attrWODigests  = "secrets_wo_digests"
	attrIgnoreKeys = "ignore_keys"
	attrForeign    = "foreign"
)

// rootID is the ID of the resource about the whole configuration, which
// has no path to be named by.
const rootID = "root"

// stringSet is a node's values. Their order is nothing to the router, and
// the router names them in an order of its own: they are a set.
var stringSet = types.SetType{ElemType: types.StringType}

// configTreeResource is vyos_config_tree: the configuration under one
// path, as the user declares it.
type configTreeResource struct {
	router *router
}

var (
	_ resource.Resource                   = &configTreeResource{}
	_ resource.ResourceWithConfigure      = &configTreeResource{}
	_ resource.ResourceWithImportState    = &configTreeResource{}
	_ resource.ResourceWithModifyPlan     = &configTreeResource{}
	_ resource.ResourceWithValidateConfig = &configTreeResource{}
)

type configTreeModel struct {
	ID               types.String `tfsdk:"id"`
	Path             types.String `tfsdk:"path"`
	Mode             types.String `tfsdk:"mode"`
	Values           types.Map    `tfsdk:"values"`
	Lists            types.Map    `tfsdk:"lists"`
	Flags            types.Set    `tfsdk:"flags"`
	Secrets          types.Map    `tfsdk:"secrets"`
	SecretsWO        types.Map    `tfsdk:"secrets_wo"`
	SecretsWOVersion types.String `tfsdk:"secrets_wo_version"`
	SecretsWOKeys    types.Set    `tfsdk:"secrets_wo_keys"`
	SecretsWODigests types.Map    `tfsdk:"secrets_wo_digests"`
	IgnoreKeys       types.Set    `tfsdk:"ignore_keys"`
	Foreign          types.Set    `tfsdk:"foreign"`
}

func (r *configTreeResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_config_tree"
}

func (r *configTreeResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	const relative = "Paths are relative to `path` and written the way the CLI shows them. "
	resp.Schema = schema.Schema{
		MarkdownDescription: "The configuration under one path of a VyOS router, declared in full. " +
			"A write is one commit, and the router is read back afterwards: the resource reports success only when the router " +
			"has the declared configuration. What the resource owns is set by `mode`: with `declared` it is the nodes it declares " +
			"and nothing else; with `subtree` it is everything under `path`, and what it does not declare is removed.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The path, or `root` for the whole configuration.",
			},
			attrPath: schema.StringAttribute{
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				MarkdownDescription: "The configuration path the resource is about, such as `system`, `interfaces ethernet eth0` " +
					"or `protocols static`. The empty string is the whole configuration. Changing it replaces the resource.",
			},
			attrMode: schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(string(converge.Declared)),
				MarkdownDescription: "How much of what is under `path` the resource owns. `declared`: the nodes it declares and nothing else. " +
					"`subtree`: everything under `path`; what it does not declare, and does not ignore, is removed. Default `declared`.",
			},
			attrValues: schema.MapAttribute{
				Optional:    true,
				ElementType: types.StringType,
				MarkdownDescription: relative + "Each names a node that must carry exactly this one value: a leaf (`host-name = \"vyos\"`), " +
					"or a multi node that must be left with this one value alone (`address = \"192.0.2.1/24\"` takes the node's other values away). " +
					"The empty value asks only for the node to exist.",
			},
			attrLists: schema.MapAttribute{
				Optional:    true,
				ElementType: stringSet,
				MarkdownDescription: relative + "Each names a node that must carry exactly these values and no others: a multi node " +
					"(`name-server = [\"1.1.1.1\", \"8.8.8.8\"]`), or a tag node, whose values are nodes of their own " +
					"(`rule = [\"10\", \"20\"]` removes every other rule, with what is under it). " +
					"The order of the values means nothing. An empty list removes every value.",
			},
			attrFlags: schema.SetAttribute{
				Optional:    true,
				ElementType: types.StringType,
				MarkdownDescription: relative + "Nodes that must exist, whatever their contents: `disable`, or `ethernet eth0` for an interface " +
					"that other resources fill. A flag never removes what is under the node.",
			},
			attrSecrets: schema.MapAttribute{
				Optional:    true,
				Sensitive:   true,
				ElementType: types.StringType,
				MarkdownDescription: relative + "What `values` is, for values that must not be shown in the plan. " +
					"They are still written to the state, and compared with the router: for what the router keeps as it was sent.",
			},
			attrSecretsWO: schema.MapAttribute{
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				ElementType: types.StringType,
				MarkdownDescription: relative + "What `values` is, for values that must not be written anywhere, neither to the plan nor to the state. " +
					"Needs Terraform or OpenTofu 1.11 or later. They are sent when the resource is created and whenever `secrets_wo_version` changes, " +
					"and never compared as values are: that is for nodes whose value the router rewrites when it commits, such as `plaintext-password`. " +
					"After they were sent the router is asked to hold them all the same: as they were sent, or as the hash it makes of them, " +
					"which is checked for the password of a login user and for the key of an SNMPv3 user. " +
					"What it holds then is kept as a digest, with which every later plan tells whether a write-only secret was changed on the router. " +
					"What the router made of such a value, as the hash of a password, goes with it.",
			},
			attrWOVersion: schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Any string that changes when `secrets_wo` change. It is what makes Terraform send them again: " +
					"the secrets themselves are nowhere to compare with. It is also the way out of a plan that fails because " +
					"a write-only secret was changed on the router: change it, and the secrets are sent again.",
			},
			attrWOKeys: schema.SetAttribute{
				Computed:    true,
				ElementType: types.StringType,
				MarkdownDescription: relative + "The nodes that `secrets_wo` set, by path. The values are kept nowhere, not in the state; the paths are, " +
					"and are what the resource takes away when it is destroyed, or when the secrets are sent again without one of them.",
			},
			attrWODigests: schema.MapAttribute{
				Computed:    true,
				ElementType: types.StringType,
				MarkdownDescription: relative + "For every node `secrets_wo` set, a digest of what the router came to hold under it, which is not the value: " +
					"the value is in no state. Every plan checks the router against these digests, and fails when a write-only secret was changed " +
					"on the router, naming the nodes. To have the secrets sent again, change `secrets_wo_version`.",
			},
			attrIgnoreKeys: schema.SetAttribute{
				Optional:    true,
				ElementType: types.StringType,
				MarkdownDescription: relative + "What this resource leaves alone, such as `hw-id`, which the router sets itself. " +
					"In `subtree` mode it is not removed, and neither is any node it is under.",
			},
			attrForeign: schema.SetAttribute{
				Computed:    true,
				ElementType: types.StringType,
				MarkdownDescription: relative + "What the router has under `path` that this resource does not declare and does not ignore. " +
					"`subtree` mode removes it at the next apply. `declared` mode leaves it and reports nothing.",
			},
		},
	}
}

func (r *configTreeResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	rt, ok := req.ProviderData.(*router)
	if !ok {
		resp.Diagnostics.AddError("Provider set up unexpectedly", "The resource was given something other than a router.")
		return
	}
	r.router = rt
}

func idFor(p []string) string {
	if len(p) == 0 {
		return rootID
	}
	return catalog.JoinPath(p)
}

// relativePath turns an absolute path into what the arguments use.
func relativePath(base []string, abs string) string {
	if len(base) == 0 {
		return abs
	}
	return strings.TrimPrefix(abs, catalog.JoinPath(base)+" ")
}

// pathParts splits the path argument. The empty path is the whole
// configuration. A path that is still unknown at plan time gives nothing
// to resolve the other paths against; the catalog is asked when the
// resource is applied and the path is known.
func pathParts(s types.String) ([]string, diag.Diagnostics) {
	var diags diag.Diagnostics
	if s.IsNull() || s.IsUnknown() || strings.TrimSpace(s.ValueString()) == "" {
		return nil, diags
	}
	parts, err := catalog.SplitPath(s.ValueString())
	if err != nil {
		diags.AddAttributeError(path.Root(attrPath), "Not a path", err.Error())
	}
	return parts, diags
}

// knownStrings returns the strings of a set that are known. A value that
// is still unknown at plan time is left out: the router will be asked
// about it when it is applied.
func knownStrings(s types.Set) []string {
	var out []string
	if s.IsNull() || s.IsUnknown() {
		return nil
	}
	for _, v := range s.Elements() {
		if str, ok := v.(types.String); ok && !str.IsUnknown() && !str.IsNull() {
			out = append(out, str.ValueString())
		}
	}
	return out
}

// knownStringMap returns the string values of a map of strings that are
// known; see knownStrings.
func knownStringMap(m types.Map) map[string]string {
	out := map[string]string{}
	if m.IsNull() || m.IsUnknown() {
		return out
	}
	for k, v := range m.Elements() {
		if str, ok := v.(types.String); ok && !str.IsUnknown() && !str.IsNull() {
			out[k] = str.ValueString()
		}
	}
	return out
}

// knownLists returns the values of a map of sets of strings that are
// known, each as a list: what the engine works with.
func knownLists(m types.Map) (map[string][]string, diag.Diagnostics) {
	var diags diag.Diagnostics
	out := map[string][]string{}
	if m.IsNull() || m.IsUnknown() {
		return out, diags
	}
	for k, v := range m.Elements() {
		set, ok := v.(types.Set)
		if !ok {
			diags.AddAttributeError(path.Root(attrLists).AtMapKey(k), "Not a set", "The value is not a set of strings.")
			continue
		}
		if set.IsNull() || set.IsUnknown() {
			continue
		}
		var values []string
		diags.Append(set.ElementsAs(context.Background(), &values, false)...)
		// The values of a multi node may have spaces in them; the values of
		// a tag node are refused for it where the catalog knows the node for
		// a tag node, for a tag value is a component of the path.
		out[k] = values
	}
	return out, diags
}

// declaration turns the model into what the engine works with. The
// write-only secrets are in no plan and in no state, so they are not in
// the model the plan gives: they come apart, from the configuration, and
// only while they are being sent. Null means none.
func (m configTreeModel) declaration(wo types.Map) (converge.Spec, diag.Diagnostics) {
	var diags diag.Diagnostics
	s := converge.Spec{}

	s.Path, diags = pathParts(m.Path)
	if m.Mode.IsUnknown() {
		// Nothing can be said about a mode that is not known yet.
		return s, diags
	}
	mode, err := converge.ParseMode(m.Mode.ValueString())
	if err != nil {
		diags.AddAttributeError(path.Root(attrMode), "Unknown mode", err.Error())
		return s, diags
	}
	s.Mode = mode

	s.Values = knownStringMap(m.Values)
	groups := []struct {
		attr string
		m    types.Map
	}{
		{attrSecrets, m.Secrets},
		{attrSecretsWO, wo},
	}
	for _, g := range groups {
		for k, v := range knownStringMap(g.m) {
			if _, also := s.Values[k]; also {
				diags.AddAttributeError(path.Root(g.attr).AtMapKey(k), "Declared twice",
					fmt.Sprintf("%q names the same node as an entry of another argument; a node is declared once.", k))
				continue
			}
			s.Values[k] = v
		}
	}
	var d diag.Diagnostics
	s.Lists, d = knownLists(m.Lists)
	diags.Append(d...)
	s.Flags = map[string]bool{}
	for _, f := range knownStrings(m.Flags) {
		s.Flags[f] = true
	}
	for _, ig := range knownStrings(m.IgnoreKeys) {
		parts, err := catalog.SplitPath(ig)
		if err != nil {
			diags.AddAttributeError(path.Root(attrIgnoreKeys), "Not a path", err.Error())
			continue
		}
		s.Ignore = append(s.Ignore, parts)
	}
	return s, diags
}

// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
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
	attrPath        = "path"
	attrMode        = "mode"
	attrValues      = "values"
	attrLists       = "lists"
	attrFlags       = "flags"
	attrDeclaration = "declaration"
	attrSecrets     = "secrets"
	attrSecretsWO   = "secrets_wo"
	attrWOKeys      = "secrets_wo_keys"
	attrWOVersion   = "secrets_wo_version"
	attrWODigests   = "secrets_wo_digests"
	attrIgnoreKeys  = "ignore_keys"
	attrForeign     = "foreign"
)

// rootID is the ID of the whole-configuration resource, which has no path.
const rootID = "root"

// stringSet is a node's values: the router orders them itself, so they are a set.
var stringSet = types.SetType{ElemType: types.StringType}

// configTreeResource is vyos_config_tree: the configuration under one path, as declared.
type configTreeResource struct {
	router *router
}

var (
	_ resource.Resource                   = &configTreeResource{}
	_ resource.ResourceWithConfigure      = &configTreeResource{}
	_ resource.ResourceWithImportState    = &configTreeResource{}
	_ resource.ResourceWithModifyPlan     = &configTreeResource{}
	_ resource.ResourceWithValidateConfig = &configTreeResource{}
	_ resource.ResourceWithMoveState      = &configTreeResource{}
)

type configTreeModel struct {
	ID               types.String `tfsdk:"id"`
	Path             types.String `tfsdk:"path"`
	Mode             types.String `tfsdk:"mode"`
	Values           types.Map    `tfsdk:"values"`
	Lists            types.Map    `tfsdk:"lists"`
	Flags            types.Set    `tfsdk:"flags"`
	Declaration      types.Map    `tfsdk:"declaration"`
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
	resp.Schema = configTreeSchema()
}

// configTreeSchema is the schema of vyos_config_tree. MoveState builds the
// moved target state against the same schema.
func configTreeSchema() schema.Schema {
	const relative = "Paths are relative to `path` and written the way the CLI shows them. "
	return schema.Schema{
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
					"The empty value is refused: a node that only has to exist is declared in `flags`.",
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
					"that other resources fill. A flag never removes what is under the node. This is the one way to declare a node " +
					"that only has to exist: an empty value in `values` or `secrets` is refused.",
			},
			attrDeclaration: schema.MapAttribute{
				Optional:    true,
				ElementType: types.StringType,
				MarkdownDescription: relative + "One map for what `values`, `lists` and `flags` split by the kind of the node: the key is a path " +
					"relative to `path`, and the catalog of the router's version says what the node is. A leaf takes the value; " +
					"a multi or a tag node takes a JSON array of strings, made with `jsonencode` (the multi's values, or the tag " +
					"node's node names); an empty string declares the node as a flag. An entry may not name a node that `values`, " +
					"`secrets`, `lists` or `flags` name, and the catalog must know the node, or the entry is refused. " +
					"The arrays are read as sets: their order means nothing, and the state keeps them as written while the router holds the same values.",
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
					"Needs Terraform or OpenTofu 1.11 or later. They are sent when the resource is created, whenever `secrets_wo_version` changes, " +
					"and whenever the router does not hold them: every plan compares the two, and what differs is sent at the apply. " +
					"It fits nodes whose value the router rewrites when it commits, such as `plaintext-password`. " +
					"After they were sent the router is asked to hold them all the same: as they were sent, or as the hash it makes of them, " +
					"which is checked for the password of a login user and for the key of an SNMPv3 user. " +
					"What it holds then is kept as a digest, with which every later plan tells whether a write-only secret was changed on the router. " +
					"What the router made of such a value, as the hash of a password, goes with it.",
			},
			attrWOVersion: schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Any string; a new one sends all of `secrets_wo` again. It is not needed when `secrets_wo` change: the provider compares `secrets_wo` with the router at every plan, " +
					"and sends what differs. A secret the router holds in a form the provider cannot check is the exception: " +
					"its new value is sent only with a new `secrets_wo_version`.",
			},
			attrWOKeys: schema.SetAttribute{
				Computed:    true,
				ElementType: types.StringType,
				MarkdownDescription: relative + "The nodes that `secrets_wo` set, by path. The values are kept nowhere, not in the state; the paths are, " +
					"and are what the resource takes away when it is destroyed, or at the next apply after `secrets_wo` no longer names one of them. " +
					"The plan writes them as the configuration has them: a key added or taken out is a change of its own there.",
			},
			attrWODigests: schema.MapAttribute{
				Computed:    true,
				Sensitive:   true,
				ElementType: types.StringType,
				MarkdownDescription: relative + "For every node `secrets_wo` set, a digest of what the router came to hold under it, which is not the value: " +
					"the value is in no state. Every plan compares the router with these digests: what the router does not hold as it did is sent again, " +
					"and what changed on the router is said in a warning, naming the nodes. In a plan that changes anything, the digests are shown " +
					"as known after apply, for the apply decides them. " +
					"The digests are marked sensitive: a salted hash still lets a weak password be told apart by brute force. Sensitive hides them from the plan and the CLI output; the state still holds them — restrict who can read it.",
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
					"`subtree` mode removes it: the refresh writes it here, the plan shows it as a change, and the next apply removes it. " +
					"`declared` mode leaves it and reports nothing. The names are paths, and one can be a secret of its own, " +
					"as the community of an SNMP server: such a name is shown as `(sensitive value N)`, one number per name, " +
					"in `foreign`, in warnings and in errors. The list of the nodes the provider takes for secrets is its own; " +
					"a secret declared in `values`, `lists` or `declaration` is shown as what it is.",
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

// pathParts splits the path argument; the empty path is the whole
// configuration, an unknown one gives nil. Catalog checks wait for apply.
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

// knownStrings returns a set's known values; unknown plan-time values are left out until apply.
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

// knownStringMap is knownStrings for a map of strings; see knownStrings.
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

// knownLists returns a map of string sets as the engine's lists, known values only.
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
		// Multi node values may contain spaces; tag node values may not,
		// a tag value is a path component.
		out[k] = values
	}
	return out, diags
}

// declaration turns the model into a spec. Write-only secrets are not in
// the plan model; they come from the configuration via wo, null for none.
// The declaration map is expanded by the node catalog, which the router holds.
func (r *configTreeResource) declaration(m configTreeModel, wo types.Map) (converge.Spec, diag.Diagnostics) {
	var diags diag.Diagnostics
	s := converge.Spec{}

	s.Path, diags = pathParts(m.Path)
	if m.Mode.IsUnknown() {
		return s, diags
	}
	mode, err := converge.ParseMode(m.Mode.ValueString())
	if err != nil {
		diags.AddAttributeError(path.Root(attrMode), "Unknown mode", err.Error())
		return s, diags
	}
	s.Mode = mode

	s.Values = knownStringMap(m.Values)
	// One way to declare a node that only has to exist: flags. The engine
	// would take an empty value as one, but the renderer needs the rule kept.
	for k, v := range s.Values {
		if v == "" {
			diags.AddAttributeError(path.Root(attrValues).AtMapKey(k), "An empty value is a flag",
				fmt.Sprintf("%q is declared with an empty value: declare a node that only has to exist in flags.", k))
			delete(s.Values, k)
		}
	}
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
			if v == "" {
				diags.AddAttributeError(path.Root(g.attr).AtMapKey(k), "An empty value is a flag",
					fmt.Sprintf("%q is declared with an empty value: declare a node that only has to exist in flags.", k))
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
	r.expandDeclaration(m, &s, &diags)
	return s, diags
}

// expandDeclaration splits the flat map of declaration into values, lists and flags, by
// the kind of each node as the catalog says. An entry may not name a node
// another argument declares, and the catalog must know the node: without the
// kind there is no saying where the value belongs.
func (r *configTreeResource) expandDeclaration(m configTreeModel, s *converge.Spec, diags *diag.Diagnostics) {
	known := knownStringMap(m.Declaration)
	if len(known) == 0 {
		return
	}
	if r.router == nil {
		// The provider is not configured yet — tofu validate, or a configure
		// deferred over unknown arguments: the split waits for the catalog
		// the configured provider will have.
		return
	}
	if r.router.kindOf == nil {
		diags.AddAttributeError(path.Root(attrDeclaration), "The node catalog is required",
			"declaration needs the node catalog of the router's version, which tells a leaf from a multi node: "+
				"use a version the provider carries, or give the catalog in catalog_file.")
		return
	}
	for k, v := range known {
		if _, also := s.Values[k]; also {
			diags.AddAttributeError(path.Root(attrDeclaration).AtMapKey(k), "Declared twice",
				fmt.Sprintf("%q names a node that values, secrets or secrets_wo declare; a node is declared once.", k))
			continue
		}
		if _, also := s.Lists[k]; also {
			diags.AddAttributeError(path.Root(attrDeclaration).AtMapKey(k), "Declared twice",
				fmt.Sprintf("%q names a node that lists declares; a node is declared once.", k))
			continue
		}
		if _, also := s.Flags[k]; also {
			diags.AddAttributeError(path.Root(attrDeclaration).AtMapKey(k), "Declared twice",
				fmt.Sprintf("%q names a node that flags declares; a node is declared once.", k))
			continue
		}
		parts, err := catalog.SplitPath(k)
		if err != nil {
			diags.AddAttributeError(path.Root(attrDeclaration).AtMapKey(k), "Not a path", err.Error())
			continue
		}
		kind, ok := r.router.kindOf(append(append([]string{}, s.Path...), parts...))
		if !ok {
			diags.AddAttributeError(path.Root(attrDeclaration).AtMapKey(k), "The node is not in the catalog",
				fmt.Sprintf("The catalog of the router's version does not know %q, so its kind is not known: "+
					"declare it in values, lists or flags instead.", k))
			continue
		}
		if v == "" {
			s.Flags[k] = true
			continue
		}
		switch kind {
		case catalog.KindLeaf:
			s.Values[k] = v
		case catalog.KindMulti, catalog.KindTag:
			var vs []string
			if err := json.Unmarshal([]byte(v), &vs); err != nil {
				diags.AddAttributeError(path.Root(attrDeclaration).AtMapKey(k), "Not a JSON array",
					fmt.Sprintf("The node is a %s: its value in declaration is a JSON array of strings, made with jsonencode, and %q is not one.", kind, v))
				continue
			}
			s.Lists[k] = vs
		default:
			diags.AddAttributeError(path.Root(attrDeclaration).AtMapKey(k), "The node takes no value",
				fmt.Sprintf("%q is a %s: it has no value of its own. Declare it as a flag, an empty string in declaration, "+
					"or name its children.", k, kind))
		}
	}
}

// declarationJSON makes the canonical form of a node's values in the flat map: a
// JSON array with the values sorted. It is what the state gets when the router
// holds other values than declared; see sameValues for when it holds the same.
func declarationJSON(vs []string) string {
	s := slices.Clone(vs)
	sort.Strings(s)
	b, err := json.Marshal(s)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// sameValues tells whether a declared JSON array names the values the router
// holds, as a set: order and repeats mean nothing. Then the state keeps the array as written: the plan of an
// argument that is not computed must be its configuration, so the array cannot
// be put in another order there, and a state in another order than the
// configuration would show a change at every plan.
func sameValues(declared string, held []string) bool {
	var vs []string
	if err := json.Unmarshal([]byte(declared), &vs); err != nil {
		return false
	}
	return declarationJSON(dedupe(vs)) == declarationJSON(dedupe(held))
}

// dedupe returns the distinct values of vs, in their first order.
func dedupe(vs []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

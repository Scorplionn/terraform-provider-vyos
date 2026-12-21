// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
	"github.com/Scorplionn/terraform-provider-vyos/internal/converge"
)

// The resources of the earlier provider, whose state this one takes over
// through a moved block. Only the path is carried over: the refresh that
// follows reads the router, and the plan then shows what the new
// declaration adds and never what it removes.
const (
	movedBlockTree = "vyos_config_block_tree"
	movedValue     = "vyos_config"
)

// MoveState handles the move from the earlier provider's resources. The
// source state is read as the flat JSON the earlier provider wrote; its
// schema is not redeclared here.
func (r *configTreeResource) MoveState(ctx context.Context) []resource.StateMover {
	return []resource.StateMover{
		{
			StateMover: func(ctx context.Context, req resource.MoveStateRequest, resp *resource.MoveStateResponse) {
				if req.SourceTypeName != movedBlockTree {
					return
				}
				r.moveState(ctx, req, resp, string(converge.Subtree))
			},
		},
		{
			StateMover: func(ctx context.Context, req resource.MoveStateRequest, resp *resource.MoveStateResponse) {
				if req.SourceTypeName != movedValue {
					return
				}
				r.moveState(ctx, req, resp, string(converge.Declared))
			},
		},
	}
}

// moveState carries the path over, as the moved state of this resource.
// The source state's own declarations are left behind: what the resource is
// to own is what the new configuration declares, and the first apply adds
// just that.
func (r *configTreeResource) moveState(ctx context.Context, req resource.MoveStateRequest, resp *resource.MoveStateResponse, mode string) {
	if req.SourceRawState == nil || len(req.SourceRawState.JSON) == 0 {
		resp.Diagnostics.AddError("Cannot move the resource", "The source state is empty.")
		return
	}
	var raw map[string]any
	if err := json.Unmarshal(req.SourceRawState.JSON, &raw); err != nil {
		resp.Diagnostics.AddError("Cannot read the moved state",
			"The source state is not what the earlier provider wrote: "+err.Error())
		return
	}

	var pathStr string
	switch req.SourceTypeName {
	case movedBlockTree:
		v, ok := raw["path"]
		if !ok {
			resp.Diagnostics.AddError("Cannot move the resource", "The source state has no path.")
			return
		}
		pathStr, ok = v.(string)
		if !ok {
			resp.Diagnostics.AddError("Cannot move the resource", fmt.Sprintf("The source state's path %v is not a string.", v))
			return
		}
		if m, ok := raw["mode"].(string); ok && m != "" {
			mode = m
		}
	case movedValue:
		key, _ := raw["key"].(string)
		parts, err := catalog.SplitPath(strings.TrimSpace(key))
		if err != nil {
			resp.Diagnostics.AddError("Cannot move the resource", fmt.Sprintf("The source key %q is not a configuration path: %s", key, err.Error()))
			return
		}
		if len(parts) > 0 {
			parts = parts[:len(parts)-1] // the value's name goes with the configuration
		}
		pathStr = catalog.JoinPath(parts)
	default:
		return
	}

	var p []string
	if s := strings.TrimSpace(pathStr); s != "" {
		var err error
		if p, err = catalog.SplitPath(s); err != nil {
			resp.Diagnostics.AddError("Cannot move the resource", fmt.Sprintf("The source path %q is not a configuration path: %s", pathStr, err.Error()))
			return
		}
	}

	m := configTreeModel{
		ID:               types.StringValue(idFor(p)),
		Path:             types.StringValue(pathStr),
		Mode:             types.StringValue(mode),
		Values:           types.MapNull(types.StringType),
		Lists:            types.MapNull(stringSet),
		Flags:            types.SetNull(types.StringType),
		Declaration:      types.MapNull(types.StringType),
		Secrets:          types.MapNull(types.StringType),
		SecretsWO:        types.MapNull(types.StringType),
		SecretsWOVersion: types.StringNull(),
		SecretsWOKeys:    types.SetNull(types.StringType),
		SecretsWODigests: types.MapNull(types.StringType),
		IgnoreKeys:       types.SetNull(types.StringType),
		Foreign:          types.SetNull(types.StringType),
	}
	resp.TargetState = tfsdk.State{Schema: configTreeSchema()}
	resp.Diagnostics.Append(resp.TargetState.Set(ctx, &m)...)
}

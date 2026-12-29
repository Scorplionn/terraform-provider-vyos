// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package provider

import (
	"fmt"

	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// valueOf makes a Terraform value of ty out of a plain Go value: string,
// bool, map, list, set, or a map for an object. nil is null.
func valueOf(ty tftypes.Type, v any) tftypes.Value {
	if v == nil {
		return tftypes.NewValue(ty, nil)
	}
	// A ready value, such as an unknown one, is taken as it is.
	if tv, ok := v.(tftypes.Value); ok {
		return tv
	}
	switch {
	case ty.Equal(tftypes.String):
		return tftypes.NewValue(ty, v.(string))
	case ty.Equal(tftypes.Bool):
		return tftypes.NewValue(ty, v.(bool))
	}
	switch t := ty.(type) {
	case tftypes.Object:
		attrs, ok := v.(map[string]any)
		if !ok {
			panic(fmt.Sprintf("an object wants a map, got %T", v))
		}
		out := map[string]tftypes.Value{}
		for name, at := range t.AttributeTypes {
			out[name] = valueOf(at, attrs[name])
		}
		return tftypes.NewValue(ty, out)
	case tftypes.Map:
		out := map[string]tftypes.Value{}
		switch vals := v.(type) {
		case map[string]string:
			for k, s := range vals {
				out[k] = valueOf(t.ElementType, s)
			}
		case map[string][]string:
			for k, l := range vals {
				out[k] = valueOf(t.ElementType, l)
			}
		case map[string]any:
			for k, av := range vals {
				out[k] = valueOf(t.ElementType, av)
			}
		default:
			panic(fmt.Sprintf("a map wants a map of strings or of lists of strings, got %T", v))
		}
		return tftypes.NewValue(ty, out)
	case tftypes.List, tftypes.Set:
		var elem tftypes.Type
		switch t := ty.(type) {
		case tftypes.List:
			elem = t.ElementType
		case tftypes.Set:
			elem = t.ElementType
		}
		return tftypes.NewValue(ty, listOf(elem, v))
	}
	panic(fmt.Sprintf("no way from %T to %s", v, ty))
}

func listOf(elem tftypes.Type, v any) []tftypes.Value {
	vals, ok := v.([]string)
	if !ok {
		panic(fmt.Sprintf("a collection wants a []string, got %T", v))
	}
	items := make([]tftypes.Value, len(vals))
	for i, s := range vals {
		items[i] = valueOf(elem, s)
	}
	return items
}

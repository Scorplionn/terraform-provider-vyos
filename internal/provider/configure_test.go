// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package provider

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// The provider takes the router's address from the environment when the
// configuration leaves it out.
func TestProviderTakesTheRouterFromTheEnvironment(t *testing.T) {
	fr := newFakeRouter(t, `{}`)
	t.Setenv("VYOS_URL", fr.srv.URL)
	ctx := context.Background()
	p := New("test")()
	var ps provider.SchemaResponse
	p.Schema(ctx, provider.SchemaRequest{}, &ps)
	ty := ps.Schema.Type().TerraformType(ctx).(tftypes.Object)
	values := map[string]tftypes.Value{}
	for name, at := range ty.AttributeTypes {
		switch name {
		case "key":
			values[name] = tftypes.NewValue(at, "k")
		case "ca_cert_pem":
			values[name] = tftypes.NewValue(at, string(fr.ca()))
		default:
			values[name] = tftypes.NewValue(at, nil)
		}
	}
	resp := &provider.ConfigureResponse{}
	p.Configure(ctx, provider.ConfigureRequest{
		Config:           tfsdk.Config{Schema: ps.Schema, Raw: tftypes.NewValue(ty, values)},
		TerraformVersion: "1.11.0",
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Configure() = %v", resp.Diagnostics)
	}
	if resp.ResourceData == nil {
		t.Error("Configure() set no resource data")
	}
}

// A url or a key that is not known yet, as when either comes from another
// resource's attribute, is nothing to configure with and no error: the
// provider configures itself when apply makes them known. The same for the
// configuration whole, as when the block of the timeouts is unknown whole:
// it is not taken apart at all.
func TestProviderDefersWhenTheRouterIsNotKnownYet(t *testing.T) {
	deferred := func(t *testing.T, fill func(name string, at tftypes.Type, values map[string]tftypes.Value)) {
		t.Helper()
		ctx := context.Background()
		p := New("test")()
		var ps provider.SchemaResponse
		p.Schema(ctx, provider.SchemaRequest{}, &ps)
		ty := ps.Schema.Type().TerraformType(ctx).(tftypes.Object)
		values := map[string]tftypes.Value{}
		for name, at := range ty.AttributeTypes {
			fill(name, at, values)
		}
		resp := &provider.ConfigureResponse{}
		p.Configure(ctx, provider.ConfigureRequest{
			Config:           tfsdk.Config{Schema: ps.Schema, Raw: tftypes.NewValue(ty, values)},
			TerraformVersion: "1.11.0",
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Configure() = %v", resp.Diagnostics)
		}
		if resp.ResourceData != nil {
			t.Error("Configure() configured the provider over an unknown router")
		}
	}
	statics := func(name string, at tftypes.Type, values map[string]tftypes.Value) {
		switch name {
		case "key":
			values[name] = tftypes.NewValue(at, "k")
		default:
			values[name] = tftypes.NewValue(at, nil)
		}
	}
	t.Run("an unknown url", func(t *testing.T) {
		deferred(t, func(name string, at tftypes.Type, values map[string]tftypes.Value) {
			statics(name, at, values)
			if name == "url" {
				values[name] = tftypes.NewValue(at, tftypes.UnknownValue)
			}
		})
	})
	t.Run("a timeouts block that is unknown whole", func(t *testing.T) {
		deferred(t, func(name string, at tftypes.Type, values map[string]tftypes.Value) {
			statics(name, at, values)
			if name == "timeouts" {
				values[name] = tftypes.NewValue(at, tftypes.UnknownValue)
			}
		})
	})
}

// An environment variable that does not name a boolean is an error, not a
// silent no.
func TestProviderEnvBooleans(t *testing.T) {
	tests := []struct {
		value string
		want  bool
		err   string
	}{
		{"on", true, ""},
		{"TRUE", true, ""},
		{"0", false, ""},
		{"off", false, ""},
		{"", false, ""},
		{"maybe", false, "not a boolean"},
	}
	for _, tt := range tests {
		t.Run("VYOS_SAVE="+tt.value, func(t *testing.T) {
			t.Setenv("VYOS_SAVE", tt.value)
			got, err := envBool(types.BoolNull(), "VYOS_SAVE")
			if (err != nil) != (tt.err != "") || (err != nil && !strings.Contains(err.Error(), tt.err)) {
				t.Errorf("envBool() error = %v, want one containing %q", err, tt.err)
			}
			if err == nil && got != tt.want {
				t.Errorf("envBool() = %v, want %v", got, tt.want)
			}
		})
	}
}

// A read gives the restart of the API a couple of tries over a couple of
// seconds, and says an error that stays as it is, at once. A router that
// answers nothing is said at once too, not waited for.
func TestReadWaitsOutTheRestartOfTheAPI(t *testing.T) {
	h := newHarness(t, `{"system":{}}`, nil)
	// A restart that ends within the tries: waited out.
	h.rt.settleEvery = 20 * time.Millisecond
	h.rt.readRetries = 100
	h.fr.DownFor(300 * time.Millisecond)
	started := time.Now()
	if _, err := h.rt.readSteadily(context.Background(), []string{"system"}); err != nil {
		t.Fatalf("readSteadily() error: %v", err)
	}
	if took := time.Since(started); took < 300*time.Millisecond {
		t.Errorf("readSteadily() returned after %s, want it to have waited", took)
	}

	// One that goes on: said as it is, in the tries the defaults allow.
	h = newHarness(t, `{"system":{}}`, nil)
	h.fr.DownFor(10 * time.Second)
	started = time.Now()
	if _, err := h.rt.readSteadily(context.Background(), []string{"system"}); err == nil {
		t.Fatal("readSteadily() succeeded over an API that never comes back")
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("readSteadily() took %s over an API that never comes back, want seconds", took)
	}

	// A router that answers nothing: said at once, not waited for.
	h.fr.srv.Close()
	started = time.Now()
	if _, err := h.rt.readSteadily(context.Background(), []string{"system"}); err == nil {
		t.Error("readSteadily() succeeded over a router that answers nothing")
	}
	if took := time.Since(started); took > time.Second {
		t.Errorf("readSteadily() took %s over a router that answers nothing, want a fast failure", took)
	}
}

// A session that does not see the active configuration is refused before
// anything is written. The fake's configuration here carries API keys
// without the provider's key among them, which a stale session shows
// instead of the active configuration (measured on a stand, K2b).
func TestProviderRefusesToWriteOverAStaleSession(t *testing.T) {
	h := newHarness(t, `{"service":{"https":{"api":{"keys":{"id":{}}}}}}`, nil)
	resp := h.create(map[string]any{
		"path":   "system",
		"values": map[string]string{"host-name": "r1"},
	})
	if !resp.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(resp.Diagnostics), "does not see the active configuration") {
		t.Fatalf("Create() = %v, want the stale session refusal", resp.Diagnostics)
	}
	if sent := h.fr.Commands(); len(sent) != 0 {
		t.Errorf("the router was written to over a stale session: %q", sent)
	}
}

// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

//go:build e2e

// Package e2e runs the provider through a real OpenTofu CLI: the provider
// serves in-process (ProtoV6ProviderFactories), the fake router behind an
// httptest TLS server. Tests skip without TF_ACC_TERRAFORM_PATH or tofu in PATH.
package e2e

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
	"github.com/Scorplionn/terraform-provider-vyos/internal/fakerouter"
	"github.com/Scorplionn/terraform-provider-vyos/internal/provider"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyosapi"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyossecret"
)

// The two test secrets, named by where each ends up; the write-only one is
// kept by the router as a hash only.
const (
	inTheState   = "in-the-state"
	nowhereAtAll = "nowhere-at-all"
)

// passwordNode declares the write-only password; passwordInto takes its hash.
const (
	passwordNode = "login user admin authentication plaintext-password"
	passwordInto = "login user admin authentication encrypted-password"
)

// The fake router shared by the test steps, commanded directly by the test.
// before is the command count the lost-commit step starts from.
var (
	fr     *fakerouter.Router
	before int
)

// startConfig is the pre-apply configuration vyos_config_tree.syslog imports.
const startConfig = `{"system":{"syslog":{"remote":{"192.0.2.99":{"port":"514"}}}}}`

// The configuration under test: url, CA certificate file and the write-only
// password version are the format arguments.
const cfgFormat = `
terraform {
  required_providers {
    vyos = {
      source = "registry.opentofu.org/Scorplionn/vyos"
    }
  }
}

provider "vyos" {
  url          = %q
  key          = "key"
  ca_cert_file = %q

  # The router is asked to save after every write: the test counts.
  save = true
}

# Everything under system is declared here once: a leaf, a multi node, a
# tag node, a secret that is written to the state, and one that is not.
resource "vyos_config_tree" "system" {
  path = "system"

  values = {
    "host-name"   = "e2e"
    "domain-name" = "example.test"
    "time-zone"   = "UTC"
  }

  # Owned in full: the next apply takes any other name server away.
  lists = {
    "name-server" = ["192.0.2.53", "2001:db8::53"]
  }

  # Made, and taken away whole with what is under it when the resource is
  # destroyed: the password below leaves a hash under the user.
  flags = ["login user admin"]

  # Written to the state and compared with the router: the router keeps this
  # value as it was sent.
  secrets = {
    "proxy password" = "in-the-state"
  }

  # The router replaces the password with a hash when it commits, as a VyOS
  # router does. No state holds the password: what the router came to hold
  # of it is digested, and every plan checks the router against that.
  # Where the value comes from, as from Vault through an ephemeral resource,
  # the provider asks for it on every plan: what differs is sent, without a
  # new version. The extra entry is what the later steps add and change.
  secrets_wo = {
    "login user admin authentication plaintext-password" = "nowhere-at-all"%s
  }

  secrets_wo_version = %q
}

# On the router before the first apply, and imported by the test from there.
resource "vyos_config_tree" "syslog" {
  path = "system syslog"

  lists = {
    "remote" = ["192.0.2.99"]
  }

  values = {
    "remote 192.0.2.99 port" = "514"
  }
}

# A change under service https restarts the API on a router: the commit
# runs in the background, and what arrives meanwhile is not committed.
resource "vyos_config_tree" "https" {
  path = "service https"

  values = {
    "port" = "8443"
  }

  lists = {
    "listen-address" = ["192.0.2.10"]
  }
}

# The renderer's flat map: the catalog says what each entry is. A multi
# node takes a JSON array made with jsonencode.
resource "vyos_config_tree" "ssh" {
  path = "service ssh"

  declaration = {
    "port" = jsonencode(["22"])
  }
}

# A tag node: one named node per value, with what is under each declared by
# a path through it.
resource "vyos_config_tree" "routes" {
  path = "protocols static"

  # Every other static route goes.
  lists = {
    "route" = ["198.51.100.0/24"]
  }

  # next-hop is a tag node too: its value, the address, ends the path.
  flags = ["route 198.51.100.0/24 next-hop 192.0.2.1"]

  values = {
    "route 198.51.100.0/24 description" = "upstream"
  }
}

resource "vyos_config_tree" "eth0" {
  path = "interfaces ethernet eth0"

  values = {
    "description" = "uplink"
    "mtu"         = "9000"
  }
}

# The guard: a subtree resource that declares nothing — it keeps the section
# clean. What appears under the path is named in the plan and removed at the
# apply; what other resources own is spared by ignore_keys.
resource "vyos_config_tree" "guard" {
  path = "vpn"
  mode = "subtree"

  ignore_keys = ["ipsec"]
}
`

// A self-contradictory configuration, refused at validate.
const cfgContradictory = `
terraform {
  required_providers {
    vyos = {
      source = "registry.opentofu.org/Scorplionn/vyos"
    }
  }
}

provider "vyos" {
  url          = %q
  key          = "key"
  ca_cert_file = %q
}

resource "vyos_config_tree" "declared_twice" {
  path = "system"

  values = {
    "host-name" = "a"
  }

  lists = {
    "host-name" = ["b"]
  }
}

resource "vyos_config_tree" "value_and_nodes_under_it" {
  path = "system"

  values = {
    "login"      = "x"
    "login user" = "y"
  }
}
`

// declared is the expected router configuration after apply, except the hash
// of the write-only password: its salt is the router's, so requireDeclared
// checks it by the password.
func declared() map[string]any {
	return map[string]any{
		"system": map[string]any{
			"host-name":   "e2e",
			"domain-name": "example.test",
			"time-zone":   "UTC",
			"name-server": []any{"192.0.2.53", "2001:db8::53"},
			"login": map[string]any{
				"user": map[string]any{
					"admin": map[string]any{},
				},
			},
			"proxy":  map[string]any{"password": inTheState},
			"syslog": map[string]any{"remote": map[string]any{"192.0.2.99": map[string]any{"port": "514"}}},
		},
		"service": map[string]any{
			"https": map[string]any{"port": "8443", "listen-address": []any{"192.0.2.10"},
				"api": map[string]any{"keys": map[string]any{"id": map[string]any{"provider": map[string]any{"key": "key"}}}}},
		},
		"interfaces": map[string]any{
			"ethernet": map[string]any{
				"eth0": map[string]any{"description": "uplink", "mtu": "9000"},
			},
		},
		"protocols": map[string]any{
			"static": map[string]any{
				"route": map[string]any{
					"198.51.100.0/24": map[string]any{
						"description": "upstream",
						"next-hop":    map[string]any{"192.0.2.1": map[string]any{}},
					},
				},
			},
		},
	}
}

// leftAfterDestroy is what destroy leaves on the router: the empty interface
// and the fake's API keys, which no resource declares. A delete under a tag
// value keeps the value; the fake keeps the empty node (checklist A7).
func leftAfterDestroy() map[string]any {
	return map[string]any{
		"interfaces": map[string]any{
			"ethernet": map[string]any{"eth0": map[string]any{}},
		},
		"service": map[string]any{
			"https": map[string]any{"api": map[string]any{"keys": map[string]any{"id": map[string]any{"provider": map[string]any{"key": "key"}}}}},
		},
		// The guard's ignore_keys content is nobody's to remove: it stays
		// through the guard's destroy as well.
		"vpn": map[string]any{
			"ipsec": map[string]any{},
		},
	}
}

// set is a set command with a value, as the router's CLI writes it.
func set(path ...string) vyosapi.Operation {
	return vyosapi.Operation{Op: "set", Path: path[:len(path)-1], Value: path[len(path)-1]}
}

// sets is a set command of a node that is only there.
func sets(path ...string) vyosapi.Operation {
	return vyosapi.Operation{Op: "set", Path: path}
}

// ordered sorts every multi node's values; list order is not compared.
func ordered(config map[string]any) map[string]any {
	for k, v := range config {
		switch v := v.(type) {
		case map[string]any:
			config[k] = ordered(v)
		case []any:
			values := make([]string, len(v))
			for i, x := range v {
				values[i] = fmt.Sprint(x)
			}
			sort.Strings(values)
			list := make([]any, len(values))
			for i, x := range values {
				list[i] = x
			}
			config[k] = list
		}
	}
	return config
}

// requireConfig fails unless the router's configuration equals want.
func requireConfig(t *testing.T, want map[string]any, what string) {
	t.Helper()
	got := fr.Config()
	var tree map[string]any
	if err := json.Unmarshal(got, &tree); err != nil {
		t.Fatalf("%s: the router's configuration is not JSON: %v", what, err)
	}
	if reflect.DeepEqual(ordered(tree), want) {
		return
	}
	gotJSON, _ := json.MarshalIndent(tree, "", "  ")
	t.Errorf("%s: the router has\n%s", what, gotJSON)
	t.Logf("%s: the router was told\n  %s", what, strings.Join(fr.Commands(), "\n  "))
}

// requireDeclared is requireConfig plus the write-only password, checked by
// its hash.
func requireDeclared(t *testing.T, what string) {
	t.Helper()
	var tree map[string]any
	if err := json.Unmarshal(fr.Config(), &tree); err != nil {
		t.Fatalf("%s: the router's configuration is not JSON: %v", what, err)
	}
	hash, there := at(tree, "system", "login", "user", "admin", "authentication", "encrypted-password")
	text, isText := hash.(string)
	if !there || !isText {
		t.Errorf("%s: the router keeps no hash of the write-only password under the user: %v", what, hash)
	} else if matches, known := vyossecret.SHA512CryptMatches(nowhereAtAll, text); !known || !matches {
		t.Errorf("%s: the router keeps %q under the user, want the hash of the write-only password", what, text)
	} else {
		return
	}
	// The hash is checked by the password; the rest compared as it is.
	if admin, ok := at(tree, "system", "login", "user", "admin"); ok {
		delete(admin.(map[string]any), "authentication")
	}
	if reflect.DeepEqual(ordered(tree), declared()) {
		return
	}
	gotJSON, _ := json.MarshalIndent(tree, "", "  ")
	t.Errorf("%s: the router has\n%s", what, gotJSON)
	t.Logf("%s: the router was told\n  %s", what, strings.Join(fr.Commands(), "\n  "))
}

// routerTree is the router's configuration, as the test reads it.
func routerTree(t *testing.T) map[string]any {
	t.Helper()
	var tree map[string]any
	if err := json.Unmarshal(fr.Config(), &tree); err != nil {
		t.Fatalf("the router's configuration is not JSON: %v", err)
	}
	return tree
}

// at returns the value at path and whether it exists.
func at(config any, path ...string) (any, bool) {
	var node = config
	for _, p := range path {
		m, ok := node.(map[string]any)
		if !ok {
			return nil, false
		}
		if node, ok = m[p]; !ok {
			return nil, false
		}
	}
	return node, true
}

// providerFactories serves the provider in this process.
func providerFactories() map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"vyos": func() (tfprotov6.ProviderServer, error) {
			return providerserver.NewProtocol6(provider.New("test")())(), nil
		},
	}
}

// openTofu returns TF_ACC_TERRAFORM_PATH or tofu from PATH; without one it skips.
func openTofu(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("TF_ACC_TERRAFORM_PATH"); p != "" {
		return p
	}
	p, err := exec.LookPath("tofu")
	if err != nil {
		t.Skip("no OpenTofu binary: set TF_ACC_TERRAFORM_PATH or put tofu in PATH")
	}
	return p
}

// certificatePEM encodes the server's certificate for the provider's ca_cert_file.
func certificatePEM(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

// caFileOf writes the server's certificate as PEM and names the file.
func caFileOf(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(f, certificatePEM(srv), 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	return f
}

// TestE2EContradictoryConfiguration expects a refusal at validate.
func TestE2EContradictoryConfiguration(t *testing.T) {
	t.Setenv("TF_ACC", "1")
	t.Setenv("TF_ACC_TERRAFORM_PATH", openTofu(t))
	// The framework builds the provider address from these two; the legacy
	// namespace "-" is rejected by OpenTofu, so the real one is named here.
	t.Setenv("TF_ACC_PROVIDER_HOST", "registry.opentofu.org")
	t.Setenv("TF_ACC_PROVIDER_NAMESPACE", "Scorplionn")
	fr, _ = fakerouter.New(fakerouter.Options{Config: json.RawMessage(startConfig), Key: "key", SeedAuthKey: true})
	srv := httptest.NewTLSServer(fr.Handler())
	t.Cleanup(srv.Close)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config:      fmt.Sprintf(cfgContradictory, srv.URL, caFileOf(t, srv)),
				ExpectError: regexp.MustCompile("contradicts itself"),
			},
		},
	})
}

func TestEndToEnd(t *testing.T) {
	t.Setenv("TF_ACC", "1")
	t.Setenv("TF_ACC_TERRAFORM_PATH", openTofu(t))
	// The framework builds the provider address from these two; the legacy
	// namespace "-" is rejected by OpenTofu, so the real one is named here.
	t.Setenv("TF_ACC_PROVIDER_HOST", "registry.opentofu.org")
	t.Setenv("TF_ACC_PROVIDER_NAMESPACE", "Scorplionn")
	// The fake router, and its certificate as the provider's ca_cert_file.
	catalogs, err := catalog.Embedded()
	if err != nil {
		t.Fatalf("catalog.Embedded() error: %v", err)
	}
	var tree *catalog.Tree
	for _, c := range catalogs.Catalogs() {
		if c.VyOSVersion == "1.5.1" {
			tree = c.Tree()
		}
	}
	fr, _ = fakerouter.New(fakerouter.Options{
		Config: json.RawMessage(startConfig),
		Key:    "key",
		Tree:   tree,
		// A service https change restarts the API: the commit runs deferred.
		Rewrites: []fakerouter.RewriteOf{{
			From: "system " + passwordNode,
			Into: "system " + passwordInto,
		}},
		SeedAuthKey: true,
	})
	srv := httptest.NewTLSServer(fr.Handler())
	t.Cleanup(srv.Close)
	caFile := caFileOf(t, srv)
	url := srv.URL

	cfg := func(passwordVersion string) string {
		return fmt.Sprintf(cfgFormat, url, caFile, "", passwordVersion)
	}
	// The extra write-only secret the later steps add, change, and see set
	// back, all without a new secrets_wo_version: the value comes from a
	// source of its own, as from Vault through an ephemeral resource.
	withSecret := func(passwordVersion, value string) string {
		return fmt.Sprintf(cfgFormat, url, caFile, fmt.Sprintf(",\n    %q = %q", "proxy port", value), passwordVersion)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		CheckDestroy:             checkDestroy(t),

		Steps: []resource.TestStep{
			// Import syslog from what the router already has; the import
			// persists before anything is applied.
			{
				Config:             cfg("1"),
				ResourceName:       "vyos_config_tree.syslog",
				ImportStateId:      "system syslog",
				ImportState:        true,
				ImportStateVerify:  false,
				ImportStatePersist: true,
			},
			// Full apply: the imported syslog stays; the router ends up
			// exactly as declared.
			{
				Config: cfg("1"),
				Check: func(*terraform.State) error {
					requireDeclared(t, "after apply")
					return nil
				},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("vyos_config_tree.system",
						tfjsonpath.New("secrets"),
						knownvalue.MapExact(map[string]knownvalue.Check{
							"proxy password": knownvalue.StringExact(inTheState),
						})),
				},
			},
			// The plan has nothing to do; the router still matches.
			{
				Config:             cfg("1"),
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
				Check: func(*terraform.State) error {
					requireDeclared(t, "before the empty plan")
					return nil
				},
			},
			// Drift on the router is changed back.
			{
				Config: cfg("1"),
				PreConfig: func() {
					if err := fr.Change([]vyosapi.Operation{
						set("system", "host-name", "drifted"),
						set("system", "name-server", "203.0.113.53"),
						sets("protocols", "static", "route", "203.0.113.0/24", "interface", "dummy0"),
					}); err != nil {
						t.Fatalf("the drift: %v", err)
					}
				},
				Check: func(*terraform.State) error {
					requireDeclared(t, "after the router's changes were changed back")
					return nil
				},
			},
			// A write-only secret changed on the router: the plan does not
			// fail, and the apply sets it back from secrets_wo.
			{
				PreConfig: func() {
					if err := fr.Change([]vyosapi.Operation{
						set("system", "login", "user", "admin", "authentication", "encrypted-password",
							vyossecret.SHA512Crypt("set-by-hand", "saltofanothersalt", 1000)),
					}); err != nil {
						t.Fatalf("the hand change: %v", err)
					}
				},
				Config: cfg("1"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectNonEmptyPlan()},
				},
				Check: func(*terraform.State) error {
					requireDeclared(t, "after the password was set back")
					return nil
				},
			},
			// A new version resends the password; the plan is empty after.
			{
				Config: cfg("2"),
				Check: func(*terraform.State) error {
					requireDeclared(t, "after the password was sent again")
					return nil
				},
			},
			{
				Config:             cfg("2"),
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
				Check: func(*terraform.State) error {
					requireDeclared(t, "before the empty plan")
					return nil
				},
			},
			// A commit lost in the API restart is remade: the service is
			// removed, then recreated while the router misbehaves as it does
			// around a restart, as measured on one.
			{
				Config: cfg("2"),
				PreConfig: func() {
					if err := fr.Change([]vyosapi.Operation{
						{Op: "delete", Path: []string{"service", "https", "port"}},
						{Op: "delete", Path: []string{"service", "https", "listen-address", "192.0.2.10"}},
					}); err != nil {
						t.Fatalf("removing the service: %v", err)
					}
					if _, there := at(routerTree(t), "service", "https", "port"); there {
						t.Fatalf("the port is still there: %v", fr.Config())
					}
					fr.DropNext(1)
					fr.HTTPSRestart(200*time.Millisecond, 100*time.Millisecond)
					before = len(fr.Commands())
				},
				Check: func(*terraform.State) error {
					// The lost commit and its retry both send the port
					// command; anything between is the provider settling
					// around the restart.
					sent := 0
					for _, c := range fr.Commands()[before:] {
						if c == "set service https port 8443" {
							sent++
						}
					}
					if sent < 2 {
						t.Errorf("the command was sent %d times since the sabotage, want the lost one made again", sent)
					}
					requireDeclared(t, "after the service was made again")
					return nil
				},
			},
			// The guard's section gains two nodes nobody declared: one is
			// ignored, the other is foreign. The plan names the foreign one
			// and is a change of its own; the apply removes it and leaves
			// the ignored one.
			{
				PreConfig: func() {
					before = len(fr.Commands())
					if err := fr.Change([]vyosapi.Operation{
						{Op: "set", Path: []string{"vpn", "ipsec"}},
						{Op: "set", Path: []string{"vpn", "bgp"}},
					}); err != nil {
						t.Fatalf("the guard's section: %v", err)
					}
				},
				Config: cfg("2"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{foreignPlanned("bgp")},
				},
				Check: func(*terraform.State) error {
					tree := routerTree(t)
					if _, there := at(tree, "vpn", "bgp"); there {
						t.Errorf("the foreign node is still on the router")
					}
					if _, there := at(tree, "vpn", "ipsec"); !there {
						t.Errorf("the ignored node is gone: the router has %s, and was told %v", fr.Config(), fr.Commands()[before:])
					}
					requireDeclared(t, "after the guard's apply")
					return nil
				},
			},
			// With the section clean again, the plan has nothing to do.
			{
				Config:             cfg("2"),
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			// A key added to secrets_wo is sent without a new
			// secrets_wo_version, and the plan is the configuration again.
			{
				Config: withSecret("2", "vault-port"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectNonEmptyPlan()},
				},
				Check: func(*terraform.State) error {
					if v, there := at(routerTree(t), "system", "proxy", "port"); !there || v != "vault-port" {
						t.Errorf("the router has %v under system proxy port, want the value from secrets_wo", v)
					}
					return nil
				},
			},
			{
				Config:             withSecret("2", "vault-port"),
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			// A value that changed where it comes from is sent the same way.
			{
				Config: withSecret("2", "another-vault"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectNonEmptyPlan()},
				},
				Check: func(*terraform.State) error {
					if v, there := at(routerTree(t), "system", "proxy", "port"); !there || v != "another-vault" {
						t.Errorf("the router has %v under system proxy port, want the value from secrets_wo", v)
					}
					return nil
				},
			},
			{
				Config:             withSecret("2", "another-vault"),
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			// A secret changed on the router does not fail the plan: the
			// apply sets it back, and the plan is the configuration again.
			{
				PreConfig: func() {
					if err := fr.Change([]vyosapi.Operation{{Op: "set", Path: []string{"system", "proxy", "port"}, Value: "set-by-hand"}}); err != nil {
						t.Fatalf("the hand change: %v", err)
					}
				},
				Config: withSecret("2", "another-vault"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectNonEmptyPlan()},
				},
				Check: func(*terraform.State) error {
					if v, there := at(routerTree(t), "system", "proxy", "port"); !there || v != "another-vault" {
						t.Errorf("the router has %v under system proxy port, want it set back from secrets_wo", v)
					}
					return nil
				},
			},
			{
				Config:             withSecret("2", "another-vault"),
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
		},
	})

	// The framework destroys after the steps, write-only secret included;
	// the fake's API keys stay.
	requireConfig(t, leftAfterDestroy(), "after destroy")
	if fr.Saves() == 0 {
		t.Errorf("the router was not asked to save")
	}
}

// checkDestroy is the framework's post-destroy check.
func checkDestroy(t *testing.T) func(*terraform.State) error {
	return func(*terraform.State) error {
		requireConfig(t, leftAfterDestroy(), "after destroy")
		return nil
	}
}

// noLeakInPlan fails when the plan holds the value where the planned values
// and the changes are; the configuration of a resource is the user's own
// file, and is not checked.
type noLeakInPlan struct{ value string }

func (c noLeakInPlan) CheckPlan(ctx context.Context, req plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	parts := []any{req.Plan.PlannedValues, req.Plan.OutputChanges}
	for _, rc := range req.Plan.ResourceChanges {
		parts = append(parts, rc.Change)
	}
	for _, part := range parts {
		raw, err := json.Marshal(part)
		if err != nil {
			resp.Error = err
			return
		}
		if strings.Contains(string(raw), c.value) {
			resp.Error = fmt.Errorf("the plan holds %q", c.value)
			return
		}
	}
}

// TestE2EImportsSecrets imports a resource over the API key the fake
// authenticates with: the value is in no plan and in no state, a secrets_wo
// naming the same value needs no version, and the plan after the apply is
// empty.
func TestE2EImportsSecrets(t *testing.T) {
	t.Setenv("TF_ACC", "1")
	t.Setenv("TF_ACC_TERRAFORM_PATH", openTofu(t))
	t.Setenv("TF_ACC_PROVIDER_HOST", "registry.opentofu.org")
	t.Setenv("TF_ACC_PROVIDER_NAMESPACE", "Scorplionn")
	const leakKey = "leak-me-not"
	fr, _ = fakerouter.New(fakerouter.Options{Config: json.RawMessage(startConfig), Key: leakKey, SeedAuthKey: true})
	srv := httptest.NewTLSServer(fr.Handler())
	t.Cleanup(srv.Close)

	cfg := fmt.Sprintf(`
terraform {
  required_providers {
    vyos = {
      source = "registry.opentofu.org/Scorplionn/vyos"
    }
  }
}

provider "vyos" {
  url          = %q
  key          = %q
  ca_cert_file = %q
}

resource "vyos_config_tree" "keys" {
  path = "service https api keys"

  lists = {
    "id" = ["provider"]
  }

  secrets_wo = {
    "id provider key" = %q
  }
}`, srv.URL, leakKey, caFileOf(t, srv), leakKey)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config:             cfg,
				ResourceName:       "vyos_config_tree.keys",
				ImportStateId:      "service https api keys",
				ImportState:        true,
				ImportStateVerify:  false,
				ImportStatePersist: true,
				Check: func(s *terraform.State) error {
					raw, err := json.Marshal(s)
					if err != nil {
						return err
					}
					if strings.Contains(string(raw), leakKey) {
						return fmt.Errorf("the state holds %q:\n%s", leakKey, raw)
					}
					return nil
				},
			},
			{
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			{
				Config: cfg,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{noLeakInPlan{value: leakKey}},
				},
				Check: func(s *terraform.State) error {
					raw, err := json.Marshal(s)
					if err != nil {
						return err
					}
					if strings.Contains(string(raw), leakKey) {
						return fmt.Errorf("the state holds %q:\n%s", leakKey, raw)
					}
					return nil
				},
			},
			{
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
				Check: func(*terraform.State) error {
					if sent := fr.Commands(); len(sent) != 0 {
						return fmt.Errorf("the router was told %v, want nothing: the value is the one it holds", sent)
					}
					return nil
				},
			},
		},
	})
}

// foreignPlanned checks that the plan removes a subtree resource's foreign
// node: the resource's prior state holds the node's name, the planned
// foreign is empty, and the change is an update.
func foreignPlanned(name string) plancheck.PlanCheck {
	return foreignPlannedCheck{name}
}

type foreignPlannedCheck struct{ name string }

func (c foreignPlannedCheck) CheckPlan(ctx context.Context, req plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	for _, rc := range req.Plan.ResourceChanges {
		if rc.Address != "vyos_config_tree.guard" {
			continue
		}
		before, _ := rc.Change.Before.(map[string]any)
		foreign, _ := before["foreign"].([]any)
		found := false
		for _, v := range foreign {
			if s, isText := v.(string); isText && s == c.name {
				found = true
			}
		}
		switch {
		case !found:
			resp.Error = fmt.Errorf("the plan's foreign does not name %q: %v", c.name, foreign)
		case !slices.Contains(rc.Change.Actions, "update"):
			resp.Error = fmt.Errorf("the plan's actions are %v, want an update", rc.Change.Actions)
		}
		after, _ := rc.Change.After.(map[string]any)
		if planned, _ := after["foreign"].([]any); len(planned) != 0 {
			resp.Error = fmt.Errorf("the plan keeps %v as foreign, want it removed", planned)
		}
		return
	}
	resp.Error = fmt.Errorf("vyos_config_tree.guard is not in the plan")
}

// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

//go:build e2e

// Package e2e runs the provider through a real OpenTofu CLI. The provider
// serves in this process (ProtoV6ProviderFactories), OpenTofu talks to it
// over the plugin protocol, and the fake router it configures is in this
// process too, behind an httptest TLS server the tests command directly:
// no containers, and nothing installed.
//
// The OpenTofu binary comes from TF_ACC_TERRAFORM_PATH or from PATH; without
// one the test skips. CI installs OpenTofu with setup-opentofu and points
// the variable at it.
package e2e

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
	"github.com/Scorplionn/terraform-provider-vyos/internal/fakerouter"
	"github.com/Scorplionn/terraform-provider-vyos/internal/provider"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyosapi"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyossecret"
)

// The two secrets of the configuration, named by where each may end up. The
// write-only one is a password the router replaces with a hash, as a VyOS
// router does; the router ends up holding it as the hash.
const (
	inTheState   = "in-the-state"
	nowhereAtAll = "nowhere-at-all"
)

// passwordNode is where the configuration declares the write-only password,
// and passwordInto is where the router's commit puts the hash of it.
const (
	passwordNode = "login user admin authentication plaintext-password"
	passwordInto = "login user admin authentication encrypted-password"
)

// The router, shared by the steps of the test: the test commands it
// directly, as a person would command a router's CLI. before is where the
// lost-commit step starts counting the commands it has made.
var (
	fr     *fakerouter.Router
	before int
)

// startConfig is what the router has before the first apply: what
// vyos_config_tree.syslog will import.
const startConfig = `{"system":{"syslog":{"remote":{"192.0.2.99":{"port":"514"}}}}}`

// The configuration the test applies. The URL is the fake router's, the
// certificate is its own, and the version of the write-only password is the
// last argument.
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
  secrets_wo = {
    "login user admin authentication plaintext-password" = "nowhere-at-all"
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
`

// A configuration that contradicts itself: refused at validate, before the
// router is asked anything.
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

// declared is the whole configuration the test's resources bring about, as
// the router reports it, but for the hash of the write-only password: that
// is of a salt of the router's own, and is checked by requireDeclared in
// the router's own way, by the password.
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

// leftAfterDestroy is what destroying the resources leaves on the router:
// the interface, empty, and the API keys of the fake, which no resource
// declares and a real router keeps in its configuration. Deleting what was
// under the value of a tag node does not delete the value, which setting
// it made. Whether a router keeps such an empty node is for the stand to
// tell (checklist A7); the fake one does.
func leftAfterDestroy() map[string]any {
	return map[string]any{
		"interfaces": map[string]any{
			"ethernet": map[string]any{"eth0": map[string]any{}},
		},
		"service": map[string]any{
			"https": map[string]any{"api": map[string]any{"keys": map[string]any{"id": map[string]any{"provider": map[string]any{"key": "key"}}}}},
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

// ordered returns the configuration with the values of every multi node
// sorted: the order the router lists them in is nothing to compare.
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

// requireConfig fails the test unless the router has exactly the given
// configuration.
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

// requireDeclared is requireConfig plus the write-only password, checked
// the router's own way: the hash it holds is the password's.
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
	// The hash is checked by the password; all the rest as it is.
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

// at is what stands under the path in the configuration, and whether
// anything does.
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

// openTofu is the binary the test runs the configuration through: the one
// TF_ACC_TERRAFORM_PATH names, or tofu from PATH.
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

// certificatePEM is the server's certificate in PEM form, for the
// provider's ca_cert_file: httptest signs with its own self-signed
// certificate, and its raw bytes are what the fake holds.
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

// TestE2EContradictoryConfiguration is refused at validate, before the
// router is asked anything.
func TestE2EContradictoryConfiguration(t *testing.T) {
	t.Setenv("TF_ACC", "1")
	t.Setenv("TF_ACC_TERRAFORM_PATH", openTofu(t))
	// The framework registers the in-process provider under an address it
	// builds from these two: the legacy namespace "-" is one OpenTofu
	// refuses (it is only allowed with the OpenTofu registry as the host),
	// so the real address of the provider is named here.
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
	// The framework registers the in-process provider under an address it
	// builds from these two: the legacy namespace "-" is one OpenTofu
	// refuses (it is only allowed with the OpenTofu registry as the host),
	// so the real address of the provider is named here.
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
		// A change under service https restarts the API: the commit runs in
		// the background, and what arrives meanwhile is not committed.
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
		return fmt.Sprintf(cfgFormat, url, caFile, passwordVersion)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		CheckDestroy:             checkDestroy(t),

		Steps: []resource.TestStep{
			// The syslog resource is imported from what the router already
			// has: the framework's import runs before anything is applied.
			{
				Config:             cfg("1"),
				ResourceName:       "vyos_config_tree.syslog",
				ImportStateId:      "system syslog",
				ImportState:        true,
				ImportStateVerify:  false,
				ImportStatePersist: true,
			},
			// The full configuration is applied: the imported syslog stays,
			// the rest is created, and the router ends up exactly as
			// declared.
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
			// The next plan has nothing to do, and the router still matches.
			{
				Config:             cfg("1"),
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
				Check: func(*terraform.State) error {
					requireDeclared(t, "before the empty plan")
					return nil
				},
			},
			// What changed on the router is changed back.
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
			// A write-only secret changed on the router: the plan fails and
			// says what is to be done.
			{
				PreConfig: func() {
					if err := fr.Change([]vyosapi.Operation{
						set("system", "login", "user", "admin", "authentication", "encrypted-password",
							vyossecret.SHA512Crypt("set-by-hand", "saltofanothersalt", 1000)),
					}); err != nil {
						t.Fatalf("the hand change: %v", err)
					}
				},
				Config:      cfg("1"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile("A write-only secret was changed on the router"),
			},
			// The apply with a new version sends the password again, and the
			// plan is empty from then on.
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
			// A commit lost in the restart of the API is made again: the
			// service is removed, then made again while the router behaves
			// as it does around a restart of its API, as measured on one.
			{
				Config: cfg("2"),
				PreConfig: func() {
					if err := fr.Change([]vyosapi.Operation{
						{Op: "delete", Path: []string{"service", "https", "port"}},
						{Op: "delete", Path: []string{"service", "https", "listen-address", "192.0.2.10"}},
					}); err != nil {
						t.Fatalf("removing the service: %v", err)
					}
					if _, there := at(fr.Config(), "service", "https", "port"); there {
						t.Fatalf("the port is still there: %v", fr.Config())
					}
					fr.DropNext(1)
					fr.HTTPSRestart(200*time.Millisecond, 100*time.Millisecond)
					before = len(fr.Commands())
				},
				Check: func(*terraform.State) error {
					// The port command goes with the commit that was lost
					// and with the one that made it again; anything in
					// between is the provider settling around the restart.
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
		},
	})

	// Destroy is what the framework does after the steps: everything goes,
	// the write-only secret included, and the API keys of the fake stay.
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

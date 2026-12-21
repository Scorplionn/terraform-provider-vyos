// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package fakerouter

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyosapi"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyossecret"
)

const catalogJSON = `{"meta":{"vyos_version":"1.5.1"},"nodes":{` +
	`"system":{"kind":"container"},` +
	`"system host-name":{"kind":"leaf"},` +
	`"system name-server":{"kind":"multi"},` +
	`"system disable":{"kind":"valueless"},` +
	`"protocols":{"kind":"container"},` +
	`"protocols static":{"kind":"container"},` +
	`"protocols static route":{"kind":"tag"},` +
	`"protocols static route * next-hop":{"kind":"tag"},` +
	`"protocols static route * next-hop * interface":{"kind":"leaf"}}}`

func newRouter(t *testing.T, conf string, withCatalog bool) (*Router, *httptest.Server) {
	t.Helper()
	opt := Options{Config: json.RawMessage(conf)}
	if withCatalog {
		c, err := catalog.Parse(strings.NewReader(catalogJSON))
		if err != nil {
			t.Fatalf("catalog.Parse() error: %v", err)
		}
		opt.Tree = c.Tree()
	}
	r, err := New(opt)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	srv := httptest.NewTLSServer(r.Handler())
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(srv.Close)
	return r, srv
}

func TestSetMakesWhatTheNodeIs(t *testing.T) {
	tests := []struct {
		name    string
		ops     []vyosapi.Operation
		catalog bool
		want    string
		wantErr string
	}{
		{name: "a leaf", catalog: true,
			ops:  []vyosapi.Operation{{Op: "set", Path: []string{"system", "host-name"}, Value: "r1"}},
			want: `{"system":{"host-name":"r1"}}`},
		{name: "a multi node", catalog: true,
			ops:  []vyosapi.Operation{{Op: "set", Path: []string{"system", "name-server"}, Value: "9.9.9.9"}},
			want: `{"system":{"name-server":["9.9.9.9"]}}`},
		{name: "the same without a catalog makes a leaf", catalog: false,
			ops:  []vyosapi.Operation{{Op: "set", Path: []string{"system", "name-server"}, Value: "9.9.9.9"}},
			want: `{"system":{"name-server":"9.9.9.9"}}`},
		{name: "a valueless node", catalog: true,
			ops:  []vyosapi.Operation{{Op: "set", Path: []string{"system", "disable"}}},
			want: `{"system":{"disable":{}}}`},
		{name: "a tag value", catalog: true,
			ops:  []vyosapi.Operation{{Op: "set", Path: []string{"protocols", "static", "route", "10.0.0.0/8", "next-hop", "192.0.2.1"}}},
			want: `{"protocols":{"static":{"route":{"10.0.0.0/8":{"next-hop":{"192.0.2.1":{}}}}}}}`},
		{name: "a leaf under a tag value", catalog: true,
			ops: []vyosapi.Operation{
				{Op: "set", Path: []string{"protocols", "static", "route", "10.0.0.0/8", "next-hop", "192.0.2.1", "interface"}, Value: "eth0"}},
			want: `{"protocols":{"static":{"route":{"10.0.0.0/8":{"next-hop":{"192.0.2.1":{"interface":"eth0"}}}}}}}`},
		{name: "a second value of a multi node", catalog: true,
			ops: []vyosapi.Operation{
				{Op: "set", Path: []string{"system", "name-server"}, Value: "9.9.9.9"},
				{Op: "set", Path: []string{"system", "name-server"}, Value: "1.1.1.1"}},
			want: `{"system":{"name-server":["9.9.9.9","1.1.1.1"]}}`},
		{name: "a leaf's value is replaced", catalog: true,
			ops: []vyosapi.Operation{
				{Op: "set", Path: []string{"system", "host-name"}, Value: "r1"},
				{Op: "set", Path: []string{"system", "host-name"}, Value: "r2"}},
			want: `{"system":{"host-name":"r2"}}`},
		{name: "a value on a node with children refuses the whole commit", catalog: true,
			ops: []vyosapi.Operation{
				{Op: "set", Path: []string{"system", "host-name"}, Value: "r1"},
				{Op: "set", Path: []string{"system"}, Value: "x"}},
			want: `{}`, wantErr: "takes no value"},
		{name: "a value with a double quote is refused, and the whole commit with it", catalog: true,
			ops: []vyosapi.Operation{
				{Op: "set", Path: []string{"system", "host-name"}, Value: "r1"},
				{Op: "set", Path: []string{"system", "domain-name"}, Value: `say "hi"`}},
			want: `{}`, wantErr: `Cannot use the double quote (") character in a value string`},
		{name: "a value with a single quote is refused", catalog: true,
			ops:  []vyosapi.Operation{{Op: "set", Path: []string{"system", "domain-name"}, Value: "it's"}},
			want: `{}`, wantErr: "Cannot use the single quote (') character in a value string"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := newRouter(t, `{}`, tt.catalog)
			err := r.apply(tt.ops)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("apply() error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("apply() error = %v, want one containing %q", err, tt.wantErr)
			}
			if got := string(r.Config()); got != tt.want {
				t.Errorf("configuration = %s, want %s", got, tt.want)
			}
		})
	}
}

// What happens to plaintext-password on a router: the commit moves its
// value to encrypted-password, and a reading never shows the first again.
func TestRewrite(t *testing.T) {
	r, _ := newRouter(t, `{}`, true)
	const plain = "system login user admin authentication plaintext-password"
	err := r.Rewrite(plain, "  system login user admin authentication encrypted-password ")
	if err != nil {
		t.Fatalf("Rewrite() error: %v", err)
	}
	if err := r.Rewrite("", "system host-name"); err == nil {
		t.Error("Rewrite() of an empty path did not fail")
	}
	if err := r.Rewrite("system host-name", ""); err == nil {
		t.Error("Rewrite() into an empty path did not fail")
	}
	// The same from an Option, as the service is given it; a path that is
	// not one is refused before the router is made.
	if _, err := New(Options{Rewrites: []RewriteOf{{From: plain, Into: "system login user admin authentication encrypted-password"}}}); err != nil {
		t.Errorf("New() with a rewrite: %v", err)
	}
	if _, err := New(Options{Rewrites: []RewriteOf{{From: " ", Into: "system host-name"}}}); err == nil {
		t.Error("New() with a rewrite of an empty path did not fail")
	}
	password := []string{"system", "login", "user", "admin", "authentication", "plaintext-password"}
	encrypted := []string{"system", "login", "user", "admin", "authentication", "encrypted-password"}
	// The hash the router keeps is the router's form of the password sent,
	// and the plaintext is nowhere.
	keepsHashOf := func(password string) {
		t.Helper()
		if _, there := r.lookup([]string{"system", "login", "user", "admin", "authentication", "plaintext-password"}); there {
			t.Errorf("the plaintext password stayed: %s", r.Config())
		}
		got, _ := r.lookup(encrypted)
		hash, _ := got.(string)
		if matches, known := vyossecret.SHA512CryptMatches(password, hash); !known || !matches {
			t.Errorf("the hash = %v, want the hash of %q", got, password)
		}
	}
	err = r.apply([]vyosapi.Operation{
		{Op: "set", Path: password, Value: "s3cret"},
		{Op: "set", Path: []string{"system", "login", "user", "admin", "level"}, Value: "admin"},
	})
	if err != nil {
		t.Fatalf("apply() error: %v", err)
	}
	if got, _ := r.lookup([]string{"system", "login", "user", "admin", "level"}); got != "admin" {
		t.Errorf("configuration = %s, want the level admin", r.Config())
	}
	keepsHashOf("s3cret")
	// At every commit, not only at the first: the hash follows the password.
	err = r.apply([]vyosapi.Operation{{Op: "set", Path: password, Value: "other"}})
	if err != nil {
		t.Fatalf("apply() error: %v", err)
	}
	keepsHashOf("other")
}

func TestRemove(t *testing.T) {
	const start = `{"system":{"host-name":"r1","name-server":["9.9.9.9","1.1.1.1"],"disable":{}}}`
	const unchanged = `{"system":{"disable":{},"host-name":"r1","name-server":["9.9.9.9","1.1.1.1"]}}`
	tests := []struct {
		name    string
		path    []string
		want    string
		wantErr string
	}{
		{"a leaf", []string{"system", "host-name"},
			`{"system":{"disable":{},"name-server":["9.9.9.9","1.1.1.1"]}}`, ""},
		{"one value of a multi node", []string{"system", "name-server", "9.9.9.9"},
			`{"system":{"disable":{},"host-name":"r1","name-server":["1.1.1.1"]}}`, ""},
		{"the last value of a multi node takes the node", []string{"system", "name-server"},
			`{"system":{"disable":{},"host-name":"r1"}}`, ""},
		{"a valueless node", []string{"system", "disable"},
			`{"system":{"host-name":"r1","name-server":["9.9.9.9","1.1.1.1"]}}`, ""},
		{"nothing to delete is not an error, as on a router", []string{"system", "time-zone"}, unchanged, ""},
		{"a value a multi node does not have is not an error either",
			[]string{"system", "name-server", "5.5.5.5"}, unchanged, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := newRouter(t, start, true)
			err := r.apply([]vyosapi.Operation{{Op: "delete", Path: tt.path}})
			if tt.wantErr == "" && err != nil {
				t.Fatalf("apply() error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("apply() error = %v, want one containing %q", err, tt.wantErr)
			}
			if got := string(r.Config()); got != tt.want {
				t.Errorf("configuration = %s, want %s", got, tt.want)
			}
		})
	}
}

// What is deleted takes with it the nodes that were only there to hold it,
// as on the router; see prune.
func TestRemoveTakesWhatIsEmptyWithIt(t *testing.T) {
	const route = `{"protocols":{"static":{"route":{"10.0.0.0/8":{"next-hop":{"192.0.2.1":{"interface":"eth0"}}}}}}}`
	tests := []struct {
		name    string
		start   string
		catalog bool
		path    []string
		want    string
	}{
		{"a node with nothing left under it goes", `{"system":{"host-name":"r1"}}`, true,
			[]string{"system", "host-name"}, `{}`},
		{"without a catalog it stays, there being no telling what it is", `{"system":{"host-name":"r1"}}`, false,
			[]string{"system", "host-name"}, `{"system":{}}`},
		{"the value of a tag node stays, with nothing under it", route, true,
			[]string{"protocols", "static", "route", "10.0.0.0/8", "next-hop", "192.0.2.1", "interface"},
			`{"protocols":{"static":{"route":{"10.0.0.0/8":{"next-hop":{"192.0.2.1":{}}}}}}}`},
		{"the tag node above it, with no value left, goes with it", route, true,
			[]string{"protocols", "static", "route", "10.0.0.0/8", "next-hop", "192.0.2.1"},
			`{"protocols":{"static":{"route":{"10.0.0.0/8":{}}}}}`},
		{"so does a tag node whose last value went", `{"protocols":{"static":{"route":{"10.0.0.0/8":{}}}}}`, true,
			[]string{"protocols", "static", "route", "10.0.0.0/8"}, `{}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := newRouter(t, tt.start, tt.catalog)
			if err := r.apply([]vyosapi.Operation{{Op: "delete", Path: tt.path}}); err != nil {
				t.Fatalf("delete: %v", err)
			}
			if got := string(r.Config()); got != tt.want {
				t.Errorf("configuration = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestRefusedCommitLeavesTheConfigurationAsItWas(t *testing.T) {
	r, srv := newRouter(t, `{"system":{"host-name":"r1"}}`, true)
	api := client(t, srv)
	_, err := api.Configure(ctx(), []vyosapi.Operation{
		{Op: "set", Path: []string{"system", "host-name"}, Value: "r2"},
		{Op: "set", Path: []string{"system", "domain-name"}, Value: `say "hi"`},
	})
	if err == nil {
		t.Fatal("Configure() with a value the router refuses should fail")
	}
	if got := string(r.Config()); got != `{"system":{"host-name":"r1"}}` {
		t.Errorf("a refused commit changed the configuration: %s", got)
	}
}

const (
	keyStart = `{"service":{"https":{"api":{"keys":{"id":{"main":{"key":"key"}}}}}}}`
	keyNode  = "service https api keys id main key"
)

var keyID = []string{"service", "https", "api", "keys", "id", "main"}

// The key the API takes is on the router, where a VyOS router keeps it,
// and a commit that takes it away takes the API's trust in it along.
func TestKeyIsAt(t *testing.T) {
	r, srv := newRouter(t, keyStart, true)
	if err := r.KeyIsAt(keyNode); err != nil {
		t.Fatalf("KeyIsAt() error: %v", err)
	}
	if err := r.KeyIsAt(""); err == nil {
		t.Error("KeyIsAt() of an empty path did not fail")
	}
	api := client(t, srv)
	service := []string{"service", "https", "api"}
	if _, err := api.Show(ctx(), service); err != nil {
		t.Fatalf("Show() with the key on the router: %v", err)
	}
	// Another key comes and goes: the API's own is not touched.
	other := []string{"service", "https", "api", "keys", "id", "other"}
	if err := r.Change([]vyosapi.Operation{{Op: "set", Path: append(append([]string{}, other...), "key"), Value: "other"}}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	if _, err := api.Show(ctx(), service); err != nil {
		t.Fatalf("Show() with the key still on the router: %v", err)
	}
	if err := r.Change([]vyosapi.Operation{{Op: "delete", Path: keyID}}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	// Refused from then on, readings and writings alike.
	if _, err := api.Show(ctx(), service); !vyosapi.KeyRejected(err) {
		t.Errorf("Show() without the key on the router = %v, want the key refused", err)
	}
	if _, err := api.Configure(ctx(), []vyosapi.Operation{{Op: "set", Path: []string{"system", "host-name"}, Value: "r1"}}); !vyosapi.KeyRejected(err) {
		t.Errorf("Configure() without the key on the router = %v, want the key refused", err)
	}
}

// Measured on a router: a commit that takes the last API key away is
// answered as committed, and refused in the background. The configuration
// stays as it was, and nothing of it is said to the caller.
func TestKeepLastKey(t *testing.T) {
	r, srv := newRouter(t, keyStart, true)
	if err := r.KeyIsAt(keyNode); err != nil {
		t.Fatalf("KeyIsAt() error: %v", err)
	}
	r.KeepLastKey()
	api := client(t, srv)
	data, err := api.Configure(ctx(), []vyosapi.Operation{{Op: "delete", Path: keyID}})
	if err != nil || !vyosapi.CommitDeferred(data) {
		t.Fatalf("Configure() = %s, %v; want it answered as running in the background", data, err)
	}
	if got := string(r.Config()); got != keyStart {
		t.Errorf("the configuration = %s, want it as it was: the commit was refused behind the answer", got)
	}
	if _, err := api.Show(ctx(), []string{"service"}); err != nil {
		t.Errorf("Show() = %v, want the key to go on working: it is still on the router", err)
	}
}

func TestAPIServesTheDocumentedAnswers(t *testing.T) {
	r, srv := newRouter(t, `{"system":{"host-name":"r1"}}`, true)
	api := client(t, srv)

	raw, err := api.Show(ctx(), []string{"system"})
	if err != nil || string(raw) != `{"host-name":"r1"}` {
		t.Errorf("Show() = %s, %v", raw, err)
	}
	if _, err := api.Show(ctx(), []string{"firewall"}); err != vyosapi.ErrPathEmpty {
		t.Errorf("Show() of a path with nothing under it = %v, want ErrPathEmpty", err)
	}
	info, err := api.Info(ctx())
	if err != nil || info.Version != "1.5.1" {
		t.Errorf("Info() = %+v, %v", info, err)
	}

	wrong, err := vyosapi.New(srv.URL, vyosapi.Options{APIKey: "nope", CACert: caOf(srv)})
	if err != nil {
		t.Fatalf("vyosapi.New() error: %v", err)
	}
	if _, err := wrong.Show(ctx(), []string{"system"}); err == nil || !strings.Contains(err.Error(), "rejected the API key") {
		t.Errorf("Show() with a wrong key = %v, want the key to be rejected", err)
	}

	if err := api.Save(ctx()); err != nil || r.Saves() != 1 {
		t.Errorf("Save() = %v, saves %d", err, r.Saves())
	}
	r.FailSave()
	if err := api.Save(ctx()); err == nil {
		t.Error("Save() with FailSave succeeded")
	}

	data, err := api.Configure(ctx(), []vyosapi.Operation{{Op: "set", Path: []string{"system", "host-name"}, Value: "r2"}})
	if err != nil || vyosapi.CommitDeferred(data) {
		t.Errorf("Configure() = %s, %v", data, err)
	}
	if got := r.Commands(); len(got) != 1 || got[0] != "set system host-name r2" {
		t.Errorf("Commands() = %v", got)
	}
}

func ctx() context.Context { return context.Background() }

// client makes a real client for the fake router.
func client(t *testing.T, srv *httptest.Server) *vyosapi.Client {
	t.Helper()
	api, err := vyosapi.New(srv.URL, vyosapi.Options{APIKey: "key", CACert: caOf(srv)})
	if err != nil {
		t.Fatalf("vyosapi.New() error: %v", err)
	}
	return api
}

func caOf(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

// Seeded, the fake carries the key it authenticates with among its API
// keys, as a real router does; a configuration that carries API keys of
// its own is left as it is.
func TestSeedAuthKey(t *testing.T) {
	r, err := New(Options{Config: json.RawMessage(`{"system":{"host-name":"r1"}}`), SeedAuthKey: true})
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	got, ok := r.lookup([]string{"service", "https", "api", "keys", "id", "provider", "key"})
	if !ok || got != "key" {
		t.Errorf("the seed = %v, %v, want the auth key under the provider id", got, ok)
	}
	if _, there := r.lookup([]string{"system", "host-name"}); !there {
		t.Error("the seed took the configuration away")
	}

	r, err = New(Options{Config: json.RawMessage(`{"service":{"https":{"api":{"keys":{"id":{"own":{"key":"mine"}}}}}}}`), SeedAuthKey: true})
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	if got, _ := r.lookup([]string{"service", "https", "api", "keys", "id", "own", "key"}); got != "mine" {
		t.Errorf("the configuration's own key = %v, want it kept", got)
	}
	if _, there := r.lookup([]string{"service", "https", "api", "keys", "id", "provider"}); there {
		t.Error("the seed was made over the configuration's own keys")
	}
}

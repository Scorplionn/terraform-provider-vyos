// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package provider

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
	"github.com/Scorplionn/terraform-provider-vyos/internal/converge"
	"github.com/Scorplionn/terraform-provider-vyos/internal/fakerouter"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyosapi"
)

// fakeAPI is a fake router that knows the nodes of VyOS 1.5.1, behind TLS.
type fakeAPI struct {
	*fakerouter.Router
	srv *httptest.Server
}

func newFakeRouter(t *testing.T, conf string) *fakeAPI {
	return newFakeRouterAt(t, conf, "1.5.1")
}

// newFakeRouterAt is a fake router that reports a VyOS version of its own. It
// knows the nodes of VyOS 1.5.1, as a rolling build of 1.5 would.
func newFakeRouterAt(t *testing.T, conf, version string) *fakeAPI {
	t.Helper()
	set, err := catalog.Embedded()
	if err != nil {
		t.Fatalf("catalog.Embedded() error: %v", err)
	}
	var tree *catalog.Tree
	for _, c := range set.Catalogs() {
		if c.VyOSVersion == "1.5.1" {
			tree = c.Tree()
		}
	}
	r, err := fakerouter.New(fakerouter.Options{Config: json.RawMessage(conf), Key: "k", Tree: tree, Version: version, SeedAuthKey: true})
	if err != nil {
		t.Fatalf("fakerouter.New() error: %v", err)
	}
	srv := httptest.NewTLSServer(r.Handler())
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(srv.Close)
	return &fakeAPI{Router: r, srv: srv}
}

// show returns the configuration under path as the router shows it.
func (f *fakeAPI) show(path string) string {
	var conf map[string]any
	_ = json.Unmarshal(f.Config(), &conf)
	var node any = conf
	for _, p := range strings.Fields(path) {
		m, ok := node.(map[string]any)
		if !ok {
			return "<nothing>"
		}
		if node, ok = m[p]; !ok {
			return "<nothing>"
		}
	}
	out, _ := json.Marshal(node)
	return string(out)
}

func (f *fakeAPI) ca() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw})
}

// newTestRouter builds the provider's router on the fake one, waiting for
// the API in milliseconds.
func newTestRouter(t *testing.T, fr *fakeAPI) *router {
	t.Helper()
	api, err := vyosapi.New(fr.srv.URL, vyosapi.Options{APIKey: "k", CACert: fr.ca()})
	if err != nil {
		t.Fatalf("vyosapi.New() error: %v", err)
	}
	r := newRouter(api, 5*time.Second)
	r.settleEvery, r.settleSteady = 20*time.Millisecond, 2
	set, _ := catalog.Embedded()
	if diags := r.useCatalog(context.Background(), set, vyosapi.Info{Version: "1.5.1"}); diags.HasError() {
		t.Fatalf("useCatalog(): %v", diags)
	}
	return r
}

var systemDecl = converge.Spec{Path: []string{"system"},
	Values: map[string]string{"host-name": "r1", "name-server": "9.9.9.9"}}

func toDecl(r *router, spec converge.Spec) func(converge.Facts) (converge.Plan, error) {
	return func(f converge.Facts) (converge.Plan, error) { return converge.Diff(spec, f, r.kindOf) }
}

func TestRunWritesNothingToAMatchingRouter(t *testing.T) {
	fr := newFakeRouter(t, `{"system":{"host-name":"r1","name-server":["9.9.9.9"]}}`)
	r := newTestRouter(t, fr)
	if _, _, err := r.run(context.Background(), systemDecl.Path, toDecl(r, systemDecl), nil); err != nil {
		t.Fatalf("run() error: %v", err)
	}
	if got := fr.Commands(); len(got) != 0 {
		t.Errorf("the router got %v: a matching router is not written to", got)
	}
}

func TestRunSendsOneCommitAndReadsBack(t *testing.T) {
	fr := newFakeRouter(t, `{"system":{"host-name":"vyos"}}`)
	r := newTestRouter(t, fr)
	facts, _, err := r.run(context.Background(), systemDecl.Path, toDecl(r, systemDecl), nil)
	if err != nil {
		t.Fatalf("run() error: %v", err)
	}
	if v, ok := facts.Leaf("system host-name"); !ok || v != "r1" {
		t.Errorf("run() returned host-name %q, %v, want r1: the router as it is afterwards", v, ok)
	}
	if got := fr.show("system"); got != `{"host-name":"r1","name-server":["9.9.9.9"]}` {
		t.Errorf("the router has %s", got)
	}
	want := []string{"set system host-name r1", "set system name-server 9.9.9.9"}
	if got := fr.Commands(); strings.Join(got, ";") != strings.Join(want, ";") {
		t.Errorf("the router got %v, want %v", got, want)
	}
}

func TestRunReplansAfterALostCommit(t *testing.T) {
	// The stack's lost commit: the API answers and the restart eats the
	// commit. The next attempt is planned from what the router has, so it
	// only does what is left.
	fr := newFakeRouter(t, `{"system":{"host-name":"vyos","name-server":["9.9.9.9"]}}`)
	fr.DropNext(1)
	r := newTestRouter(t, fr)
	if _, _, err := r.run(context.Background(), systemDecl.Path, toDecl(r, systemDecl), nil); err != nil {
		t.Fatalf("run() error: %v", err)
	}
	if got := fr.show("system"); got != `{"host-name":"r1","name-server":["9.9.9.9"]}` {
		t.Errorf("the router has %s", got)
	}
	// The name server matched from the start; only the host name was ever sent.
	want := []string{"set system host-name r1", "set system host-name r1"}
	if got := fr.Commands(); strings.Join(got, ";") != strings.Join(want, ";") {
		t.Errorf("the router got %v, want %v", got, want)
	}
}

func TestRunGivesUpWhenTheRouterNeverMatches(t *testing.T) {
	fr := newFakeRouter(t, `{"system":{"host-name":"vyos"}}`)
	fr.DropNext(100)
	r := newTestRouter(t, fr)
	_, _, err := r.run(context.Background(), systemDecl.Path, toDecl(r, systemDecl), nil)
	var not *NotConvergedError
	if !errors.As(err, &not) || not.Attempts != maxAttempts-1 {
		t.Fatalf("run() error = %v, want a NotConvergedError after %d commits", err, maxAttempts-1)
	}
	if !strings.Contains(err.Error(), "set system host-name r1") || !strings.Contains(err.Error(), "set system name-server 9.9.9.9") {
		t.Errorf("the error does not say what still differs: %v", err)
	}
}

func TestRunRetriesOnlyWhatMayBeRetried(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		wantErr  string
		commands int
	}{
		// The request that failed never reached the configuration, so the
		// one that is sent after it carries the whole plan.
		{"the web server answered for the API: sent again", http.StatusBadGateway, "", 2},
		{"the router refused the configuration: not sent again", http.StatusBadRequest, "restarting", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fr := newFakeRouter(t, `{"system":{"host-name":"vyos"}}`)
			fr.FailNext(1, tt.status)
			r := newTestRouter(t, fr)
			_, _, err := r.run(context.Background(), systemDecl.Path, toDecl(r, systemDecl), nil)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("run() error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("run() error = %v, want one containing %q", err, tt.wantErr)
			}
			if got := fr.Commands(); len(got) != tt.commands {
				t.Errorf("the router got %v, want %d commands", got, tt.commands)
			}
		})
	}
}

func TestRunHoldsTheTurnWhileTheAPIRestarts(t *testing.T) {
	fr := newFakeRouter(t, `{"service":{"https":{"port":"443"}}}`)
	fr.HTTPSRestart(400*time.Millisecond, 400*time.Millisecond)
	r := newTestRouter(t, fr)
	decl := converge.Spec{Path: []string{"service", "https"}, Values: map[string]string{"port": "8443"}}

	done := make(chan error, 1)
	go func() {
		unlock, err := r.lockWrite(context.Background())
		if err != nil {
			done <- err
			return
		}
		defer unlock()
		_, _, err = r.run(context.Background(), decl.Path, toDecl(r, decl), nil)
		done <- err
	}()
	waitFor(t, func() bool { return len(fr.Commands()) == 1 }, 2*time.Second)

	// The API is down now; another writer must not get the turn.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if unlock, err := r.lockWrite(ctx); err == nil {
		unlock()
		t.Fatal("a second writer got the turn while the first was waiting for the API to come back")
	}
	if err := <-done; err != nil {
		t.Fatalf("run() error: %v", err)
	}
	unlock, err := r.lockWrite(context.Background())
	if err != nil {
		t.Fatalf("lockWrite() after the first writer: %v", err)
	}
	unlock()
	if got := fr.show("service https"); got != `{"api":{"keys":{"id":{"provider":{"key":"k"}}}},"port":"8443"}` {
		t.Errorf("the router has %s", got)
	}
}

// TestRunReadsBackOnlyOnceTheAPIReadsAgain is what a router does right
// after it has answered a change under service https: /info is answered as
// ever, and a reading is not. Waiting for /info, and reading next, failed.
func TestRunReadsBackOnlyOnceTheAPIReadsAgain(t *testing.T) {
	fr := newFakeRouter(t, `{"service":{"https":{"port":"443"}}}`)
	fr.HTTPSRestart(300*time.Millisecond, 0)
	r := newTestRouter(t, fr)
	decl := converge.Spec{Path: []string{"service", "https"}, Values: map[string]string{"port": "8443"}}

	unlock, err := r.lockWrite(context.Background())
	if err != nil {
		t.Fatalf("lockWrite(): %v", err)
	}
	defer unlock()
	if _, _, err := r.run(context.Background(), decl.Path, toDecl(r, decl), nil); err != nil {
		t.Fatalf("run() error: %v", err)
	}
	if got := fr.show("service https"); got != `{"api":{"keys":{"id":{"provider":{"key":"k"}}}},"port":"8443"}` {
		t.Errorf("the router has %s", got)
	}
}

//nolint:gosec // The fake router's own key, "k", in a fixture of its tests.
const apiKeysStart = `{"service":{"https":{"api":{"keys":{"id":{"main":{"key":"k"}}}}}}}`

var (
	apiKeysPath = []string{"service", "https", "api"}
	apiKeysDecl = converge.Spec{Path: []string{"service", "https", "api"}, Lists: map[string][]string{"keys id": {"main"}}}
)

// A change that takes the router's node of the provider's own key away
// cannot be read back: the router refuses that key from the commit on. The
// commit is not known to have failed, and run says so instead of failing.
func TestRunTellsOfAChangeItCannotReadBack(t *testing.T) {
	fr := newFakeRouter(t, apiKeysStart)
	if err := fr.KeyIsAt("service https api keys id main key"); err != nil {
		t.Fatalf("KeyIsAt() error: %v", err)
	}
	r := newTestRouter(t, fr)
	_, notice, err := r.run(context.Background(), apiKeysPath, toRemoval(r, apiKeysDecl), nil)
	if err != nil {
		t.Fatalf("run() error: %v", err)
	}
	for _, want := range []string{"service https api keys id main key", "refuses that key", "could be read back"} {
		if !strings.Contains(notice, want) {
			t.Errorf("the notice does not say %q:\n%s", want, notice)
		}
	}
	if got := fr.Commands(); strings.Join(got, ";") != "delete service https api keys id main" {
		t.Errorf("the router got %q", got)
	}
	// The key is refused from then on: nothing more can be asked.
	if _, err := r.read(context.Background(), apiKeysPath); !vyosapi.KeyRejected(err) {
		t.Errorf("read() after the key was taken = %v, want the key refused", err)
	}
}

// The same refusal after a change that left the key alone is an error, as
// ever: the commit did not cause it, and so cannot be trusted on its word.
func TestRunFailsWhenTheKeyIsRefusedUnasked(t *testing.T) {
	fr := newFakeRouter(t, apiKeysStart)
	if err := fr.KeyIsAt("service https api keys id main key"); err != nil {
		t.Fatalf("KeyIsAt() error: %v", err)
	}
	go func() {
		// After the change is in, the API goes down for a while, as it does
		// for a change under service https, and somebody takes the key.
		for len(fr.Commands()) == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		fr.DownFor(300 * time.Millisecond)
		time.Sleep(100 * time.Millisecond)
		_ = fr.Change([]vyosapi.Operation{{Op: "delete", Path: []string{"service", "https", "api", "keys", "id", "main"}}})
	}()
	r := newTestRouter(t, fr)
	decl := converge.Spec{Path: []string{"service", "https"}, Values: map[string]string{"port": "8443"}}
	_, notice, err := r.run(context.Background(), decl.Path, toDecl(r, decl), nil)
	if notice != "" || !vyosapi.KeyRejected(err) {
		t.Errorf("run() = %q, %v; want the refused key as an error and no notice", notice, err)
	}
}

// Measured on a router: a change that takes the last API key away is
// answered as committed, and refused in the background. The router does not
// match afterwards, and the error says where the reason is to be found.
func TestRunSaysTheCommitMayBeRefusedBehindTheAnswer(t *testing.T) {
	fr := newFakeRouter(t, apiKeysStart)
	if err := fr.KeyIsAt("service https api keys id main key"); err != nil {
		t.Fatalf("KeyIsAt() error: %v", err)
	}
	fr.KeepLastKey()
	fr.HTTPSRestart(50*time.Millisecond, 0)
	r := newTestRouter(t, fr)
	_, _, err := r.run(context.Background(), apiKeysPath, toRemoval(r, apiKeysDecl), nil)
	var not *NotConvergedError
	if !errors.As(err, &not) || !not.Deferred {
		t.Fatalf("run() error = %v, want a NotConvergedError about a deferred commit", err)
	}
	for _, want := range []string{"delete service https api keys id main", "would run in the background", "router's log"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not say %q:\n%s", want, err)
		}
	}
	if got := fr.Commands(); len(got) != maxAttempts-1 {
		t.Errorf("the router got %q, want the one command in %d commits", got, maxAttempts-1)
	}
	if got := fr.show("service https api"); got != `{"keys":{"id":{"main":{"key":"k"}}}}` {
		t.Errorf("the router has %s, want the keys as they were", got)
	}
}

func toRemoval(r *router, spec converge.Spec) func(converge.Facts) (converge.Plan, error) {
	return func(f converge.Facts) (converge.Plan, error) { return converge.Removal(spec, f, r.kindOf) }
}

// A write-only secret is in no plan and in no state. It must not be in the
// log either, which is written when the log is asked for.
func TestTheLogSaysNoWriteOnlySecret(t *testing.T) {
	plan := converge.Plan{Sets: []converge.Change{
		{Operation: vyosapi.Operation{Op: "set", Path: []string{"system", "host-name"}, Value: "r1"}},
	}}
	got := fmt.Sprint(sent(1, plan, 1))
	for _, want := range []string{"attempt:1", "set system host-name r1", "write-only secrets:1"} {
		if !strings.Contains(got, want) {
			t.Errorf("the log entry %s does not say %s", got, want)
		}
	}
	if strings.Contains(got, "key") || strings.Contains(got, "password") {
		t.Errorf("the log entry %s tells of a secret", got)
	}
}

func waitFor(t *testing.T, cond func() bool, limit time.Duration) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("not reached within %v", limit)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSettle(t *testing.T) {
	path := []string{"system"}
	t.Run("waits while the API answers /info but not a reading", func(t *testing.T) {
		fr := newFakeRouter(t, `{"system":{"host-name":"r1"}}`)
		fr.BusyFor(300 * time.Millisecond)
		start := time.Now()
		if err := newTestRouter(t, fr).settle(context.Background(), path); err != nil {
			t.Fatalf("settle() error: %v", err)
		}
		if waited := time.Since(start); waited < 300*time.Millisecond {
			t.Errorf("settle() came back after %v while the API was busy for 300ms", waited)
		}
	})
	t.Run("waits for the API to come back and to stay up", func(t *testing.T) {
		fr := newFakeRouter(t, `{"system":{"host-name":"r1"}}`)
		fr.DownFor(300 * time.Millisecond)
		start := time.Now()
		if err := newTestRouter(t, fr).settle(context.Background(), path); err != nil {
			t.Fatalf("settle() error: %v", err)
		}
		if waited := time.Since(start); waited < 300*time.Millisecond {
			t.Errorf("settle() gave up waiting after %v while the API was down for 300ms", waited)
		}
	})
	t.Run("gives up when the API does not come back in time", func(t *testing.T) {
		fr := newFakeRouter(t, `{"system":{"host-name":"r1"}}`)
		fr.DownFor(time.Hour)
		r := newTestRouter(t, fr)
		// A budget of seconds, not of milliseconds: the first reading
		// itself is not to be raced against the load of the other tests.
		r.write = 2 * time.Second
		err := r.settle(context.Background(), path)
		// It gives up in one of two ways: the budget expires between the
		// readings, or a reading cannot be made at all. What it must not do
		// is wait for the API forever.
		if err == nil {
			t.Fatal("settle() succeeded over an API that never comes back")
		}
	})
	t.Run("does not wait out what waiting cannot change", func(t *testing.T) {
		// A key the router does not take is not the API being busy.
		fr := newFakeRouter(t, `{"system":{"host-name":"r1"}}`)
		api, err := vyosapi.New(fr.srv.URL, vyosapi.Options{APIKey: "another key", CACert: fr.ca()})
		if err != nil {
			t.Fatalf("vyosapi.New() error: %v", err)
		}
		start := time.Now()
		err = newRouter(api, 5*time.Second).settle(context.Background(), path)
		var apiErr *vyosapi.Error
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
			t.Errorf("settle() error = %v, want the refused key", err)
		}
		if waited := time.Since(start); waited > time.Second {
			t.Errorf("settle() waited %v for what cannot change", waited)
		}
	})
}

func TestTouchesHTTPS(t *testing.T) {
	ops := []vyosapi.Operation{{Op: "set", Path: []string{"system", "host-name"}, Value: "x"}}
	if touchesHTTPS(ops) {
		t.Error("a change under system does not restart the API")
	}
	ops = append(ops, vyosapi.Operation{Op: "delete", Path: []string{"service", "https", "api", "rest"}})
	if !touchesHTTPS(ops) {
		t.Error("a change under service https restarts the API")
	}
}

func TestRetryable(t *testing.T) {
	tests := []struct {
		err  *vyosapi.Error
		want bool
	}{
		{&vyosapi.Error{StatusCode: http.StatusBadGateway}, true},
		{&vyosapi.Error{StatusCode: http.StatusServiceUnavailable}, true},
		{&vyosapi.Error{StatusCode: http.StatusBadRequest, Message: "the path is not valid"}, false},
		{&vyosapi.Error{StatusCode: http.StatusUnauthorized}, false},
		{&vyosapi.Error{StatusCode: http.StatusOK, Message: "Commit failed: commit is temporarily locked"}, true},
		{&vyosapi.Error{Message: `Post "https://r/retrieve": context deadline exceeded`}, true},
		{&vyosapi.Error{Message: `Post "https://r/retrieve": dial tcp: connection refused`}, false},
	}
	for _, tt := range tests {
		if got := retryable(tt.err); got != tt.want {
			t.Errorf("retryable(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
	if retryable(errors.New("not an API error")) {
		t.Error("retryable() on another error")
	}
}

func TestUseCatalog(t *testing.T) {
	set, err := catalog.Embedded()
	if err != nil {
		t.Fatalf("catalog.Embedded() error: %v", err)
	}
	tests := []struct {
		version   string
		strict    bool
		tree      bool
		warnings  int
		wantInLog string
	}{
		{version: "1.5.1", strict: true, tree: true},
		{version: "1.5-rolling-202612160443", tree: true, warnings: 1, wantInLog: "as a hint"},
		{version: "1.4.5", warnings: 1, wantInLog: "no catalog for VyOS 1.4.5"},
		{version: "current", warnings: 1, wantInLog: "not a version the provider can read"},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			r := newRouter(nil, 0)
			diags := r.useCatalog(context.Background(), set, vyosapi.Info{Version: tt.version})
			if diags.HasError() {
				t.Fatalf("useCatalog() errors: %v", diags)
			}
			if got := len(diags.Warnings()); got != tt.warnings {
				t.Errorf("useCatalog() gave %d warnings (%v), want %d", got, diags.Warnings(), tt.warnings)
			}
			if (r.tree != nil) != tt.tree || r.strict != tt.strict || (r.kindOf != nil) != tt.tree {
				t.Errorf("router: tree %v, strict %v, kindOf %v", r.tree != nil, r.strict, r.kindOf != nil)
			}
			if tt.wantInLog != "" && !strings.Contains(fmt.Sprint(diags.Warnings()), tt.wantInLog) {
				t.Errorf("warning = %v, want it to contain %q", diags.Warnings(), tt.wantInLog)
			}
		})
	}
}

func TestValidateUsesTheCatalogAsFarAsItMay(t *testing.T) {
	set, _ := catalog.Embedded()
	bad := converge.Spec{Path: []string{"system"}, Values: map[string]string{"host-nosuch": "r1"}}

	strict := newRouter(nil, 0)
	_ = strict.useCatalog(context.Background(), set, vyosapi.Info{Version: "1.5.1"})
	if d := strict.validate(bad); !d.HasError() {
		t.Errorf("with the router's own catalog, an unknown path is an error; got %v", d)
	}

	hint := newRouter(nil, 0)
	_ = hint.useCatalog(context.Background(), set, vyosapi.Info{Version: "1.5-rolling-202612160443"})
	if d := hint.validate(bad); d.HasError() || len(d.Warnings()) != 1 {
		t.Errorf("with a catalog of another version, an unknown path is a warning; got %v", d)
	}

	none := newRouter(nil, 0)
	_ = none.useCatalog(context.Background(), set, vyosapi.Info{Version: "1.4.5"})
	if d := none.validate(bad); len(d) != 0 {
		t.Errorf("without a catalog nothing is checked; got %v", d)
	}
}

func TestWithCatalogFile(t *testing.T) {
	const own = `{"meta":{"vyos_version":"1.5.1"},"nodes":{"a":{"kind":"leaf"}}}`
	embedded, _ := catalog.Embedded()

	file := filepath.Join(t.TempDir(), "catalog.json")
	if err := os.WriteFile(file, []byte(own), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	set, err := withCatalogFile(embedded, file)
	if err != nil {
		t.Fatalf("withCatalogFile() error: %v", err)
	}
	if len(set.Catalogs()) != 2 || set.Catalogs()[1].Len() != 1 {
		t.Errorf("the set has %d catalogs, the one for 1.5.1 holding %d nodes: the user's replaces the embedded one",
			len(set.Catalogs()), set.Catalogs()[1].Len())
	}

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(`{"meta":{"vyos_version":"1.6.0"},"nodes":{"a":{"kind":"leaf"}}}`))
	_ = zw.Close()
	zipped := filepath.Join(t.TempDir(), "catalog.json.gz")
	if err := os.WriteFile(zipped, gz.Bytes(), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	set, err = withCatalogFile(embedded, zipped)
	if err != nil {
		t.Fatalf("withCatalogFile(.gz) error: %v", err)
	}
	if len(set.Catalogs()) != 3 || set.Catalogs()[2].VyOSVersion != "1.6.0" {
		t.Errorf("a gzipped catalog of a new version is added; got %v", set.Catalogs())
	}

	if _, err := withCatalogFile(embedded, filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a missing file is not passed over")
	}
}

func TestUnreachableNamesTheCertificate(t *testing.T) {
	fr := newFakeRouter(t, `{}`)
	api, err := vyosapi.New(fr.srv.URL, vyosapi.Options{APIKey: "k"})
	if err != nil {
		t.Fatalf("vyosapi.New() error: %v", err)
	}
	_, err = api.Info(context.Background())
	if err == nil {
		t.Fatal("Info() without the router's certificate should not succeed")
	}
	text := unreachable(err, vyosapi.Options{})
	for _, want := range []string{"ca_cert_pem", "tls_server_name", "insecure_skip_verify"} {
		if !strings.Contains(text, want) {
			t.Errorf("the message does not mention %s:\n%s", want, text)
		}
	}
}

func TestSaved(t *testing.T) {
	fr := newFakeRouter(t, `{}`)
	r := newTestRouter(t, fr)
	ctx := context.Background()

	var diags diag.Diagnostics
	r.saved(ctx, &diags)
	if diags.HasError() || fr.Saves() != 0 {
		t.Errorf("not asked to save, the router was asked to save: %v %d", diags, fr.Saves())
	}

	r.save = true
	r.saved(ctx, &diags)
	if diags.HasError() || diags.WarningsCount() != 0 || fr.Saves() != 1 {
		t.Errorf("save: %v, %d saves", diags, fr.Saves())
	}

	fr.FailSave()
	r.saved(ctx, &diags)
	if diags.WarningsCount() != 1 || !strings.Contains(fmt.Sprint(diags.Warnings()), "Configured, but not saved") {
		t.Errorf("a failed save is a warning that says the router is configured: %v", diags)
	}
}

// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
	"github.com/Scorplionn/terraform-provider-vyos/internal/converge"
	"github.com/Scorplionn/terraform-provider-vyos/internal/fakerouter"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyosapi"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyossecret"
)

// The secret the tests look for everywhere: the plan, the state, the
// diagnostics and the log are none of them to hold it.
const leakMeNot = "leak-me-not"

func loginHashOfImported(password string) string {
	return vyossecret.SHA512Crypt(password, "saltsaltsaltsal", 1000)
}

// newFakeRouterRewritten is a fake router that moves a value from one node to
// another at every commit, as a router does with a password.
func newFakeRouterRewritten(t *testing.T, conf string, rewrites []fakerouter.RewriteOf) *fakeAPI {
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
	r, err := fakerouter.New(fakerouter.Options{Config: json.RawMessage(conf), Key: "k", Tree: tree, SeedAuthKey: true, Rewrites: rewrites})
	if err != nil {
		t.Fatalf("fakerouter.New() error: %v", err)
	}
	srv := httptest.NewTLSServer(r.Handler())
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(srv.Close)
	return &fakeAPI{Router: r, srv: srv}
}

// newHarnessRewritten wires the resource to a fake router that moves a value
// from one node to another at every commit.
func newHarnessRewritten(t *testing.T, conf string, rewrites []fakerouter.RewriteOf) *harness {
	t.Helper()
	h := &harness{t: t, ctx: context.Background(), fr: newFakeRouterRewritten(t, conf, rewrites)}
	pc := configureProvider(t, h.fr, nil)
	if pc.ResourceData == nil {
		t.Fatalf("provider not configured: %v", pc.Diagnostics)
	}
	h.rt = pc.ResourceData.(*router)

	h.res = &configTreeResource{}
	var rs resource.SchemaResponse
	h.res.Schema(h.ctx, resource.SchemaRequest{}, &rs)
	if rs.Diagnostics.HasError() {
		t.Fatalf("resource schema: %v", rs.Diagnostics)
	}
	h.sch = rs.Schema
	var rc resource.ConfigureResponse
	h.res.Configure(h.ctx, resource.ConfigureRequest{ProviderData: h.rt}, &rc)
	if rc.Diagnostics.HasError() {
		t.Fatalf("resource not configured: %v", rc.Diagnostics)
	}
	return h
}

// importLogin imports a router that holds a login user with a hashed
// password, as an import of system would write it. The user's full name is
// the one leaf the configuration declares afterwards, so that nothing else
// changes.
func importLogin(t *testing.T) (*harness, tfsdk.State) {
	t.Helper()
	hash := loginHashOfImported(leakMeNot)
	h := newHarness(t, fmt.Sprintf(`{"system":{"login":{"user":{"admin":{"full-name":"Admin","authentication":{"encrypted-password":%q}}}}}}`, hash), nil)
	imported := h.imported("system")
	if imported.Diagnostics.HasError() {
		t.Fatalf("import: %v", imported.Diagnostics)
	}
	if strings.Contains(fmt.Sprintf("%#v", imported.State.Raw), leakMeNot) {
		t.Fatalf("the imported state holds %q:\n%v", leakMeNot, imported.State.Raw)
	}
	if strings.Contains(fmt.Sprint(imported.Diagnostics), leakMeNot) {
		t.Fatalf("the import says %q: %v", leakMeNot, imported.Diagnostics)
	}
	return h, imported.State
}

// What the configuration after an import makes of an imported secret: the
// rows of the task, one by one. The hash is named where the router holds it,
// or the password is given under its other name.
func TestImportedSecretBehavesAsSent(t *testing.T) {
	hash := loginHashOfImported(leakMeNot)
	another := loginHashOfImported("another password")
	const key = "login user admin authentication encrypted-password"
	const plain = "login user admin authentication plaintext-password"
	declared := map[string]any{"path": "system", "values": map[string]string{"login user admin full-name": "Admin"}}

	t.Run("the same value in secrets_wo, no version: nothing is sent", func(t *testing.T) {
		h, state := importLogin(t)
		args := map[string]any{"path": "system", "values": declared["values"], "lists": map[string][]string{"login user": {"admin"}}, "secrets_wo": map[string]string{key: hash}}
		plan := h.modifyPlan(args, state)
		if plan.Diagnostics.HasError() || len(plan.Diagnostics.Warnings()) != 0 {
			t.Fatalf("the plan says %v, want nothing", plan.Diagnostics)
		}
		if !plan.Plan.Raw.Equal(state.Raw) {
			t.Errorf("the plan is not the state:\n%v\n%v", plan.Plan.Raw, state.Raw)
		}
		before := len(h.fr.Commands())
		upd := h.update(args, state)
		if upd.Diagnostics.HasError() {
			t.Fatalf("Update(): %v", upd.Diagnostics)
		}
		if sent := h.fr.Commands()[before:]; len(sent) != 0 {
			t.Errorf("the router got %v, want nothing: the router holds what secrets_wo name", sent)
		}
	})

	t.Run("the same value in secrets_wo, a version: sent once", func(t *testing.T) {
		h, state := importLogin(t)
		args := map[string]any{"path": "system", "values": declared["values"], "lists": map[string][]string{"login user": {"admin"}},
			"secrets_wo": map[string]string{key: hash}, attrWOVersion: "1"}
		plan := h.modifyPlan(args, state)
		if plan.Diagnostics.HasError() {
			t.Fatalf("the plan: %v", plan.Diagnostics)
		}
		before := len(h.fr.Commands())
		upd := h.update(args, state)
		if upd.Diagnostics.HasError() {
			t.Fatalf("Update(): %v", upd.Diagnostics)
		}
		if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"set system " + key + " " + hash}) {
			t.Errorf("the router got %v, want the secret sent once", sent)
		}
		requirePlanned(t, plan.Plan, upd.State)
	})

	t.Run("another value in secrets_wo: set anew, with a warning", func(t *testing.T) {
		h, state := importLogin(t)
		args := map[string]any{"path": "system", "values": declared["values"], "lists": map[string][]string{"login user": {"admin"}},
			"secrets_wo": map[string]string{key: another}}
		plan := h.modifyPlan(args, state)
		summary := fmt.Sprintf("Write-only secrets under %q will be set anew: %s", "system", key)
		if w := plan.Diagnostics.Warnings(); plan.Diagnostics.HasError() || len(w) != 1 || w[0].Summary() != summary {
			t.Fatalf("the plan says %v, want one warning %q", plan.Diagnostics, summary)
		}
		before := len(h.fr.Commands())
		upd := h.update(args, state)
		if upd.Diagnostics.HasError() {
			t.Fatalf("Update(): %v", upd.Diagnostics)
		}
		if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"set system " + key + " " + another}) {
			t.Errorf("the router got %v, want the new value alone", sent)
		}
		requirePlanned(t, plan.Plan, upd.State)
	})

	t.Run("the same node in secrets: the keys lose it, nothing is sent", func(t *testing.T) {
		h, state := importLogin(t)
		args := map[string]any{"path": "system", "values": declared["values"], "lists": map[string][]string{"login user": {"admin"}}, "secrets": map[string]string{key: hash}}
		plan := h.modifyPlan(args, state)
		if plan.Diagnostics.HasError() || len(plan.Diagnostics.Warnings()) != 0 {
			t.Fatalf("the plan says %v, want nothing", plan.Diagnostics)
		}
		m := plannedOf(t, h.ctx, plan.Plan)
		if f := strSet(m.SecretsWOKeys); len(f) != 0 {
			t.Errorf("secrets_wo_keys = %v in the plan, want the key gone", f)
		}
		if !m.SecretsWODigests.IsUnknown() {
			t.Errorf("the digests = %s in the plan, want them unknown", m.SecretsWODigests)
		}
		before := len(h.fr.Commands())
		upd := h.update(args, state)
		if upd.Diagnostics.HasError() {
			t.Fatalf("Update(): %v", upd.Diagnostics)
		}
		if sent := h.fr.Commands()[before:]; len(sent) != 0 {
			t.Errorf("the router got %v, want nothing: the value is the one the router holds", sent)
		}
		requirePlanned(t, plan.Plan, upd.State)
		if d := strMap(modelOf(t, h.ctx, upd.State).SecretsWODigests); len(d) != 0 {
			t.Errorf("the digests in the state = %v, want the imported one gone: the node is a value now", d)
		}
	})

	t.Run("the secret given up, its node kept: the secret goes", func(t *testing.T) {
		h, state := importLogin(t)
		args := map[string]any{"path": "system", "values": declared["values"], "lists": map[string][]string{"login user": {"admin"}}}
		plan := h.modifyPlan(args, state)
		if plan.Diagnostics.HasError() {
			t.Fatalf("the plan: %v", plan.Diagnostics)
		}
		before := len(h.fr.Commands())
		upd := h.update(args, state)
		if upd.Diagnostics.HasError() {
			t.Fatalf("Update(): %v", upd.Diagnostics)
		}
		if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"delete system " + key}) {
			t.Errorf("the router got %v, want the secret gone", sent)
		}
		requirePlanned(t, plan.Plan, upd.State)
	})

	t.Run("the secret given up with its node: one deletion above it", func(t *testing.T) {
		h := newHarness(t, `{"service":{"https":{"api":{"keys":{"id":{"provider":{"key":"k"}}}}}}}`, nil)
		imported := h.imported("service https api keys")
		if imported.Diagnostics.HasError() {
			t.Fatalf("import: %v", imported.Diagnostics)
		}
		args := map[string]any{"path": "service https api keys", "mode": "subtree"}
		plan := h.modifyPlan(args, imported.State)
		if plan.Diagnostics.HasError() {
			t.Fatalf("the plan: %v", plan.Diagnostics)
		}
		before := len(h.fr.Commands())
		upd := h.update(args, imported.State)
		if upd.Diagnostics.HasError() {
			t.Fatalf("Update(): %v", upd.Diagnostics)
		}
		if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"delete service https api keys id"}) {
			t.Errorf("the router got %v, want one deletion of the node above", sent)
		}
		requirePlanned(t, plan.Plan, upd.State)
	})

	t.Run("the password given under its other name: one commit settles it", func(t *testing.T) {
		h, state := importLogin(t)
		args := map[string]any{"path": "system", "values": declared["values"], "lists": map[string][]string{"login user": {"admin"}},
			"secrets_wo": map[string]string{plain: leakMeNot}}
		plan := h.modifyPlan(args, state)
		if plan.Diagnostics.HasError() {
			t.Fatalf("the plan: %v", plan.Diagnostics)
		}
		m := plannedOf(t, h.ctx, plan.Plan)
		if f := strSet(m.SecretsWOKeys); !slices.Equal(f, []string{plain}) {
			t.Errorf("secrets_wo_keys = %v in the plan, want the key replaced", f)
		}
		before := len(h.fr.Commands())
		upd := h.update(args, state)
		if upd.Diagnostics.HasError() {
			t.Fatalf("Update(): %v", upd.Diagnostics)
		}
		if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"set system " + plain + " " + leakMeNot}) {
			t.Errorf("the router got %v, want the password set and nothing taken away", sent)
		}
		requirePlanned(t, plan.Plan, upd.State)
		read := h.read(upd.State)
		if plan := h.modifyPlan(args, read.State); plan.Diagnostics.HasError() || !plan.Plan.Raw.Equal(read.State.Raw) {
			t.Errorf("the plan after the password was set is not the state: %v", plan.Diagnostics)
		}
	})
}

// The name of an SNMP community is a secret: what the plan is to remove is
// shown numbered, and two communities keep their numbers between refreshes.
// The apply removes exactly what was named.
func TestForeignCommunityIsNumbered(t *testing.T) {
	h := newHarness(t, `{"service":{"snmp":{"location":"dc1"}}}`, nil)
	args := map[string]any{"path": "service snmp", "mode": "subtree",
		"values": map[string]string{"location": "dc1"}, "lists": map[string][]string{"community": {"kept"}}}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	communities := func(names ...string) []vyosapi.Operation {
		ops := []vyosapi.Operation{{Op: "set", Path: []string{"service", "snmp", "community", "kept"}}}
		for _, name := range names {
			ops = append(ops, vyosapi.Operation{Op: "set", Path: []string{"service", "snmp", "community", name, "authorization"}, Value: "ro"})
		}
		return ops
	}
	if err := h.fr.Change(communities("topsecret", "second")); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	read := h.read(created.State)
	m := modelOf(t, h.ctx, read.State)
	f := strSet(m.Foreign)
	if !slices.Equal(f, []string{"community (sensitive value 1)", "community (sensitive value 2)"}) {
		t.Fatalf("foreign = %v, want both communities numbered", f)
	}
	if strings.Contains(fmt.Sprintf("%v", f), "topsecret") || strings.Contains(fmt.Sprintf("%v", f), "second") {
		t.Errorf("the communities' names are in foreign: %v", f)
	}

	// The plan says the removal; the apply removes exactly what is named.
	plan := h.modifyPlan(args, read.State)
	if plan.Diagnostics.HasError() || len(plan.Diagnostics.Warnings()) != 0 {
		t.Fatalf("the plan says %v, want nothing but the removal", plan.Diagnostics)
	}
	upd := h.update(args, read.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if got := h.fr.show("service snmp"); got != `{"community":{"kept":{}},"location":"dc1"}` {
		t.Errorf("the router has %s, want the foreign communities gone and the rest kept", got)
	}

	// Two communities again: the numbers are the names', whatever the order
	// the router keeps them in.
	if err := h.fr.Change(communities("second", "topsecret")); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	read = h.read(upd.State)
	if f := strSet(modelOf(t, h.ctx, read.State).Foreign); !slices.Equal(f, []string{"community (sensitive value 1)", "community (sensitive value 2)"}) {
		t.Errorf("foreign = %v after the communities came back, want the same numbers", f)
	}

	// A description that changes, with a community already foreign: the
	// A description that gives the declared community up as well: everything
	// under the tag is foreign now, and the plan shows it going as foreign.
	// No warning names it again, whatever the state's foreign holds: the
	// names there are hidden, and what is really foreign is measured again
	// against the old description.
	given := map[string]any{"path": "service snmp", "mode": "subtree"}
	plan = h.modifyPlan(given, read.State)
	if w := plan.Diagnostics.Warnings(); plan.Diagnostics.HasError() || len(w) != 0 {
		t.Fatalf("the plan of the changed description says %v, want nothing: the communities go as foreign", w)
	}
	if strings.Contains(fmt.Sprintf("%#v", plan.Plan.Raw), "topsecret") {
		t.Errorf("the plan holds the community's name:\n%v", plan.Plan.Raw)
	}
}

// A create in subtree mode over a foreign community names it numbered.
func TestCreateRefusalNamesTheCommunityNumbered(t *testing.T) {
	h := newHarness(t, `{"service":{"snmp":{"community":{"topsecret":{"authorization":"ro"},"kept":{}}}}}`, nil)
	resp := h.create(map[string]any{"path": "service snmp", "mode": "subtree",
		"lists": map[string][]string{"community": {"kept"}}})
	if !resp.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(resp.Diagnostics), "Configuration is already there") {
		t.Fatalf("Create() = %v, want it refused", resp.Diagnostics)
	}
	text := fmt.Sprint(resp.Diagnostics)
	if !strings.Contains(text, "community (sensitive value 1)") {
		t.Errorf("the refusal does not name the community numbered:\n%s", text)
	}
	if strings.Contains(text, "topsecret") {
		t.Errorf("the refusal names the community:\n%s", text)
	}
}

// An apply that never settles says what still differs, without the values of
// secrets.
func TestNotConvergedSaysNoSecret(t *testing.T) {
	h := newHarnessRewritten(t, `{"system":{"domain-name":"example.net"}}`, []fakerouter.RewriteOf{{
		From: "system domain-name",
		Into: "system domain-name-kept",
	}})
	created := h.create(map[string]any{
		"path":    "system",
		"secrets": map[string]string{"domain-name": leakMeNot},
	})
	if !created.Diagnostics.HasError() {
		t.Fatal("Create() succeeded although the router never came to hold the value")
	}
	text := fmt.Sprint(created.Diagnostics)
	if strings.Contains(text, leakMeNot) {
		t.Errorf("the error shows the secret:\n%s", text)
	}
	if !strings.Contains(text, "set system domain-name (sensitive value)") {
		t.Errorf("the error does not say the command without its value:\n%s", text)
	}
}

// newRedactingRouter is a router whose configure is refused, with the value
// it was sent repeated in its own words; the reads answer with the
// configuration the resource declares. The count of the configure requests
// says whether the request was sent again.
func newRedactingRouter(t *testing.T, conf string, answer func(value string) string) (*httptest.Server, *int) {
	t.Helper()
	configure := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/configure" {
			configure++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, `{"success":false,"error":%q}`, answer(leakMeNot))
			return
		}
		// A retrieve: the subtree of the path the form carries.
		var asked struct {
			Path []string `json:"path"`
		}
		_ = json.Unmarshal([]byte(req.FormValue("data")), &asked)
		var node any = json.RawMessage(conf)
		for _, p := range asked.Path {
			var m map[string]json.RawMessage
			if json.Unmarshal(node.(json.RawMessage), &m) != nil {
				break
			}
			next, ok := m[p]
			if !ok {
				node = json.RawMessage(`{}`)
				break
			}
			node = next
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"success":true,"data":%s}`, node)
	}))
	t.Cleanup(srv.Close)
	return srv, &configure
}

// newTestRouterAt is the provider's router over a client of its own, with
// the millisecond waits the tests use.
func newTestRouterAt(t *testing.T, api *vyosapi.Client) *router {
	t.Helper()
	r := newRouter(api, 5*time.Second)
	r.settleEvery, r.settleSteady = 20*time.Millisecond, 2
	set, err := catalog.Embedded()
	if err != nil {
		t.Fatalf("catalog.Embedded() error: %v", err)
	}
	if diags := r.useCatalog(context.Background(), set, vyosapi.Info{Version: "1.5.1"}); diags.HasError() {
		t.Fatalf("useCatalog(): %v", diags)
	}
	return r
}

// newSecretsHarness wires the resource to the given router, for the tests
// that talk to a router of their own.
func newSecretsHarness(t *testing.T, r *router) *harness {
	t.Helper()
	h := &harness{t: t, ctx: context.Background(), rt: r}
	h.res = &configTreeResource{}
	var rs resource.SchemaResponse
	h.res.Schema(h.ctx, resource.SchemaRequest{}, &rs)
	if rs.Diagnostics.HasError() {
		t.Fatalf("resource schema: %v", rs.Diagnostics)
	}
	h.sch = rs.Schema
	var rc resource.ConfigureResponse
	h.res.Configure(h.ctx, resource.ConfigureRequest{ProviderData: r}, &rc)
	if rc.Diagnostics.HasError() {
		t.Fatalf("resource not configured: %v", rc.Diagnostics)
	}
	return h
}

// A provider over a router that quotes a value it was sent answers without
// the secret, and with the ordinary values kept: they tell why the router
// refused.
func TestConfigureAnswerSaysNoSecret(t *testing.T) {
	hash := loginHashOfImported("another password")
	conf := fmt.Sprintf(`{"service":{"https":{"api":{"keys":{"id":{"provider":{"key":"k"}}}}}},"system":{"login":{"user":{"admin":{"authentication":{"encrypted-password":%q}}}}}}`, hash)
	srv, _ := newRedactingRouter(t, conf, func(value string) string {
		return "rule 443 needs a protocol; cannot set " + value + " beside port 443"
	})
	api, err := vyosapi.New(srv.URL, vyosapi.Options{APIKey: "k"})
	if err != nil {
		t.Fatalf("vyosapi.New() error: %v", err)
	}
	h := newSecretsHarness(t, newTestRouterAt(t, api))
	created := h.create(map[string]any{
		"path":    "system",
		"secrets": map[string]string{"login user admin authentication encrypted-password": leakMeNot},
	})
	if !created.Diagnostics.HasError() {
		t.Fatal("Create() succeeded although the router refused the value")
	}
	text := fmt.Sprint(created.Diagnostics)
	if strings.Contains(text, leakMeNot) {
		t.Errorf("the error shows the secret:\n%s", text)
	}
	if !strings.Contains(text, "(sensitive value)") {
		t.Errorf("the error does not say what was taken out:\n%s", text)
	}
	if !strings.Contains(text, "443") {
		t.Errorf("the error lost the ordinary values the router quoted:\n%s", text)
	}
}

// A router that answers "temporarily locked" is asked again, before the
// secrets are taken out of its words: a short value must not turn the
// phrase into something retryable() can no longer see.
func TestConfigureRepeatIsDecidedBeforeTheSecretsAreTakenOut(t *testing.T) {
	hash := loginHashOfImported("another password")
	conf := fmt.Sprintf(`{"service":{"https":{"api":{"keys":{"id":{"provider":{"key":"k"}}}}}},"system":{"login":{"user":{"admin":{"authentication":{"encrypted-password":%q}}}}}}`, hash)
	srv, configure := newRedactingRouter(t, conf, func(string) string {
		return "Configuration system temporarily locked due to another commit in progress"
	})
	api, err := vyosapi.New(srv.URL, vyosapi.Options{APIKey: "k"})
	if err != nil {
		t.Fatalf("vyosapi.New() error: %v", err)
	}
	h := newSecretsHarness(t, newTestRouterAt(t, api))
	created := h.create(map[string]any{
		"path": "system",
		// A word of the router's own answer.
		"secrets": map[string]string{"login user admin authentication encrypted-password": "locked"},
	})
	if !created.Diagnostics.HasError() {
		t.Fatal("Create() succeeded although the router never accepted the value")
	}
	if *configure < 2 {
		t.Errorf("the router was asked %d times, want the request sent again: the retry is decided before the secrets are taken out of the answer", *configure)
	}
}

// The router's answer that names communities shows each by its number, whole.
func TestShownConfigureErrorNumbersTheCommunities(t *testing.T) {
	ops := []vyosapi.Operation{
		{Op: "set", Path: []string{"service", "snmp", "community", "topsecret", "authorization"}, Value: "ro"},
		{Op: "set", Path: []string{"service", "snmp", "community", "second", "authorization"}, Value: "ro"},
	}
	err := shownConfigureError(&vyosapi.Error{StatusCode: http.StatusBadRequest, Endpoint: "/configure",
		Message: "community topsecret authorization ro: not allowed beside community second on port 443"}, ops, nil)
	const want = "community (sensitive value 2) authorization ro: not allowed beside community (sensitive value 1) on port 443"
	if !strings.HasSuffix(err.Error(), want) {
		t.Errorf("the router's answer is %q, want %q", err, want)
	}
}

// The names of two communities are numbered alike in the commands, one
// number per name.
func TestExplainNumbersTheCommunities(t *testing.T) {
	ops := []vyosapi.Operation{
		{Op: "delete", Path: []string{"service", "snmp", "community", "topsecret"}},
		{Op: "delete", Path: []string{"service", "snmp", "community", "topsecret", "authorization"}},
		{Op: "delete", Path: []string{"service", "snmp", "community", "second"}},
	}
	got := explain(ops, nil)
	if want := []string{
		"delete service snmp community (sensitive value 2)",
		"delete service snmp community (sensitive value 2) authorization",
		"delete service snmp community (sensitive value 1)",
	}; !slices.Equal(got, want) {
		t.Errorf("explain() = %v, want %v", got, want)
	}
	for _, line := range got {
		if strings.Contains(line, "topsecret") || strings.Contains(line, "second") {
			t.Errorf("explain() names a community: %q", line)
		}
	}
}

// A moved resource reads the router on the refresh that follows; nothing of
// the secrets the router holds is written to the state.
func TestMovedStateRefreshHoldsNoSecret(t *testing.T) {
	hash := loginHashOfImported(leakMeNot)
	h := newHarness(t, fmt.Sprintf(`{"service":{"https":{"api":{"keys":{"id":{"provider":{"key":%q}}}}},"snmp":{"location":"dc1"}},"system":{"login":{"user":{"admin":{"authentication":{"encrypted-password":%q}}}}}}`, leakMeNot, hash), nil)
	var req resource.MoveStateRequest
	req.SourceTypeName = movedValue
	req.SourceRawState = &tfprotov6.RawState{JSON: json.RawMessage(`{"key":"service snmp location"}`)}
	var resp resource.MoveStateResponse
	h.res.moveState(h.ctx, req, &resp, string(converge.Declared))
	if resp.Diagnostics.HasError() {
		t.Fatalf("moveState(): %v", resp.Diagnostics)
	}
	read := h.read(resp.TargetState)
	if read.Diagnostics.HasError() {
		t.Fatalf("Read(): %v", read.Diagnostics)
	}
	raw := fmt.Sprintf("%#v", read.State.Raw)
	for _, secret := range []string{leakMeNot, hash} {
		if strings.Contains(raw, secret) {
			t.Errorf("the state after the refresh holds %q:\n%v", secret, read.State.Raw)
		}
	}
	if strings.Contains(fmt.Sprint(read.Diagnostics), leakMeNot) {
		t.Errorf("the refresh says %q: %v", leakMeNot, read.Diagnostics)
	}
}

// An import of the whole configuration holds no value of a secret, in the
// state or in the diagnostics. The name of a community is a secret of its
// own, but a community imported with `service snmp` is one of its tag node's
// values, and is seen in lists: the boundary the documentation names.
func TestImportOfEverythingHoldsNoSecret(t *testing.T) {
	hash := loginHashOfImported(leakMeNot)
	h := newHarness(t, fmt.Sprintf(`{"service":{"https":{"api":{"keys":{"id":{"provider":{"key":%q}}}}},"snmp":{"community":{"topsecret":{"authorization":"ro"}}}},"system":{"login":{"user":{"admin":{"authentication":{"encrypted-password":%q}}}}}}`, leakMeNot, hash), nil)
	imported := h.imported(rootID)
	if imported.Diagnostics.HasError() {
		t.Fatalf("import: %v", imported.Diagnostics)
	}
	raw := fmt.Sprintf("%#v", imported.State.Raw)
	for _, secret := range []string{leakMeNot, hash} {
		if strings.Contains(raw, secret) {
			t.Errorf("the imported state holds %q:\n%v", secret, imported.State.Raw)
		}
	}
	if strings.Contains(fmt.Sprint(imported.Diagnostics), leakMeNot) {
		t.Errorf("the import says %q: %v", leakMeNot, imported.Diagnostics)
	}
	m := modelOf(t, h.ctx, imported.State)
	if f := strSet(m.SecretsWOKeys); !slices.Equal(f, []string{
		"service https api keys id provider key",
		"system login user admin authentication encrypted-password",
	}) {
		t.Errorf("secrets_wo_keys = %v, want the key and the hash", f)
	}
	if l := listMap(m.Lists); !slices.Equal(l["service snmp community"], []string{"topsecret"}) {
		t.Errorf("the communities in lists = %v, want the name as it is: the boundary of an import", l["service snmp community"])
	}
}

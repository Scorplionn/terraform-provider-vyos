// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/Scorplionn/terraform-provider-vyos/internal/converge"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyosapi"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyossecret"
)

const (
	loginPassword = "system login user admin authentication plaintext-password"
	loginHash     = "system login user admin authentication encrypted-password"
)

// After the commit, a secret held as sent or as the router's hash of it is
// held; another value is an error; nothing held may be a lost commit and is
// resent; a value that cannot be told from the secret is unchecked.
func TestSecretsAreCheckedAfterTheCommit(t *testing.T) {
	sent := []vyosapi.Operation{
		{Op: "set", Path: []string{"system", "host-name"}, Value: "r1"},
		{Op: "set", Path: strings.Fields(loginPassword), Value: "s3cret"},
	}
	tests := []struct {
		name     string
		router   string
		want     []vyossecret.State
		again    bool
		wantDiff string
	}{
		{"held, as it was sent and as the hash of it",
			`{"host-name":"r1","login":{"user":{"admin":{"authentication":{"encrypted-password":"%s"}}}}}`,
			[]vyossecret.State{vyossecret.Held, vyossecret.Held}, false, ""},
		{"another value where the first was sent",
			`{"host-name":"changed by hand","login":{"user":{"admin":{"authentication":{"encrypted-password":"%s"}}}}}`,
			[]vyossecret.State{vyossecret.Differs, vyossecret.Held}, false, "system host-name"},
		{"the hash of another password",
			`{"host-name":"r1","login":{"user":{"admin":{"authentication":{"encrypted-password":"%s"}}}}}`,
			[]vyossecret.State{vyossecret.Held, vyossecret.Differs}, false, loginPassword},
		{"nothing of either",
			`{"other":"node"}`,
			[]vyossecret.State{vyossecret.Gone, vyossecret.Gone}, true, ""},
		{"a value of a kind this provider cannot tell from the secret",
			`{"host-name":"r1","login":{"user":{"admin":{"authentication":{"encrypted-password":"not a hash of any kind"}}}}}`,
			[]vyossecret.State{vyossecret.Held, vyossecret.Unchecked}, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hash := loginHashOf("s3cret")
			if tt.wantDiff == loginPassword {
				hash = loginHashOf("another password")
			}
			facts, err := converge.ParseFacts([]string{"system"}, json.RawMessage(strings.ReplaceAll(tt.router, "%s", hash)), nil)
			if err != nil {
				t.Fatalf("ParseFacts() error: %v", err)
			}
			s := newSecrets(sent)
			again, err := s.checked(facts)
			var got []vyossecret.State
			for _, v := range s.held {
				got = append(got, v.State)
			}
			if !slices.Equal(got, tt.want) || again != tt.again {
				t.Errorf("checked() holds %v, again %v, want %v, %v", got, again, tt.want, tt.again)
			}
			var unheld *SecretNotHeldError
			if tt.wantDiff == "" {
				if err != nil {
					t.Fatalf("checked() error: %v", err)
				}
				return
			}
			if !errors.As(err, &unheld) || len(unheld.Verdicts) != 1 || unheld.Verdicts[0].Path != tt.wantDiff {
				t.Fatalf("checked() error = %v, want the secret at %s named as not held", err, tt.wantDiff)
			}
			if summary, detail := writeFailed(err); summary != "The router does not hold a write-only secret it was sent" || !strings.Contains(detail, tt.wantDiff) {
				t.Errorf("writeFailed() = %q, %q, want the path in it", summary, detail)
			}
		})
	}
}

func loginHashOf(password string) string {
	return vyossecret.SHA512Crypt(password, "saltsaltsaltsal", 1000)
}

// A lost commit leaves nothing to read back: the secret is resent until the
// attempts run out, then the error names it and the state keeps nothing.
func TestSecretThatNeverArrivesIsSaidAfterEveryAttempt(t *testing.T) {
	h := newHarness(t, `{"system":{}}`, nil)
	h.fr.DropNext(100)
	resp := h.create(map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "1",
	})
	if !resp.Diagnostics.HasError() {
		t.Fatal("Create() succeeded although the router never came to hold the secret")
	}
	text := fmt.Sprint(resp.Diagnostics)
	for _, want := range []string{"The router does not hold a write-only secret it was sent", "system host-name"} {
		if !strings.Contains(text, want) {
			t.Errorf("the error does not say %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "one-secret") {
		t.Errorf("the error shows the secret:\n%s", text)
	}
	if n := len(h.fr.Commands()); n != maxAttempts-1 {
		t.Errorf("the router got %d commands, want the secret in %d commits", n, maxAttempts-1)
	}
}

// The state keeps digests of what the router holds of sent secrets, checked
// or not; earlier digests stay, but for those sent now or taken away. A
// digest is made of the value and is not the value.
func TestDigestsFollowWhatTheRouterHolds(t *testing.T) {
	const (
		base   = "system login"
		userA  = "user a authentication plaintext-password"
		userB  = "user b authentication plaintext-password"
		userC  = "user c authentication plaintext-password"
		hashA  = "$6$rounds=1000$saltsaltsaltsal$hashA"
		buried = "a value of a kind this provider cannot tell from the secret"
	)
	basePath := []string{"system", "login"}
	sent := &secrets{held: []vyossecret.Verdict{
		{Path: base + " " + userA, State: vyossecret.Held, Shown: hashA},
		{Path: base + " " + userB, State: vyossecret.Unchecked, Shown: buried, Note: "of no known kind"},
		{Path: base + " " + userC, State: vyossecret.Gone},
	}}
	digests := digestsOf(basePath, sent, true)
	if len(digests) != 2 || digests[userA] == "" || digests[userB] == "" {
		t.Errorf("digestsOf() = %v, want one of a and of b, checked or not, and none of c", digests)
	}
	if digests[userA] == hashA || digests[userB] == buried {
		t.Errorf("digestsOf() keeps what the router shows: %v", digests)
	}
	if matches, ok := vyossecret.DigestMatches(hashA, digests[userA]); !ok || !matches {
		t.Errorf("the digest of a is no digest of what the router holds under a")
	}
	if d := digestsOf(basePath, sent, false); len(d) != 0 {
		t.Errorf("digestsOf() of a router that could not be read back = %v, want nothing", d)
	}
	if d := digestsOf(basePath, nil, true); len(d) != 0 {
		t.Errorf("digestsOf() without secrets = %v, want nothing", d)
	}

	// What is carried over: neither what was sent now nor what was dropped.
	now := newSecrets([]vyosapi.Operation{{Op: "set", Path: []string{"system", "login", "user", "b", "authentication", "plaintext-password"}, Value: "x"}})
	old := map[string]string{userA: "kept", userB: "sent now", userC: "dropped", "user d": "dropped too"}
	carriedOver := carried(old, basePath, now, map[string]bool{userC: true, "user d": true})
	if len(carriedOver) != 1 || carriedOver[userA] != "kept" {
		t.Errorf("carried() = %v, want a alone", carriedOver)
	}

	// Drifted: the router holds something else, or nothing, where a digest was kept.
	facts := func(router string) converge.Facts {
		f, err := converge.ParseFacts(basePath, json.RawMessage(router), nil)
		if err != nil {
			t.Fatalf("ParseFacts() error: %v", err)
		}
		return f
	}
	kept := map[string]string{userA: vyossecret.Digest(hashA), userB: vyossecret.Digest(buried)}
	same := facts(`{"user":{"a":{"authentication":{"encrypted-password":"` + hashA + `"}},"b":{"authentication":{"encrypted-password":"` + buried + `"}}}}`)
	if got := drifted(basePath, kept, same); len(got) != 0 {
		t.Errorf("drifted() = %v of a router that holds what it held", got)
	}
	changed := facts(`{"user":{"a":{"authentication":{"encrypted-password":"another"}},"b":{"full-name":"B"}}}`)
	if got := drifted(basePath, kept, changed); !slices.Equal(got, []string{userA, userB}) {
		t.Errorf("drifted() = %v, want a, changed, and b, gone", got)
	}
	if got := drifted(basePath, map[string]string{}, same); len(got) != 0 {
		t.Errorf("drifted() without digests = %v: a state from before digests are kept must go on", got)
	}
}

// An unchecked secret is reported to the user, with the reason.
func TestUncheckedSecretIsSaid(t *testing.T) {
	base := []string{"system", "login"}
	sent := &secrets{held: []vyossecret.Verdict{
		{Path: "system login user a authentication plaintext-password", State: vyossecret.Held, Shown: "a hash"},
		{Path: "system login user b authentication plaintext-password", State: vyossecret.Unchecked, Note: "of no known kind"},
	}}
	var diags diag.Diagnostics
	(&configTreeResource{}).unchecked(context.Background(), base, sent, &diags)
	if w := diags.Warnings(); len(w) != 1 || w[0].Summary() != "A write-only secret is not checked against the router" ||
		!strings.Contains(w[0].Detail(), "user b authentication plaintext-password") || !strings.Contains(w[0].Detail(), "of no known kind") {
		t.Errorf("unchecked() warns %v, want b named with why", w)
	}
	// Of secrets that are all checked, and without any, nothing is said.
	diags = nil
	(&configTreeResource{}).unchecked(context.Background(), base, &secrets{held: sent.held[:1]}, &diags)
	(&configTreeResource{}).unchecked(context.Background(), base, nil, &diags)
	if diags.HasError() || len(diags.Warnings()) != 0 {
		t.Errorf("unchecked() says %v, want nothing", diags)
	}
}

// A plan tells of a write-only secret changed on the router with a warning,
// and the update sets it back; a plan that changes secrets_wo_version sends
// everything, as it always did. Create and destroy are skipped; a state
// without digests sends its secret once; an unreadable router is warned of,
// not passed over in silence.
func TestPlanTellsOfASecretChangedOnTheRouter(t *testing.T) {
	args := map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "1",
	}
	h := newHarness(t, `{"system":{}}`, nil)
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	said := func(resp *resource.ModifyPlanResponse) string { return fmt.Sprint(resp.Diagnostics) }
	if plan := h.modifyPlan(args, created.State); said(plan) != "[]" {
		t.Errorf("the plan over a router that holds the secret says %s, want nothing", said(plan))
	}
	// Creating: the secrets are sent, and checked when they are.
	if plan := h.modifyPlan(args, h.nullState()); plan.Diagnostics.HasError() {
		t.Errorf("the plan of a resource being created says %s", said(plan))
	}
	// Destroying: nothing is written.
	destroyed := &resource.ModifyPlanResponse{}
	h.res.ModifyPlan(context.Background(), resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: h.sch, Raw: h.configValue(args)},
		State:  created.State,
		Plan:   tfsdk.Plan{Schema: h.sch, Raw: tftypes.NewValue(h.sch.Type().TerraformType(h.ctx), nil)},
	}, destroyed)
	if said(destroyed) != "[]" {
		t.Errorf("the plan of a resource being destroyed says %s, want nothing", said(destroyed))
	}

	// Changed on the router: the plan warns, naming the node, and the update
	// sets the secret back; the next plan is the state again.
	away := []vyosapi.Operation{{Op: "delete", Path: []string{"system", "host-name"}}}
	if err := h.fr.Change(away); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	changed := h.modifyPlan(args, created.State)
	if w := changed.Diagnostics.Warnings(); changed.Diagnostics.HasError() || len(w) != 1 ||
		w[0].Summary() != `Write-only secrets under "system" were changed on the router and will be set again: host-name` {
		t.Fatalf("the plan of a changed secret says %s, want one warning naming the node", said(changed))
	}
	if strings.Contains(fmt.Sprintf("%#v", changed.Plan.Raw), "one-secret") {
		t.Error("the write-only secret is in the plan")
	}
	upd := h.update(args, created.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("the update that sets the secret back fails: %v", upd.Diagnostics)
	}
	if got := h.fr.show("system"); got != `{"host-name":"one-secret"}` {
		t.Errorf("the router has %s, want the value from secrets_wo", got)
	}
	read := h.read(upd.State)
	if plan := h.modifyPlan(args, read.State); plan.Diagnostics.HasError() || !plan.Plan.Raw.Equal(read.State.Raw) {
		t.Errorf("the plan after the secret was set back is not the state: %v", plan.Diagnostics)
	}

	// A new version sends everything, as it always did: its plan goes through.
	again := map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "2",
	}
	if err := h.fr.Change(away); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	if plan := h.modifyPlan(again, upd.State); plan.Diagnostics.HasError() {
		t.Errorf("the plan that sends the secret again says %s, want to go through", said(plan))
	}
	upd = h.update(again, upd.State)
	if upd.Diagnostics.HasError() {
		t.Errorf("the update that sends the secret again fails: %v", upd.Diagnostics)
	}

	// A state from before digests are kept sends the secret once, and the
	// plan after it is the state again.
	if err := h.fr.Change(away); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	var held map[string]tftypes.Value
	if err := upd.State.Raw.As(&held); err != nil {
		t.Fatalf("the state: %v", err)
	}
	// A copy: As gives the state's own values.
	without := make(map[string]tftypes.Value, len(held))
	for k, v := range held {
		without[k] = v
	}
	without[attrWODigests] = tftypes.NewValue(h.sch.Type().TerraformType(h.ctx).(tftypes.Object).AttributeTypes[attrWODigests], nil)
	old := tfsdk.State{Schema: h.sch, Raw: tftypes.NewValue(h.sch.Type().TerraformType(h.ctx), without)}
	if plan := h.modifyPlan(again, old); plan.Diagnostics.HasError() {
		t.Errorf("the plan over a state that keeps no digest says %s, want to send the secret once", said(plan))
	}
	upd = h.update(again, old)
	if upd.Diagnostics.HasError() {
		t.Fatalf("the update over a state that keeps no digest fails: %v", upd.Diagnostics)
	}
	read = h.read(upd.State)
	if plan := h.modifyPlan(again, read.State); plan.Diagnostics.HasError() || !plan.Plan.Raw.Equal(read.State.Raw) {
		t.Errorf("the plan over a state that kept no digest, after the secret was sent, is not the state: %v", plan.Diagnostics)
	}

	// A silent router is warned of; the update rechecks before it writes.
	// A restarting router is waited out by the read itself.
	h.fr.srv.Close()
	plan := h.modifyPlan(again, upd.State)
	if w := plan.Diagnostics.Warnings(); plan.Diagnostics.HasError() || len(w) != 1 || w[0].Summary() != "A write-only secret cannot be checked against the router" {
		t.Errorf("the plan over a router that cannot be read says %s, want one warning", said(plan))
	}
}

// A key added to secrets_wo is sent without a new secrets_wo_version, and is
// not warned of: secrets_wo_keys shows it. The node was not on the router.
func TestPlanSendsANewKeyWithoutANewVersion(t *testing.T) {
	h := newHarness(t, `{"system":{}}`, nil)
	args := map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "1",
	}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	added := map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]string{"host-name": "one-secret", "proxy password": "other-secret"},
		attrWOVersion: "1",
	}
	plan := h.modifyPlan(added, created.State)
	if plan.Diagnostics.HasError() || len(plan.Diagnostics.Warnings()) != 0 {
		t.Fatalf("the plan of a new key says %v, want nothing: secrets_wo_keys shows it", plan.Diagnostics)
	}
	m := plannedOf(t, h.ctx, plan.Plan)
	if f := strSet(m.SecretsWOKeys); !slices.Equal(f, []string{"host-name", "proxy password"}) {
		t.Errorf("the paths of the write-only secrets = %v in the plan, want the new one among them", f)
	}
	if !m.SecretsWODigests.IsUnknown() {
		t.Errorf("the digests of the write-only secrets = %s in the plan, want them unknown", m.SecretsWODigests)
	}
	before := len(h.fr.Commands())
	upd := h.update(added, created.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"set system proxy password other-secret"}) {
		t.Errorf("the router got %v, want the new secret alone", sent)
	}
	requirePlanned(t, plan.Plan, upd.State)
	if strings.Contains(fmt.Sprintf("%#v", upd.State.Raw), "other-secret") {
		t.Error("the new write-only secret is in the state")
	}
	read := h.read(upd.State)
	if plan := h.modifyPlan(added, read.State); plan.Diagnostics.HasError() || !plan.Plan.Raw.Equal(read.State.Raw) {
		t.Errorf("the plan after the new secret was sent is not the state: %v", plan.Diagnostics)
	}
}

// The eternal plan: a key whose node the router already has. The refresh held
// the node as foreign, and the plan promised to remove it; with the key in
// secrets_wo the node is the resource's, the apply sets the value instead of
// removing it, and the next plan is the state again.
func TestPlanSendsANewKeyWhoseNodeIsThere(t *testing.T) {
	h := newHarness(t, `{"system":{}}`, nil)
	args := map[string]any{
		"path":        "system",
		"mode":        "subtree",
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "1",
	}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	if err := h.fr.Change([]vyosapi.Operation{{Op: "set", Path: []string{"system", "proxy", "port"}, Value: "8"}}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	read := h.read(created.State)
	if f := strSet(modelOf(t, h.ctx, read.State).Foreign); !slices.Equal(f, []string{"proxy"}) {
		t.Fatalf("foreign = %v after the refresh, want proxy alone: a node is named with what is under it", f)
	}
	added := map[string]any{
		"path":        "system",
		"mode":        "subtree",
		"secrets_wo":  map[string]string{"host-name": "one-secret", "proxy port": "3128"},
		attrWOVersion: "1",
	}
	plan := h.modifyPlan(added, read.State)
	if plan.Diagnostics.HasError() || len(plan.Diagnostics.Warnings()) != 0 {
		t.Fatalf("the plan of a new key says %v, want nothing: secrets_wo_keys shows it", plan.Diagnostics)
	}
	m := plannedOf(t, h.ctx, plan.Plan)
	if f := strSet(m.Foreign); len(f) != 0 {
		t.Errorf("the plan keeps %v as foreign, want the node the secret is set at kept", f)
	}
	before := len(h.fr.Commands())
	upd := h.update(added, read.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"set system proxy port 3128"}) {
		t.Errorf("the router got %v, want the node set, not removed", sent)
	}
	requirePlanned(t, plan.Plan, upd.State)
	if got := h.fr.show("system"); got != `{"host-name":"one-secret","proxy":{"port":"3128"}}` {
		t.Errorf("the router has %s, want the node kept with the value from secrets_wo", got)
	}
	read = h.read(upd.State)
	if plan := h.modifyPlan(added, read.State); plan.Diagnostics.HasError() || !plan.Plan.Raw.Equal(read.State.Raw) {
		t.Errorf("the plan after the secret was sent is not the state: %v", plan.Diagnostics)
	}
}

// A value that changed where it comes from is sent without a new
// secrets_wo_version, and the plan warns of it, naming the node. The values
// are in no plan and in no state.
func TestPlanSendsANewValueWithoutANewVersion(t *testing.T) {
	h := newHarness(t, `{"system":{}}`, nil)
	args := map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "1",
	}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	newValue := map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]string{"host-name": "fresh-from-vault"},
		attrWOVersion: "1",
	}
	plan := h.modifyPlan(newValue, created.State)
	const summary = `Write-only secrets under "system" will be set anew: host-name`
	if w := plan.Diagnostics.Warnings(); plan.Diagnostics.HasError() || len(w) != 1 || w[0].Summary() != summary {
		t.Fatalf("the plan of a new value says %s, want one warning %q", fmt.Sprint(plan.Diagnostics), summary)
	}
	m := plannedOf(t, h.ctx, plan.Plan)
	if !m.SecretsWODigests.IsUnknown() {
		t.Errorf("the digests of the write-only secrets = %s in the plan, want them unknown", m.SecretsWODigests)
	}
	for _, raw := range []fmt.Stringer{plan.Plan.Raw, created.State.Raw} {
		if strings.Contains(fmt.Sprintf("%#v", raw), "fresh-from-vault") {
			t.Error("the new value of the write-only secret is in the plan or in the state")
		}
	}
	before := len(h.fr.Commands())
	upd := h.update(newValue, created.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"set system host-name fresh-from-vault"}) {
		t.Errorf("the router got %v, want the new value alone", sent)
	}
	requirePlanned(t, plan.Plan, upd.State)
	read := h.read(upd.State)
	if plan := h.modifyPlan(newValue, read.State); plan.Diagnostics.HasError() || !plan.Plan.Raw.Equal(read.State.Raw) {
		t.Errorf("the plan after the value was sent is not the state: %v", plan.Diagnostics)
	}
}

// A key taken out of secrets_wo is a change of its own: the plan shows it in
// secrets_wo_keys, and the apply takes the node away, with the digest. The
// secrets that stay are not sent again.
func TestPlanTakesAKeyOutOfSecretsWO(t *testing.T) {
	h := newHarness(t, `{"system":{}}`, nil)
	args := map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]string{"host-name": "one-secret", "proxy password": "other-secret"},
		attrWOVersion: "1",
	}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	took := map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "1",
	}
	plan := h.modifyPlan(took, created.State)
	if plan.Diagnostics.HasError() || len(plan.Diagnostics.Warnings()) != 0 {
		t.Fatalf("the plan of a taken-out key says %v, want nothing: secrets_wo_keys shows it", plan.Diagnostics)
	}
	m := plannedOf(t, h.ctx, plan.Plan)
	if f := strSet(m.SecretsWOKeys); !slices.Equal(f, []string{"host-name"}) {
		t.Errorf("the paths of the write-only secrets = %v in the plan, want the taken-out one gone", f)
	}
	before := len(h.fr.Commands())
	upd := h.update(took, created.State)
	if upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if sent := h.fr.Commands()[before:]; !slices.Equal(sent, []string{"delete system proxy password"}) {
		t.Errorf("the router got %v, want the taken-out node taken alone", sent)
	}
	requirePlanned(t, plan.Plan, upd.State)
	held := modelOf(t, h.ctx, upd.State)
	if d := strMap(held.SecretsWODigests); len(d) != 1 || d["host-name"] == "" {
		t.Errorf("the digests of the write-only secrets = %v, want the taken-out one gone", d)
	}
	if got := h.fr.show("system"); got != `{"host-name":"one-secret"}` {
		t.Errorf("the router has %s, want the taken-out node gone", got)
	}
	read := h.read(upd.State)
	if plan := h.modifyPlan(took, read.State); plan.Diagnostics.HasError() || !plan.Plan.Raw.Equal(read.State.Raw) {
		t.Errorf("the plan after the node was taken is not the state: %v", plan.Diagnostics)
	}
}

// A secret the router holds in a form this provider cannot check is left
// alone while the digest says the router holds what it held: a new
// secrets_wo_version is what sends it again.
func TestPlanKeepsAnUncheckedSecretThatMatched(t *testing.T) {
	const (
		passwordNode = "login user admin authentication plaintext-password"
		passwordInto = "login user admin authentication encrypted-password"
		buried       = "a value of a kind this provider cannot tell from the secret"
	)
	h := newHarness(t, `{"system":{}}`, nil)
	args := map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]string{passwordNode: "one-secret"},
		attrWOVersion: "1",
	}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	if err := h.fr.Change([]vyosapi.Operation{
		{Op: "delete", Path: []string{"system", "login", "user", "admin", "authentication", "plaintext-password"}},
		{Op: "set", Path: []string{"system", "login", "user", "admin", "authentication", "encrypted-password"}, Value: buried},
	}); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	// The digest, made by hand for the test: of what the router holds now.
	var held map[string]tftypes.Value
	if err := created.State.Raw.As(&held); err != nil {
		t.Fatalf("the state: %v", err)
	}
	without := make(map[string]tftypes.Value, len(held))
	for k, v := range held {
		without[k] = v
	}
	digests := h.sch.Type().TerraformType(h.ctx).(tftypes.Object).AttributeTypes[attrWODigests].(tftypes.Map)
	without[attrWODigests] = tftypes.NewValue(digests, map[string]tftypes.Value{
		passwordNode: tftypes.NewValue(tftypes.String, vyossecret.Digest(buried)),
	})
	state := tfsdk.State{Schema: h.sch, Raw: tftypes.NewValue(h.sch.Type().TerraformType(h.ctx), without)}

	plan := h.modifyPlan(args, state)
	if plan.Diagnostics.HasError() || len(plan.Diagnostics.Warnings()) != 0 || !plan.Plan.Raw.Equal(state.Raw) {
		t.Fatalf("the plan over an unchecked secret that matched says %v, want the state", fmt.Sprint(plan.Diagnostics))
	}
	before := len(h.fr.Commands())
	if upd := h.update(args, state); upd.Diagnostics.HasError() {
		t.Fatalf("Update(): %v", upd.Diagnostics)
	}
	if sent := h.fr.Commands()[before:]; len(sent) != 0 {
		t.Errorf("the router got %v, want nothing: a new secrets_wo_version is what sends it", sent)
	}
}

// A value that is not known yet has nothing to be compared with: a new key is
// known by its name alone, a recorded one is checked by its digests as they
// were, and a whole map of secrets_wo that is not known yet leaves the plan
// the state, with a silent router warned of.
func TestPlanWaitsWithUnknownSecretValues(t *testing.T) {
	h := newHarness(t, `{"system":{}}`, nil)
	args := map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "1",
	}
	created := h.create(args)
	if created.Diagnostics.HasError() {
		t.Fatalf("Create(): %v", created.Diagnostics)
	}
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	mixed := map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]any{"host-name": "one-secret", "proxy password": unknown},
		attrWOVersion: "1",
	}
	plan := h.modifyPlan(mixed, created.State)
	if plan.Diagnostics.HasError() || len(plan.Diagnostics.Warnings()) != 0 {
		t.Fatalf("the plan with an unknown value says %v, want nothing", plan.Diagnostics)
	}
	m := plannedOf(t, h.ctx, plan.Plan)
	if f := strSet(m.SecretsWOKeys); !slices.Equal(f, []string{"host-name", "proxy password"}) {
		t.Errorf("the paths of the write-only secrets = %v in the plan, want the new one among them", f)
	}
	if !m.SecretsWODigests.IsUnknown() {
		t.Errorf("the digests of the write-only secrets = %s in the plan, want them unknown", m.SecretsWODigests)
	}

	// The whole map of secrets_wo is not known yet: the plan is the state.
	woType := h.sch.Type().TerraformType(h.ctx).(tftypes.Object).AttributeTypes["secrets_wo"]
	wholeUnknown := map[string]any{
		"path":        "system",
		"secrets_wo":  tftypes.NewValue(woType, tftypes.UnknownValue),
		attrWOVersion: "1",
	}
	plan = h.modifyPlan(wholeUnknown, created.State)
	if plan.Diagnostics.HasError() || len(plan.Diagnostics.Warnings()) != 0 || !plan.Plan.Raw.Equal(created.State.Raw) {
		t.Fatalf("the plan with the whole map unknown says %v, want the state", fmt.Sprint(plan.Diagnostics))
	}

	// A router that cannot be read is warned of, not passed over in silence.
	h.fr.srv.Close()
	plan = h.modifyPlan(wholeUnknown, created.State)
	if w := plan.Diagnostics.Warnings(); plan.Diagnostics.HasError() || len(w) != 1 ||
		w[0].Summary() != "A write-only secret cannot be checked against the router" {
		t.Errorf("the plan over a router that cannot be read says %s, want one warning", fmt.Sprint(plan.Diagnostics))
	}
}

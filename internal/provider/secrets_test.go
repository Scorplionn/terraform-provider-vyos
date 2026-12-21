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

// Of every write-only secret sent, what the router holds is asked of what
// it shows after the commit. One it holds as it was sent, or as the hash
// it makes of it, is held. One it holds another value of is an error, for
// sending it again would come to the same. One of which it holds nothing
// may be one whose commit was lost, and is to be sent again. One of which
// it holds a value that cannot be told from the secret is neither.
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

// A commit that never comes leaves nothing to be read back. The secret is
// sent again with what is left, until the attempts are over; then the
// error says of which secret the router holds nothing, and the state
// keeps nothing of it.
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

// The state keeps a digest of what the router holds of each secret sent,
// checked or not, and of none of which it holds nothing. What was kept of
// earlier secrets stays, but for those sent now and those taken away. A
// digest is made of the value, and is not the value.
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

	// What is drifted: a node under which the router holds something else
	// than it held when the digest was made, or nothing.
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

// Of a secret what the router holds of which cannot be told, the user is
// told as well, with why.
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

// A plan is told of a write-only secret changed on the router, and fails.
// The plan that changes secrets_wo_version goes through, for it sends the
// secrets again. A resource being created or destroyed is not asked, nor
// one whose state keeps no digest, as one from before digests are kept;
// and a router that cannot be read is said, not passed over in silence.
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

	// Changed on the router: the plan fails, and names the node.
	away := []vyosapi.Operation{{Op: "delete", Path: []string{"system", "host-name"}}}
	if err := h.fr.Change(away); err != nil {
		t.Fatalf("Change() error: %v", err)
	}
	changedOnRouter(t, h.modifyPlan(args, created.State).Diagnostics, "host-name")

	// A new version is the way out: the plan for it goes through, and the
	// update after it sends the secret again.
	again := map[string]any{
		"path":        "system",
		"secrets_wo":  map[string]string{"host-name": "one-secret"},
		attrWOVersion: "2",
	}
	if plan := h.modifyPlan(again, created.State); said(plan) != "[]" {
		t.Errorf("the plan that sends the secret again says %s, want to go through", said(plan))
	}
	upd := h.update(again, created.State)
	if upd.Diagnostics.HasError() {
		t.Errorf("the update that sends the secret again fails: %v", upd.Diagnostics)
	}

	// A state from before digests are kept goes on as before.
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
	if plan := h.modifyPlan(again, old); said(plan) != "[]" {
		t.Errorf("the plan over a state that keeps no digest says %s, want to go on as before", said(plan))
	}

	// A router that answers nothing: said as a warning, for the update
	// checks again before it writes. A router that is restarting is waited
	// out instead: a read waits while the API restarts, and only a router
	// that answers nothing at all is passed over here.
	h.fr.srv.Close()
	plan := h.modifyPlan(again, upd.State)
	if w := plan.Diagnostics.Warnings(); plan.Diagnostics.HasError() || len(w) != 1 || w[0].Summary() != "A write-only secret cannot be checked against the router" {
		t.Errorf("the plan over a router that cannot be read says %s, want one warning", said(plan))
	}
}

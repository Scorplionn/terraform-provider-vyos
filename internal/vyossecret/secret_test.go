// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package vyossecret

import (
	"strings"
	"testing"
)

// leaves is what a router shows: the leaf nodes it has, by path.
type leaves map[string]string

func (l leaves) at(path string) (string, bool) {
	v, ok := l[path]
	return v, ok
}

// shows reports whether v is the value of a node the router has.
func (l leaves) shows(v string) bool {
	for _, shown := range l {
		if shown == v {
			return true
		}
	}
	return false
}

const (
	loginPassword = "system login user admin authentication plaintext-password"
	loginHash     = "system login user admin authentication encrypted-password"
	snmpEngine    = "service snmp v3 engineid"
	snmpAuth      = "service snmp v3 user monitor auth plaintext-password"
	snmpAuthKey   = "service snmp v3 user monitor auth encrypted-password"
	snmpPriv      = "service snmp v3 user monitor privacy plaintext-password"
	snmpPrivKey   = "service snmp v3 user monitor privacy encrypted-password"
	snmpAuthType  = "service snmp v3 user monitor auth type"
	// psk is a secret a router keeps as it was sent: an IPsec pre-shared key.
	psk = "vpn ipsec ikev2-l2tp ike-group evi authentication local-id evi pre-shared-key"
)

const engine = "000000000000000000000002"

// What a router makes of a login user's password, in the rounds the fake
// router hashes with, and what it makes of an SNMPv3 user's passphrase.
func loginHashOf(password string) string { return SHA512Crypt(password, "saltsaltsaltsal", 1000) }
func snmpKeysOf(passphrase string, sha bool) (auth, priv string) {
	auth, _ = SNMPv3Key(passphrase, engine, sha)
	priv, _ = SNMPv3Key(passphrase, engine, sha)
	return auth, priv
}

// Hold answers of a secret the router keeps as it was sent, and of one
// its commit hashes: that it is held, that another value is, that nothing
// is, and that what is there cannot be told.
func TestHoldTellsWhatTheRouterHolds(t *testing.T) {
	snmpKey, snmpPrivK := snmpKeysOf("maplesyrup", false)
	otherKey, _ := snmpKeysOf("another syrup", false)
	shaKey, _ := snmpKeysOf("maplesyrup", true)

	tests := []struct {
		name     string
		path     string
		secret   string
		router   leaves
		want     State
		wantNote bool
	}{
		{"a pre-shared key the router keeps as it was sent", psk, "s3cret", leaves{psk: "s3cret"}, Held, false},
		{"a pre-shared key the router keeps, but another one", psk, "s3cret", leaves{psk: "changed by hand"}, Differs, false},
		{"a pre-shared key the router does not have", psk, "s3cret", leaves{}, Gone, false},
		{"a password the router hashed", loginPassword, "s3cret", leaves{loginHash: loginHashOf("s3cret")}, Held, false},
		{"a password the router hashed, of another password", loginPassword, "s3cret", leaves{loginHash: loginHashOf("changed by hand")}, Differs, false},
		{"a password of which nothing is left", loginPassword, "s3cret", leaves{}, Gone, false},
		{"a hash of a kind the router makes of no password", loginPassword, "s3cret", leaves{loginHash: "$2b$12$KIXQxJ9v8eW8mZqL5nO6Vu"}, Unchecked, true},
		{"an SNMPv3 passphrase, with MD5", snmpAuth, "maplesyrup", leaves{snmpAuthKey: snmpKey, snmpEngine: engine}, Held, false},
		{"an SNMPv3 passphrase, with SHA for a user whose auth type is sha", snmpAuth, "maplesyrup", leaves{snmpAuthKey: shaKey, snmpAuthType: "sha", snmpEngine: engine}, Held, false},
		{"an SNMPv3 privacy passphrase, of the same user", snmpPriv, "maplesyrup", leaves{snmpPrivKey: snmpPrivK, snmpEngine: engine}, Held, false},
		{"an SNMPv3 passphrase the router made another key of", snmpAuth, "maplesyrup", leaves{snmpAuthKey: otherKey, snmpEngine: engine}, Differs, false},
		{"an SNMPv3 passphrase with no engine identifier to check against", snmpAuth, "maplesyrup", leaves{snmpAuthKey: snmpKey}, Unchecked, true},
		{"a value the router rewrites where this provider can check nothing", "foo bar plaintext-password", "s3cret", leaves{"foo bar encrypted-password": "whatever"}, Unchecked, true},
	}
	for _, tt := range tests {
		got := Hold(tt.path, tt.secret, tt.router.at)
		if got.Path != tt.path || got.State != tt.want || (got.Note != "") != tt.wantNote {
			t.Errorf("%s: Hold() = %+v, want %v (note %v)", tt.name, got, tt.want, tt.wantNote)
		}
		switch tt.want {
		case Gone:
			if got.Shown != "" {
				t.Errorf("%s: Hold() shows %q of what is gone", tt.name, got.Shown)
			}
		default:
			if !tt.router.shows(got.Shown) {
				t.Errorf("%s: Hold() shows %q, which is not on the router", tt.name, got.Shown)
			}
		}
	}
}

// Of a hash the router made with more rounds than the provider goes
// through, nothing is said: it is not gone into.
func TestHoldDoesNotGoIntoAHashesEndlessRounds(t *testing.T) {
	hash := strings.Replace(loginHashOf("s3cret"), "rounds=1000", "rounds=99999999", 1)
	got := Hold(loginPassword, "s3cret", leaves{loginHash: hash}.at)
	if got.State != Unchecked || got.Note == "" {
		t.Errorf("Hold() = %+v of a hash of endless rounds, want it left unchecked", got)
	}
}

// A plan has no secret to ask of: it asks what the router shows, which
// is the node Hold names, and nothing where the secret is gone.
func TestShowsIsWhatHoldShows(t *testing.T) {
	for _, tt := range []struct {
		path   string
		router leaves
		want   string
	}{
		{psk, leaves{psk: "s3cret"}, "s3cret"},
		{loginPassword, leaves{loginHash: loginHashOf("s3cret")}, loginHashOf("s3cret")},
		{snmpAuth, leaves{snmpAuthKey: "a key"}, "a key"},
		{psk, leaves{}, ""},
		{loginPassword, leaves{}, ""},
	} {
		shown, ok := Shows(tt.path, tt.router.at)
		if shown != tt.want || ok != (tt.want != "") {
			t.Errorf("Shows(%q) = %q, %v, want %q", tt.path, shown, ok, tt.want)
		}
	}
}

// A leaf the router keeps as it was sent is not rewritten, and the node
// above a rewritten leaf is not either: both are told apart by name.
func TestBesideIsKnownByTheLeafsName(t *testing.T) {
	if instead, known := Beside("plaintext-password"); !known || instead != "encrypted-password" {
		t.Errorf("Beside(plaintext-password) = %q, %v, want encrypted-password", instead, known)
	}
	for _, name := range []string{"pre-shared-key", "key", "encrypted-password", "plaintext-password "} {
		if _, known := Beside(name); known {
			t.Errorf("Beside(%q) is known, want the router to keep such a value as it was sent", name)
		}
	}
}

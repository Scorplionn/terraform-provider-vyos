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

// What the fake router makes of a login password and an SNMPv3 passphrase.
func loginHashOf(password string) string { return SHA512Crypt(password, "saltsaltsaltsal", 1000) }
func snmpKeysOf(passphrase string, sha bool) (auth, priv string) {
	auth, _ = SNMPv3Key(passphrase, engine, sha)
	priv, _ = SNMPv3Key(passphrase, engine, sha)
	return auth, priv
}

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

// A hash made with more rounds than the cap is left Unchecked.
func TestHoldDoesNotGoIntoAHashesEndlessRounds(t *testing.T) {
	hash := strings.Replace(loginHashOf("s3cret"), "rounds=1000", "rounds=99999999", 1)
	got := Hold(loginPassword, "s3cret", leaves{loginHash: hash}.at)
	if got.State != Unchecked || got.Note == "" {
		t.Errorf("Hold() = %+v of a hash of endless rounds, want it left unchecked", got)
	}
}

// A plan has no secret; Shows must agree with what Hold shows.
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

// Due says what is sent again: a secret never recorded, one the router holds
// something else of, and one it holds something else than the state recorded.
// What the router holds as it did, checked or not, stays; a secret the router
// came to hold after it was sent again is not sent once more.
func TestDueSendsWhatTheRouterDoesNotHold(t *testing.T) {
	snmpKey, _ := snmpKeysOf("maplesyrup", false)
	newsyrupKey, _ := snmpKeysOf("newsyrup", false)
	otherKey, _ := snmpKeysOf("another syrup", false)

	tests := []struct {
		name   string
		path   string
		secret string
		router leaves
		digest string
		want   bool
	}{
		{"the router holds what was recorded, as it was sent", psk, "s3cret", leaves{psk: "s3cret"}, Digest("s3cret"), false},
		{"never recorded, whatever the router holds", psk, "s3cret", leaves{psk: "s3cret"}, "", true},
		{"never recorded, and the router holds nothing", psk, "s3cret", leaves{}, "", true},
		{"the value changed where it comes from", psk, "fresh", leaves{psk: "s3cret"}, Digest("s3cret"), true},
		{"changed on the router", psk, "s3cret", leaves{psk: "by hand"}, Digest("s3cret"), true},
		{"gone from the router", psk, "s3cret", leaves{}, Digest("s3cret"), true},
		{"sent and recorded again", psk, "fresh", leaves{psk: "fresh"}, Digest("fresh"), false},
		{"a digest of a kind this provider did not make", psk, "s3cret", leaves{psk: "s3cret"}, "not-a-digest", true},
		{"a password the router still holds the hash of", loginPassword, "s3cret", leaves{loginHash: loginHashOf("s3cret")}, Digest(loginHashOf("s3cret")), false},
		{"a password whose value changed where it comes from", loginPassword, "fresh", leaves{loginHash: loginHashOf("s3cret")}, Digest(loginHashOf("s3cret")), true},
		{"a password changed on the router", loginPassword, "s3cret", leaves{loginHash: loginHashOf("by hand")}, Digest(loginHashOf("s3cret")), true},
		{"a password gone from the router", loginPassword, "s3cret", leaves{}, Digest(loginHashOf("s3cret")), true},
		{"a password of a kind the router is not checked of, holding what it held", loginPassword, "s3cret", leaves{loginHash: "$2b$12$KIXQxJ9v8eW8mZqL5nO6Vu"}, Digest("$2b$12$KIXQxJ9v8eW8mZqL5nO6Vu"), false},
		{"a password of a kind the router is not checked of, holding another value", loginPassword, "s3cret", leaves{loginHash: "$2b$12$KIXQxJ9v8eW8mZqL5nO6Vu"}, Digest("another"), true},
		{"an SNMPv3 key the router still makes of the passphrase", snmpAuth, "maplesyrup", leaves{snmpAuthKey: snmpKey, snmpEngine: engine}, Digest(snmpKey), false},
		{"an SNMPv3 passphrase whose value changed where it comes from", snmpAuth, "newsyrup", leaves{snmpAuthKey: snmpKey, snmpEngine: engine}, Digest(snmpKey), true},
		{"an SNMPv3 key changed on the router", snmpAuth, "maplesyrup", leaves{snmpAuthKey: otherKey, snmpEngine: engine}, Digest(snmpKey), true},
		{"an SNMPv3 passphrase of a kind not checked, holding what it held", snmpAuth, "maplesyrup", leaves{snmpAuthKey: snmpKey}, Digest(snmpKey), false},
		{"an SNMPv3 passphrase of a kind not checked, the digest of another value", snmpAuth, "maplesyrup", leaves{snmpAuthKey: snmpKey}, Digest(newsyrupKey), true},
	}
	for _, tt := range tests {
		if got := Due(Hold(tt.path, tt.secret, tt.router.at), tt.digest); got != tt.want {
			t.Errorf("%s: Due() = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// Beside is keyed by the leaf's name alone.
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

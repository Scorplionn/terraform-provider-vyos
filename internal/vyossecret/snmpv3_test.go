// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package vyossecret

import (
	"strings"
	"testing"
)

// The keys are the router's own: made with the snmpv3_hashgen of a VyOS
// 1.5.1, which is what its commit script calls for a user's passphrase.
func TestSNMPv3KeyIsWhatTheRouterMakes(t *testing.T) {
	tests := []struct {
		passphrase, engineid, md5, sha1 string
	}{
		{"maplesyrup", "000000000000000000000002", "526f5eed9fcce26f8964c2930787d82b", "6695febc9288e36282235fc7151f128497b38f3f"},
		{"p@ssw0rd", "80001f8880e7b00001a2b3c4d5e6", "afc7c14fc793f5cee7f32d6d6155b6f5", "bd3016c504000ed7f14853b622f362b1cb42dee3"},
		// Longer than a megabyte is not: the repetition is cut in the middle of the passphrase.
		{strings.Repeat("a", 70), "0123456789abcdef0123456789abcdef", "ce084e990d32a3c30de098770bf2cf94", "c73b92ffa1226fd66c39a52dd60a7e5044503609"},
		{"This is a long passphrase just for the vector", "ff", "0b4cfbe16512c227536297648eaabd4f", "2b6f3666958cdae1af019e8e746b958b39f70e16"},
		{strings.Repeat("x", 64), "00", "e50b9e23b700dbe7cdc401468d530aca", "623b9b8d3c8b01b7986cee2086d5dd966f43bdb7"},
		{"x", strings.Repeat("0", 40), "b2d8ecb8cde1e23076627931e362f9f8", "b9af5af2e88bcc3a393f05e70e97aa62d22be2eb"},
		// A character beyond ASCII: the router repeats the passphrase by
		// characters and cuts it there, so the key is not what a
		// repetition by bytes would make.
		{"пароль", "ff", "c8dd5e65b3d3c6bf0fbf3e369c68271f", "46c91ed32eb145bf334ccc54c451511b9c3b2da5"},
		{"päl", "0102", "8f31eebe0d7cf46956e1b431f85c007b", "44209b883e279850719a4065600a675567b45e67"},
	}
	for _, tt := range tests {
		for sha, want := range map[bool]string{false: tt.md5, true: tt.sha1} {
			key, ok := SNMPv3Key(tt.passphrase, tt.engineid, sha)
			if !ok || key != want {
				t.Errorf("SNMPv3Key(%q, %q, sha %v) = %q, %v, want the router's %q", tt.passphrase, tt.engineid, sha, key, ok, want)
			}
		}
	}
}

// What the router's script fails on, no key is made of either.
func TestSNMPv3KeySaysWhatItCannotMake(t *testing.T) {
	for _, tt := range []struct{ passphrase, engineid string }{
		{"", "ff"},
		{"x", ""},
		{"x", "zz"},
		{"x", "0"},
		{"x", "0xff"},
	} {
		if key, ok := SNMPv3Key(tt.passphrase, tt.engineid, false); ok {
			t.Errorf("SNMPv3Key(%q, %q) made %q, which the router makes nothing of", tt.passphrase, tt.engineid, key)
		}
	}
}

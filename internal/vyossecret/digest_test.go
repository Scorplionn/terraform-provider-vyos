// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package vyossecret

import (
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The sums are PBKDF2-HMAC-SHA256 as Python's hashlib makes it; the first
// three are those of RFC 7914, section 11.
func TestDigestIsPBKDF2(t *testing.T) {
	tests := []struct {
		value  string
		salt   []byte
		rounds int
		want   string
	}{
		{"password", []byte("salt"), 1, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"},
		{"password", []byte("salt"), 2, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"},
		{"password", []byte("salt"), 4096, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"},
		{"passwordPASSWORDpassword", []byte("saltSALTsaltSALTsaltSALTsaltSALTsalt"), 4096, "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1"},
		{"p@sswéýrd", []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, 1000, "ebcf76681ddfb1af426b2c67c1b06681f42ac1e9062de9d7f3b0fc3ee8d6369d"},
		{"", []byte{}, 1, "f7ce0b653d2d72a4108cf5abe912ffdd777616dbbb27a70e8204f3ae2d0f6fad"},
	}
	for _, tt := range tests {
		got := digestOf(tt.value, tt.salt, tt.rounds)
		parts := strings.Split(got, ":")
		if len(parts) != 4 || parts[0] != digestMark || parts[1] != strconv.Itoa(tt.rounds) || parts[2] != hex.EncodeToString(tt.salt) || parts[3] != tt.want {
			t.Errorf("digestOf(%q, %x, %d) = %s, want a digest of %s", tt.value, tt.salt, tt.rounds, got, tt.want)
		}
	}
}

// A digest is told apart from what it was made of, and from what it was not.
func TestDigestMatches(t *testing.T) {
	digest := Digest("a pre-shared key")
	if matches, ok := DigestMatches("a pre-shared key", digest); !ok || !matches {
		t.Errorf("DigestMatches() does not know the digest's own value: %v, %v", matches, ok)
	}
	if matches, ok := DigestMatches("another pre-shared key", digest); !ok || matches {
		t.Errorf("DigestMatches() takes another value for the digest's: %v, %v", matches, ok)
	}
	// Two digests of one value are not the same digest: the salt is random.
	if Digest("a pre-shared key") == digest {
		t.Errorf("Digest() made the same digest of a value twice: its salt is not random")
	}
	for _, notOne := range []string{
		"",
		"not a digest",
		"v1:100000:not hexadecimal:00",
		"v1:x:0071:00",
		strings.Replace(digest, digestMark+":", "v2:", 1),
		// More rounds than are gone through: a digest written by hand must not keep every plan waiting.
		strings.Replace(digest, ":"+strconv.Itoa(digestRounds)+":", ":99999999:", 1),
	} {
		if matches, ok := DigestMatches("a pre-shared key", notOne); ok {
			t.Errorf("DigestMatches() claims to check %q: %v", notOne, matches)
		}
	}
}

// A plan checks a digest for every write-only secret: that is to be done
// in a moment.
func TestDigestIsMadeAndCheckedInTime(t *testing.T) {
	started := time.Now()
	digest := Digest("a pre-shared key")
	if _, ok := DigestMatches("a pre-shared key", digest); !ok {
		t.Fatal("the digest does not match its own value")
	}
	if took := time.Since(started); took > time.Second {
		t.Errorf("making and checking one digest took %s", took)
	}
}

// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package vyossecret

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strconv"
	"strings"
)

const (
	// digestRounds is the PBKDF2 round count for making and checking a digest.
	digestRounds = 100000
	// digestRoundsHigh caps accepted rounds; a hand-written digest with more
	// must not stall every plan.
	digestRoundsHigh = 1000000
	// digestSalt is the salt length in bytes.
	digestSalt = 16
	// digestMark marks a digest this provider made.
	digestMark = "v1"
)

// Digest makes a PBKDF2-HMAC-SHA256 digest of a write-only secret for the
// state: the value itself is never stored, and the digest lets later runs
// confirm the router still holds it.
func Digest(value string) string {
	salt := make([]byte, digestSalt)
	_, _ = rand.Read(salt) // never returns an error, and always fills the salt
	return digestOf(value, salt, digestRounds)
}

// digestOf formats value as v1:<rounds>:<hex salt>:<hex sum> with PBKDF2-HMAC-SHA256.
func digestOf(value string, salt []byte, rounds int) string {
	sum, _ := pbkdf2.Key(sha256.New, value, salt, rounds, sha256.Size)
	return strings.Join([]string{digestMark, strconv.Itoa(rounds), hex.EncodeToString(salt), hex.EncodeToString(sum)}, ":")
}

// DigestMatches reports whether value matches digest. ok is false for a
// digest this provider did not make, or with rounds beyond the cap.
func DigestMatches(value, digest string) (matches, ok bool) {
	mark, rounds, salt, sum, ok := parseDigest(digest)
	if !ok || mark != digestMark || rounds < 1 || rounds > digestRoundsHigh || len(sum) != sha256.Size {
		return false, false
	}
	made, err := pbkdf2.Key(sha256.New, value, salt, rounds, len(sum))
	if err != nil {
		return false, false
	}
	return subtle.ConstantTimeCompare(made, sum) == 1, true
}

// parseDigest takes a digest apart into its mark, rounds, salt and sum.
func parseDigest(digest string) (mark string, rounds int, salt, sum []byte, ok bool) {
	parts := strings.Split(digest, ":")
	if len(parts) != 4 {
		return "", 0, nil, nil, false
	}
	n, err := strconv.Atoi(parts[1])
	salt, errSalt := hex.DecodeString(parts[2])
	sum, errSum := hex.DecodeString(parts[3])
	if err != nil || errSalt != nil || errSum != nil || len(salt) == 0 || len(sum) == 0 {
		return "", 0, nil, nil, false
	}
	return parts[0], n, salt, sum, true
}

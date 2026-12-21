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
	// digestRounds is how many rounds a digest is made and checked with:
	// a moment for each, as long as the router takes to hash the password
	// of a login user.
	digestRounds = 100000
	// digestRoundsHigh is more rounds than a digest is gone through: one
	// written by hand would keep every plan waiting.
	digestRoundsHigh = 1000000
	// digestSalt is the length of the salt of a digest.
	digestSalt = 16
	// digestMark tells a digest of this provider's from anything else.
	digestMark = "v1"
)

// Digest makes the digest of a value the router holds under a write-only
// secret: the value as it was sent, or what the router made of it. It is
// for the state. The value is in no state on purpose, and a digest lets a
// later run tell that the router still holds what it held, and nothing
// more: it is PBKDF2-HMAC-SHA256 with a random salt, so a state file gives
// a guess at the value no shortcut.
func Digest(value string) string {
	salt := make([]byte, digestSalt)
	_, _ = rand.Read(salt) // never returns an error, and always fills the salt
	return digestOf(value, salt, digestRounds)
}

// digestOf is the digest of value made with a salt and a number of rounds.
func digestOf(value string, salt []byte, rounds int) string {
	sum, _ := pbkdf2.Key(sha256.New, value, salt, rounds, sha256.Size)
	return strings.Join([]string{digestMark, strconv.Itoa(rounds), hex.EncodeToString(salt), hex.EncodeToString(sum)}, ":")
}

// DigestMatches reports whether value is what digest was made of. ok is
// false when digest is not one this provider made, or names more rounds
// than are gone through: nothing is said of the value then.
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

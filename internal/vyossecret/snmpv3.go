// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package vyossecret

import (
	"crypto/md5"  //nolint:gosec // G501: the router makes this key with MD5, its algorithm and not a choice of this provider.
	"crypto/sha1" //nolint:gosec // G505: the router makes this key with SHA-1, its algorithm and not a choice of this provider.
	"encoding/hex"
	"strings"
	"unicode/utf8"
)

// snmpv3KeyLength is how far, in characters, a router repeats a passphrase.
const snmpv3KeyLength = 1048576

// SNMPv3Key makes the key a VyOS router keeps instead of an SNMPv3 user's
// passphrase. The router makes it with its snmpv3_hashgen, after RFC 3414
// appendix A.3: the passphrase is repeated to a megabyte and digested, and
// the digest is digested again with the engine identifier between it and
// itself. engineid is hexadecimal, as the router shows it. With sha the
// digests are SHA-1, as for a user whose auth type is sha; without, MD5.
//
// ok is false for an empty passphrase, which the router's script fails on
// as well, and for an engine identifier that is not whole hexadecimal
// bytes.
func SNMPv3Key(passphrase, engineid string, sha bool) (key string, ok bool) {
	engine, err := hex.DecodeString(engineid)
	if err != nil || passphrase == "" || engineid == "" {
		return "", false
	}
	digest := func(b []byte) []byte {
		if sha {
			s := sha1.Sum(b) //nolint:gosec // The router makes this key with SHA-1: its algorithm, not a choice of this provider.
			return s[:]
		}
		s := md5.Sum(b) //nolint:gosec // The router makes this key with MD5: its algorithm, not a choice of this provider.
		return s[:]
	}
	first := digest(snmpv3Expand(passphrase))
	around := make([]byte, 0, 2*len(first)+len(engine))
	around = append(around, first...)
	around = append(around, engine...)
	around = append(around, first...)
	return hex.EncodeToString(digest(around)), true
}

// snmpv3Expand repeats the passphrase as far as the router does: in
// characters, cut at snmpv3KeyLength of them, and in UTF-8 from there. A
// passphrase with a character beyond ASCII is therefore repeated to more
// than a megabyte of bytes, and the router's key depends on it.
func snmpv3Expand(passphrase string) []byte {
	var b strings.Builder
	for range snmpv3KeyLength/utf8.RuneCountInString(passphrase) + 1 {
		b.WriteString(passphrase)
	}
	s := b.String()
	if len(s) == utf8.RuneCountInString(s) {
		return []byte(s[:snmpv3KeyLength])
	}
	end := 0
	for range snmpv3KeyLength {
		_, size := utf8.DecodeRuneInString(s[end:])
		end += size
	}
	return []byte(s[:end])
}

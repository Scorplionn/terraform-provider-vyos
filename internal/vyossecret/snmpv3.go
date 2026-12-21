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

// SNMPv3Key makes the key a VyOS router keeps for an SNMPv3 passphrase:
// snmpv3_hashgen per RFC 3414 A.3 — the expanded passphrase digested, then
// digested again with the hex engineid between two copies. sha selects
// SHA-1, else MD5. ok is false for an empty passphrase or a bad engineid.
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

// snmpv3Expand repeats the passphrase to snmpv3KeyLength characters, cut
// in bytes from there; non-ASCII input then exceeds a megabyte of bytes.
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

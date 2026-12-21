// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

// SHA-512 crypt, the hash a VyOS router makes of a login user's password:
// the glibc algorithm, $6$<salt>$<hash> or $6$rounds=N$<salt>$<hash>.
// A hash is checked by recomputing it from its own salt and rounds.
package vyossecret

import (
	"crypto/sha512"
	"strconv"
	"strings"
)

const (
	sha512CryptPrefix = "$6$"
	// sha512CryptBlock is the SHA-512 digest size, the password's block size.
	sha512CryptBlock = sha512.Size
	// sha512CryptSaltMax is the salt length crypt reads.
	sha512CryptSaltMax = 16
	// sha512CryptDefaultRounds is what the form without rounds means.
	sha512CryptDefaultRounds = 5000
	// sha512CryptRoundsLow is below any rounds a router would name.
	sha512CryptRoundsLow = 1000
	// sha512CryptRoundsHigh caps rounds a write may spare; a router hashes
	// with 656000 rounds.
	sha512CryptRoundsHigh = 4000000
)

// sha512CryptAlphabet is crypt's encoding alphabet, least significant six bits first.
const sha512CryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// SHA512CryptMatches reports whether hash is a hash of password; known is
// false for a non-crypt hash or rounds out of range.
func SHA512CryptMatches(password, hash string) (matches, known bool) {
	salt, rounds, ok := parseSHA512Crypt(hash)
	if !ok {
		return false, false
	}
	return SHA512Crypt(password, salt, rounds) == hash, true
}

// SHA512Crypt makes the hash of a password with the salt and rounds named;
// the fake router answers with it, a real router picks its own salt.
func SHA512Crypt(password, salt string, rounds int) string {
	salt = salt[:min(len(salt), sha512CryptSaltMax)]
	var b strings.Builder
	b.WriteString(sha512CryptPrefix)
	if rounds != sha512CryptDefaultRounds {
		b.WriteString("rounds=")
		b.WriteString(strconv.Itoa(rounds))
		b.WriteString("$")
	}
	b.WriteString(salt)
	b.WriteString("$")
	encodeSHA512Crypt(&b, sha512CryptDigest(password, salt, rounds))
	return b.String()
}

// parseSHA512Crypt takes a hash apart into its salt and rounds.
func parseSHA512Crypt(hash string) (salt string, rounds int, ok bool) {
	rest, ok := strings.CutPrefix(hash, sha512CryptPrefix)
	if !ok {
		return "", 0, false
	}
	rounds = sha512CryptDefaultRounds
	if after, named := strings.CutPrefix(rest, "rounds="); named {
		n, then, found := strings.Cut(after, "$")
		v, err := strconv.Atoi(n)
		if !found || err != nil || v < sha512CryptRoundsLow || v > sha512CryptRoundsHigh {
			return "", 0, false
		}
		rounds, rest = v, then
	}
	salt, sum, found := strings.Cut(rest, "$")
	if !found || salt == "" || len(sum) != 86 {
		return "", 0, false
	}
	return salt, rounds, true
}

// sha512CryptDigest is the pre-encoding digest; step numbers follow the reference implementation.
func sha512CryptDigest(password, salt string, rounds int) []byte {
	pw := []byte(password)

	// 1–3. The password with the salt.
	a := sha512.New()
	a.Write(pw)
	a.Write([]byte(salt))

	// 4–6. The password with the salt and the password again.
	b := sha512.Sum512(append(append(append([]byte{}, pw...), salt...), pw...))

	// 7–8. The digest of that, for every block of the password…
	n := len(pw)
	for ; n > sha512CryptBlock; n -= sha512CryptBlock {
		a.Write(b[:])
	}
	// …and, for what is left of the password, as many bytes of it.
	a.Write(b[:n])

	// 9–10. Password length in binary, MSB first: 1 adds the step-4 digest,
	// 0 the password.
	for n := len(pw); n > 0; n >>= 1 {
		if n&1 != 0 {
			a.Write(b[:])
		} else {
			a.Write(pw)
		}
	}
	sum := a.Sum(nil)

	// 12–15. P: the password digested len(pw) times, repeated to len(pw) bytes.
	p := sha512.New()
	for range len(pw) {
		p.Write(pw)
	}
	pBytes := repeatTo(p.Sum(nil), len(pw))

	// 16–19. S: the salt digested 16+sum[0] times, repeated to len(salt) bytes.
	s := sha512.New()
	for i := 0; i < 16+int(sum[0]); i++ {
		s.Write([]byte(salt))
	}
	sBytes := repeatTo(s.Sum(nil), len(salt))

	// 20–21. Rounds digesting P and S together, each from the previous digest.
	for i := 0; i < rounds; i++ {
		c := sha512.New()
		c.Write(either(i&1 != 0, pBytes, sum))
		if i%3 != 0 {
			c.Write(sBytes)
		}
		if i%7 != 0 {
			c.Write(pBytes)
		}
		c.Write(either(i&1 != 0, sum, pBytes))
		sum = c.Sum(nil)
	}
	return sum
}

func either(cond bool, a, b []byte) []byte {
	if cond {
		return a
	}
	return b
}

// repeatTo repeats digest until it is n bytes long.
func repeatTo(digest []byte, n int) []byte {
	out := make([]byte, 0, n+sha512.Size)
	for len(out) < n {
		out = append(out, digest...)
	}
	return out[:n]
}

// sha512CryptOrder is the digest byte order the reference implementation encodes in.
var sha512CryptOrder = [64]int{
	0, 21, 42, 22, 43, 1, 44, 2, 23, 3, 24, 45, 25, 46, 4, 47, 5, 26,
	6, 27, 48, 28, 49, 7, 50, 8, 29, 9, 30, 51, 31, 52, 10, 53, 11, 32,
	12, 33, 54, 34, 55, 13, 56, 14, 35, 15, 36, 57, 37, 58, 16, 59, 17,
	38, 18, 39, 60, 40, 61, 19, 62, 20, 41, 63,
}

// encodeSHA512Crypt writes the digest in sha512CryptOrder, six bits per character.
func encodeSHA512Crypt(b *strings.Builder, sum []byte) {
	from24 := func(b2, b1, b0 byte, n int) {
		w := uint32(b2)<<16 | uint32(b1)<<8 | uint32(b0)
		for ; n > 0; n-- {
			b.WriteByte(sha512CryptAlphabet[w&0x3f])
			w >>= 6
		}
	}
	for i := 0; i < 63; i += 3 {
		from24(sum[sha512CryptOrder[i]], sum[sha512CryptOrder[i+1]], sum[sha512CryptOrder[i+2]], 4)
	}
	from24(0, 0, sum[63], 2)
}

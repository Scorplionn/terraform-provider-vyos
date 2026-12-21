// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

// SHA-512 crypt, the hash a VyOS router makes of a login user's password.
//
// It is the glibc algorithm, as the Python crypt and passlib on a router
// make it: $6$<salt>$<hash>, or $6$rounds=N$<salt>$<hash>. The salt is
// the router's own choice at every commit, so the same password never
// hashes the same twice; whether a hash is a password's is told by making
// the hash again from the hash's own salt and rounds.
//
// It is here for that one question: does the router have the password the
// provider sent it? The provider keeps no password of its own.
package vyossecret

import (
	"crypto/sha512"
	"strconv"
	"strings"
)

const (
	// sha512CryptPrefix marks the hash's form.
	sha512CryptPrefix = "$6$"
	// sha512CryptBlock is the length of one SHA-512 digest, which is the
	// block the password is taken in.
	sha512CryptBlock = sha512.Size
	// sha512CryptSaltMax is where crypt leaves off reading a salt.
	sha512CryptSaltMax = 16
	// sha512CryptDefaultRounds is what the form without rounds means.
	sha512CryptDefaultRounds = 5000
	// sha512CryptRoundsLow is below what the router would use: a hash that
	// names fewer is not one the router made.
	sha512CryptRoundsLow = 1000
	// sha512CryptRoundsHigh takes longer than a write may be spared. A
	// router's hashes are made with 656000 rounds.
	sha512CryptRoundsHigh = 4000000
)

// sha512CryptAlphabet is the order crypt encodes in, from the least
// significant six bits on.
const sha512CryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// SHA512CryptMatches reports whether hash is a hash of password. known is
// false when hash is not a SHA-512 crypt hash, or names rounds the
// provider does not go through: nothing is said of the password then.
func SHA512CryptMatches(password, hash string) (matches, known bool) {
	salt, rounds, ok := parseSHA512Crypt(hash)
	if !ok {
		return false, false
	}
	return SHA512Crypt(password, salt, rounds) == hash, true
}

// SHA512Crypt makes the hash of a password with the salt and the rounds
// named. It is what the fake router answers with; a VyOS router chooses
// its own salt.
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

// sha512CryptDigest is the hash itself, the 64 bytes before they are
// encoded: the steps are those of the reference implementation, by number.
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

	// 9–10. The length of the password in binary, most significant bit
	// first: for a 1 the digest of step 4, for a 0 the password.
	for n := len(pw); n > 0; n >>= 1 {
		if n&1 != 0 {
			a.Write(b[:])
		} else {
			a.Write(pw)
		}
	}
	sum := a.Sum(nil)

	// 12–15. The password digested once for every byte of its own length,
	// the digest repeated to the length of the password: P.
	p := sha512.New()
	for range len(pw) {
		p.Write(pw)
	}
	pBytes := repeatTo(p.Sum(nil), len(pw))

	// 16–19. The salt digested 16 times and as many times as the first byte
	// of the first digest says, repeated to the length of the salt: S.
	s := sha512.New()
	for i := 0; i < 16+int(sum[0]); i++ {
		s.Write([]byte(salt))
	}
	sBytes := repeatTo(s.Sum(nil), len(salt))

	// 20–21. Rounds of digesting the two together, each round starting
	// from where the last ended.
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

// sha512CryptOrder is the order the reference implementation reads the
// digest's bytes in: three at a time, the first of the three the most
// significant, the last one taken alone.
var sha512CryptOrder = [64]int{
	0, 21, 42, 22, 43, 1, 44, 2, 23, 3, 24, 45, 25, 46, 4, 47, 5, 26,
	6, 27, 48, 28, 49, 7, 50, 8, 29, 9, 30, 51, 31, 52, 10, 53, 11, 32,
	12, 33, 54, 34, 55, 13, 56, 14, 35, 15, 36, 57, 37, 58, 16, 59, 17,
	38, 18, 39, 60, 40, 61, 19, 62, 20, 41, 63,
}

// encodeSHA512Crypt writes the digest the way crypt does: in the order of
// sha512CryptOrder, six bits to a character.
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

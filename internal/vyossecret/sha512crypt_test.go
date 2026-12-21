// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package vyossecret

import (
	"strings"
	"testing"
	"time"
)

// The hashes are the router's own: made with the Python crypt of a VyOS
// 1.5.1, the glibc its commit hashes passwords with.
func TestSHA512CryptMatchesTheRouter(t *testing.T) {
	tests := []struct{ password, hash string }{
		{"", "$6$salt$r6qPcj2UeIkfklWHvleGJk8OKTInFYR/fxyuwcC656IWiZBpIFZ9.hMRG2ZQnnyMFrKOe461f9iT9Ljn0wJ5l."},
		{"Hello world!", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
		{"Hello world!", "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."},
		{"p@ssw0rd-with-quotes-éü", "$6$rounds=1000$0123456789abcdef$bw3R4DnRCauSD09hyWZCwCpFqllQkCgPfWbj9rpHnYuuT0ua.NtJvsi.yAs.6SsWeZ6DrHDoOXR2vYtQmgcnZ0"},
		{strings.Repeat("a", 63), "$6$rounds=1000$short$GnW84dR5e3vX/eDcZNpxuYdgS44REAXKtS6QSIUKkGm147mEKfc6SQe.Rsu8VXDk0rZBMCmqdpA0h8Oukb5Uk1"},
		{strings.Repeat("a", 64), "$6$rounds=1000$short$rlbiLV19zGDR.eQQpD9wnH6wiUBrBHFz0a4DfADOfFGMnpLdgJH374x3qMl5zaZGAT3ZGPW6XAi1E66mOqQj.0"},
		{strings.Repeat("a", 65), "$6$rounds=1000$short$ZkDGbhwWB8ZVfruugDYM0ABU5rnR.AjMos8Q3hNIWn3.7xz1hbX3C.zLBfjGFyikmvQ2QleHrpNMbFpp/5W5X0"},
		{"weird éüß and ä", "$6$rounds=1001$salt$zwOr0ty8sOsSgb2xVex9DnXYW1C1g3RZoEz0FBnlhYI3ffszW6NseUUDGbgc2oh30ockg6RMcJNc8S5dDVGK3/"},
		{"This is just a test", "$6$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0"},
		{"a very much longer text to encrypt.  This one even stretches over morethan one line.",
			"$6$rounds=77777$saltstring9$y1uu9lRZ2QWd8cwifkorTpOXtwEIY23YOut7DieoBitVRaoR9DG1gGKGoSQZF4OCz0ndwylynDD7e0tGsmOQx."},
	}
	for _, tt := range tests {
		if matches, known := SHA512CryptMatches(tt.password, tt.hash); !known || !matches {
			t.Errorf("SHA512CryptMatches(%q) = %v, %v; want the router's hash to be the password's", tt.password, matches, known)
		}
		if matches, _ := SHA512CryptMatches(tt.password+"x", tt.hash); matches {
			t.Errorf("SHA512CryptMatches() takes the router's hash of %q for the hash of %q", tt.password, tt.password+"x")
		}
	}
}

// What the provider makes of a hash is only as good as what it makes: the
// fake router answers with the provider's own, and the router's Python
// took the same password, salt and rounds to the same hash.
func TestSHA512CryptIsWhatTheRouterMakes(t *testing.T) {
	tests := []struct {
		password, salt string
		rounds         int
		want           string
	}{
		{"Hello world!", "saltstring", 5000, "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
		// A salt is cut at sixteen characters, as crypt cuts it.
		{"Hello world!", "saltstringsaltstring", 10000, "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."},
		{"p@ssw0rd-with-quotes-éü", "0123456789abcdef", 1000, "$6$rounds=1000$0123456789abcdef$bw3R4DnRCauSD09hyWZCwCpFqllQkCgPfWbj9rpHnYuuT0ua.NtJvsi.yAs.6SsWeZ6DrHDoOXR2vYtQmgcnZ0"},
	}
	for _, tt := range tests {
		if got := SHA512Crypt(tt.password, tt.salt, tt.rounds); got != tt.want {
			t.Errorf("SHA512Crypt(%q, %q, %d) = %s, want %s", tt.password, tt.salt, tt.rounds, got, tt.want)
		}
	}
}

// A hash the provider cannot be sure of is not one it answers about.
func TestSHA512CryptSaysWhatItCannotCheck(t *testing.T) {
	routerHash := "$6$rounds=1000$short$ZkDGbhwWB8ZVfruugDYM0ABU5rnR.AjMos8Q3hNIWn3.7xz1hbX3C.zLBfjGFyikmvQ2QleHrpNMbFpp/5W5X0"
	for _, hash := range []string{
		"",
		"not a hash",
		"$5$rounds=1000$short$ZkDGbhwWB8ZVfruugDYM0ABU5rnR.AjMos8Q3hNIWn3.7xz1hbX3C.zLBfjGFyikmvQ2QleHrpNMbFpp/5W5X0",
		// Too few rounds for a router's: crypt takes the default for fewer.
		"$6$rounds=999$short$ZkDGbhwWB8ZVfruugDYM0ABU5rnR.AjMos8Q3hNIWn3.7xz1hbX3C.zLBfjGFyikmvQ2QleHrpNMbFpp/5W5X0",
		// Too many to go through: no password is worth minutes of waiting.
		strings.Replace(routerHash, "rounds=1000", "rounds=99999999", 1),
		// Not whole.
		strings.TrimSuffix(routerHash, "0"),
	} {
		if _, known := SHA512CryptMatches("anything", hash); known {
			t.Errorf("SHA512CryptMatches() claims to check %q", hash)
		}
	}
}

// A router hashes with 656000 rounds: checking one is to be done in a
// moment, not in the length of a timeout.
func TestSHA512CryptChecksARoutersHashInTime(t *testing.T) {
	const rounds = 656000
	hash := SHA512Crypt("correct horse battery staple", "saltsaltsaltsal", rounds)
	started := time.Now()
	if matches, known := SHA512CryptMatches("correct horse battery staple", hash); !known || !matches {
		t.Fatalf("the provider's own hash of the password does not match the password: %v %v", matches, known)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("checking one hash took %s", took)
	}
}

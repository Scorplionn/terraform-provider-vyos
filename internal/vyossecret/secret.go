// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package vyossecret

import "strings"

// State is how the router holds a write-only secret.
type State int

const (
	// Held is a secret the router holds, as sent or as its commit hashes it.
	Held State = iota
	// Differs is a secret the router holds a different value of.
	Differs
	// Gone is a secret with nothing under its path or beside it.
	Gone
	// Unchecked is a secret the router holds in a form this provider cannot check.
	Unchecked
)

// String names the state, for logs.
func (s State) String() string {
	switch s {
	case Held:
		return "held"
	case Differs:
		return "differs"
	case Gone:
		return "gone"
	case Unchecked:
		return "unchecked"
	}
	return "unknown"
}

// Verdict is what the router holds of one write-only secret; see Hold.
type Verdict struct {
	// Path is where the secret was sent.
	Path string
	// State says whether what the router holds is the secret.
	State State
	// Shown is what the router holds under the path or beside it; empty
	// when the state is Gone.
	Shown string
	// Note says why an Unchecked value could not be checked.
	Note string
}

// beside maps a leaf the router's commit replaces to its replacement:
// plaintext-password is gone after the commit, encrypted-password is there.
var beside = map[string]string{"plaintext-password": "encrypted-password"}

// Beside names the leaf the router's commit puts instead of name; known
// is false when the router keeps the value as sent.
func Beside(name string) (instead string, known bool) {
	instead, known = beside[name]
	return instead, known
}

// The nodes under which the router makes a hash this provider can check.
const (
	loginUsers = "system login user "
	snmpUsers  = "service snmp v3 user "
	// snmpEngineID is where a router names its SNMPv3 engine identifier.
	snmpEngineID = "service snmp v3 engineid"
)

// Hold tells what the router holds of the secret sent to path; leaf
// returns a node's shown value or false when absent. A kept-as-sent value
// is Held when it equals the secret; a commit-replaced one via its replacement.
func Hold(path, secret string, leaf func(string) (string, bool)) Verdict {
	v := Verdict{Path: path}
	name := path[strings.LastIndex(path, " ")+1:]
	node, _ := strings.CutSuffix(path, " "+name)
	instead, rewritten := Beside(name)

	shown, ok := leaf(path)
	switch {
	case ok:
	case !rewritten || node == path:
		v.State = Gone
		return v
	default:
		if shown, ok = leaf(node + " " + instead); !ok {
			v.State = Gone
			return v
		}
	}
	v.Shown = shown

	if !rewritten || node == path {
		v.State = Differs
		if shown == secret {
			v.State = Held
		}
		return v
	}
	switch {
	case strings.HasPrefix(path, loginUsers):
		matches, known := SHA512CryptMatches(secret, shown)
		if !known {
			v.State, v.Note = Unchecked, "what the router holds there is not a SHA-512 crypt hash, which is what it makes of a login user's password"
			return v
		}
		v.State = Differs
		if matches {
			v.State = Held
		}
	case strings.HasPrefix(path, snmpUsers):
		user, _, _ := strings.Cut(strings.TrimPrefix(path, snmpUsers), " ")
		if user == "" {
			v.State, v.Note = Unchecked, "the path names no SNMPv3 user"
			return v
		}
		engineid, hasEngine := leaf(snmpEngineID)
		authType, _ := leaf(snmpUsers + user + " auth type")
		key, made := SNMPv3Key(secret, engineid, authType == "sha")
		if !hasEngine || !made {
			v.State, v.Note = Unchecked, "the router names no SNMPv3 engine identifier under "+snmpEngineID+", which its keys are made with"
			return v
		}
		v.State = Differs
		if key == shown {
			v.State = Held
		}
	default:
		v.State, v.Note = Unchecked, "what the router holds there is of a kind this provider cannot check a secret against"
	}
	return v
}

// Shows returns what the router holds under path or beside it, the node
// Verdict.Shown names. Needs no secret; ok is false when nothing is there.
func Shows(path string, leaf func(string) (string, bool)) (shown string, ok bool) {
	if shown, ok = leaf(path); ok {
		return shown, true
	}
	name := path[strings.LastIndex(path, " ")+1:]
	node, _ := strings.CutSuffix(path, " "+name)
	instead, rewritten := Beside(name)
	if !rewritten || node == path {
		return "", false
	}
	return leaf(node + " " + instead)
}

// Due tells whether a write-only secret is to be sent: it was never recorded,
// the router holds something else than was recorded, or it holds something
// else than the secret. digest is the one the state keeps of the path, empty
// for none; verdict is what the router holds of the secret now. A value that
// cannot be checked against the secret is due only when it changed on the
// router: a new secrets_wo_version sends it again.
func Due(verdict Verdict, digest string) bool {
	if digest == "" || verdict.State == Gone || verdict.State == Differs {
		return true
	}
	matches, known := DigestMatches(verdict.Shown, digest)
	return !known || !matches
}

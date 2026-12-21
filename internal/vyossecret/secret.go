// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package vyossecret

import "strings"

// State is how the router holds a write-only secret.
type State int

const (
	// Held is a secret the router holds: as it was sent, or as its
	// commit makes it of that.
	Held State = iota
	// Differs is a secret the router holds another value of, one that
	// could be told from the secret sent.
	Differs
	// Gone is a secret of which nothing is under its path, nor beside it.
	Gone
	// Unchecked is a secret the router holds a value beside the path of
	// that this provider cannot tell: a hash of a kind it does not know,
	// or an SNMPv3 key with no engine identifier to check it against.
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
	// State says whether what the router holds is the secret's.
	State State
	// Shown is what the router holds under the path or beside it: the
	// value as it was sent, or what the router made of it. It is empty
	// when the state is Gone.
	Shown string
	// Note says of an unchecked value what keeps it from being checked.
	Note string
}

// beside names, per leaf the router does not keep as it was set, the leaf
// its commit puts under the same node instead. Measured on a VyOS router
// with plaintext-password: after the commit it is gone, and
// encrypted-password is there. It is where the node catalog knows the two
// side by side, as under system login user authentication or service snmp
// v3 user; where it knows plaintext-password alone, the router keeps the
// value as it was sent.
var beside = map[string]string{"plaintext-password": "encrypted-password"}

// Beside names the leaf the router's commit puts instead of name under the
// same node; known is false when the router keeps a value set to name as
// it was sent.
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

// Hold tells what the router holds of the secret that was sent to path.
// leaf gives the value of a node as the router shows it, and false when
// the router has no such node.
//
// A value the router keeps as it was sent is held when it is the secret,
// and differs when it is not. A value the router's commit takes away, as
// plaintext-password, is held when what the router put beside it is made
// of the secret: the hash of a login user's password, or the key of an
// SNMPv3 user. Of a value beside it that is neither, nothing is said.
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

// Shows is what the router holds under path or beside it: the node
// Verdict.Shown names. It asks for no secret, for a plan that has none;
// ok is false when the router holds nothing there.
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

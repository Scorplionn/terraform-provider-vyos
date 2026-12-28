// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package vyossecret

import (
	"fmt"
	"slices"
	"strings"
)

// secretLeaves are the names of the leaves that hold a secret wherever they
// are. The node catalog marks no node as secret, so they are listed here;
// TestSecretNodesOfTheCatalog tells of a new one that looks like a secret.
var secretLeaves = map[string]bool{
	"client-secret":       true,
	"encrypted-password":  true,
	"maxmind-license-key": true,
	"md5":                 true,
	"md5-key":             true,
	"passphrase":          true,
	"password":            true,
	"plaintext-password":  true,
	"pre-shared-secret":   true,
	"preshared-key":       true,
	"private-key":         true,
	"secret":              true,
	"shared-secret":       true,
	"token":               true,
}

// snmpCommunity is the one tag node whose values, which are node names, are
// secrets themselves.
const snmpCommunity = "service snmp community"

// IsSecret reports whether the leaf at path, absolute and as the CLI writes
// it, holds a secret. A key is one but for a tunnel's number, a public key,
// and the name of a key kept elsewhere.
func IsSecret(path string) bool {
	parts := strings.Fields(path)
	n := len(parts)
	if n < 2 {
		return false
	}
	switch name := parts[n-1]; name {
	case "key":
		switch parts[n-2] {
		case "gre", "ip", "public", "ssh":
			return false
		}
		return n < 3 || parts[n-3] != "public-keys" && parts[n-3] != "gre"
	case "community":
		return n > 2 && parts[n-3] == "trap-target"
	default:
		return secretLeaves[name]
	}
}

// HideNames returns the nodes, relative to base, with the names that are
// secrets themselves replaced by a number: "community (sensitive value 1)".
// One name has one number in the whole list, so that nodes are still told
// apart. What is not a secret is returned as it is.
func HideNames(base string, nodes []string) []string {
	var names []string
	at := func(node string) (before, name, after string, ok bool) {
		abs := strings.TrimSpace(base + " " + node)
		under, isCommunity := strings.CutPrefix(abs, snmpCommunity+" ")
		// A base under the community names it itself.
		if !isCommunity || len(abs)-len(under) < len(base) {
			return "", "", "", false
		}
		name, after, _ = strings.Cut(under, " ")
		return strings.TrimSpace(strings.TrimPrefix(snmpCommunity, base)), name, after, true
	}
	for _, node := range nodes {
		if _, name, _, ok := at(node); ok && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	out := make([]string, len(nodes))
	for i, node := range nodes {
		before, name, after, ok := at(node)
		if !ok {
			out[i] = node
			continue
		}
		out[i] = strings.TrimSpace(fmt.Sprintf("%s (sensitive value %d) %s", before, slices.Index(names, name)+1, after))
	}
	return out
}

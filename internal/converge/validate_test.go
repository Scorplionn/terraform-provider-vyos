// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package converge

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
)

// A slice of the VyOS catalog: tag children sit behind a "*" slot, which
// has no entry of its own.
const catalogJSON = `{"meta":{"vyos_version":"1.5.1"},"nodes":{` +
	`"interfaces":{"kind":"container"},` +
	`"interfaces ethernet":{"kind":"tag"},` +
	`"interfaces ethernet * address":{"kind":"multi"},` +
	`"interfaces ethernet * description":{"kind":"leaf"},` +
	`"interfaces ethernet * disable":{"kind":"valueless"},` +
	`"interfaces ethernet * hw-id":{"kind":"leaf"},` +
	`"protocols static route":{"kind":"tag"},` +
	`"protocols static route * next-hop":{"kind":"tag"},` +
	`"protocols static route * next-hop * interface":{"kind":"leaf"},` +
	`"system":{"kind":"container"},` +
	`"system host-name":{"kind":"leaf"},` +
	`"system name-server":{"kind":"multi"}}}`

func mustTree(t *testing.T) *catalog.Tree {
	t.Helper()
	c, err := catalog.Parse(strings.NewReader(catalogJSON))
	if err != nil {
		t.Fatalf("catalog.Parse() error: %v", err)
	}
	return c.Tree()
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name   string
		spec   Spec
		issues int
		want   string
	}{
		{name: "a leaf", spec: Spec{Values: map[string]string{"interfaces ethernet eth0 description": "x"}}},
		{name: "a multi node with the one value it must have", spec: Spec{Values: map[string]string{"interfaces ethernet eth0 address": "10.0.0.1/24"}}},
		{name: "any tag value", spec: Spec{Values: map[string]string{"interfaces ethernet eth9 description": "x"}}},
		{name: "a multi node as a list", spec: Spec{Lists: map[string][]string{"system name-server": {"1.1.1.1"}}}},
		{name: "a tag node as a list", spec: Spec{Lists: map[string][]string{"protocols static route": {"10.0.0.0/8"}}}},
		{name: "a tag node under a tag node as a list", spec: Spec{
			Path:  []string{"protocols", "static", "route", "10.0.0.0/8"},
			Lists: map[string][]string{"next-hop": {"192.0.2.1", "192.0.2.2"}}}},
		{name: "a tag value as a flag", spec: Spec{Flags: map[string]bool{"interfaces ethernet eth0": true}}},
		{name: "ignored nodes are not held to anything but existing",
			spec: Spec{Ignore: [][]string{{"interfaces", "ethernet", "eth0", "hw-id"}, {"system", "name-server"}}}},
		{name: "relative to the path", spec: Spec{Path: []string{"interfaces", "ethernet", "eth0"},
			Values: map[string]string{"description": "x"}, Flags: map[string]bool{"disable": true}}},

		{name: "a valueless node given a value", spec: Spec{Values: map[string]string{"interfaces ethernet eth0 disable": "x"}},
			issues: 1, want: "interfaces ethernet eth0 disable is a valueless node"},
		{name: "a tag value given a value", spec: Spec{Values: map[string]string{"interfaces ethernet eth0": "x"}},
			issues: 1, want: `ends with "eth0", a value of the tag node "interfaces ethernet"`},
		{name: "a multi value as part of the path", spec: Spec{Values: map[string]string{"interfaces ethernet eth0 address 10.0.0.1/24": "x"}},
			issues: 1, want: `ends with "10.0.0.1/24", a value of the multi node "interfaces ethernet eth0 address"`},
		{name: "a typo", spec: Spec{Values: map[string]string{"interfaces ethernet eth0 descrption": "x"}},
			issues: 1, want: `(unknown at "descrption")`},
		{name: "a leaf as a list", spec: Spec{Lists: map[string][]string{"interfaces ethernet eth0 description": {"a"}}},
			issues: 1, want: "is a leaf node"},
		{name: "a valueless node as a list", spec: Spec{Lists: map[string][]string{"interfaces ethernet eth0 disable": {}}},
			issues: 1, want: "is a valueless node"},
		{name: "a multi value as a flag", spec: Spec{Flags: map[string]bool{"interfaces ethernet eth0 address 10.0.0.1/24": true}},
			issues: 1, want: "ends with \"10.0.0.1/24\""},
		{name: "a flag on nothing", spec: Spec{Flags: map[string]bool{"interfaces ethernet eth0 turbo": true}},
			issues: 1, want: `(unknown at "turbo")`},
		{name: "an ignored nothing", spec: Spec{Ignore: [][]string{{"nope"}}},
			issues: 1, want: "nope "},
		{name: "a path that is not a path is left to the Spec", spec: Spec{Values: map[string]string{"  ": "x"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Validate(tt.spec, mustTree(t))
			if len(got) != tt.issues {
				t.Fatalf("Validate() = %v, want %d issues", got, tt.issues)
			}
			for _, is := range got {
				if !strings.Contains(is.String(), tt.want) {
					t.Errorf("Validate() issue = %q, want one containing %q", is, tt.want)
				}
			}
		})
	}
}

func TestValidateIsSorted(t *testing.T) {
	s := Spec{Values: map[string]string{"b": "x", "a": "y", "c": "z"}}
	got := Validate(s, mustTree(t))
	if len(got) != 3 || got[0].Path != "a" || got[1].Path != "b" || got[2].Path != "c" {
		t.Errorf("Validate() = %v, want a, b, c: one order whatever the map's is", got)
	}
}

func TestTreeKindOf(t *testing.T) {
	kindOf := TreeKindOf(mustTree(t))
	for path, want := range map[string]catalog.Kind{
		"interfaces":                           catalog.KindContainer,
		"interfaces ethernet":                  catalog.KindTag,
		"interfaces ethernet eth0 address":     catalog.KindMulti,
		"interfaces ethernet eth0 disable":     catalog.KindValueless,
		"interfaces ethernet eth0 description": catalog.KindLeaf,
	} {
		parts := strings.Split(path, " ")
		if got, ok := kindOf(parts); !ok || got != want {
			t.Errorf("TreeKindOf(%q) = %s, %v, want %s, true", path, got, ok, want)
		}
	}
	for _, path := range []string{"nothing", "interfaces ethernet eth0", "interfaces ethernet eth0 address 10.0.0.1/24"} {
		if got, ok := kindOf(strings.Split(path, " ")); ok {
			t.Errorf("TreeKindOf(%q) = %s: a tag value, a multi value and an unknown path are not nodes", path, got)
		}
	}
}

func TestDiffWithCatalog(t *testing.T) {
	// The router shows a multi node with one value as a bare string; with
	// the catalog the plan replaces the value, not the node, so nothing is
	// left for the next run.
	tree := mustTree(t)
	kindOf := TreeKindOf(tree)
	f := factsOf(t, "system", `{"name-server": "1.1.1.1"}`, kindOf)
	s := Spec{Path: []string{"system"}, Lists: map[string][]string{"name-server": {"1.1.1.1"}}}
	if p := diff(t, s, f, kindOf); !p.Empty() {
		t.Errorf("a declared list of one against a bare string: %v, want nothing to do", commands(p))
	}
	s.Lists["name-server"] = []string{"9.9.9.9"}
	w := want("delete system name-server 1.1.1.1", "set system name-server 9.9.9.9")
	if got := commands(diff(t, s, f, kindOf)); !slices.Equal(got, w) {
		t.Errorf("commands = %v, want %v", got, w)
	}
	s.Values, s.Lists = map[string]string{"name-server": "9.9.9.9"}, nil
	if got := commands(diff(t, s, f, kindOf)); !slices.Equal(got, w) {
		t.Errorf("commands = %v, want %v: one value in values owns the node's values as a set of one", got, w)
	}
}

// The router answers a tag node under its own name.
func TestParseFactsOfATagNode(t *testing.T) {
	kindOf := TreeKindOf(mustTree(t))
	for _, raw := range []string{`{"ethernet": {"eth0": {"description": "x"}}}`, `{"eth0": {"description": "x"}}`} {
		f, err := ParseFacts([]string{"interfaces", "ethernet"}, []byte(raw), kindOf)
		if err != nil {
			t.Fatalf("ParseFacts(%s) error: %v", raw, err)
		}
		if _, ok := f.Leaf("interfaces ethernet eth0 description"); !ok {
			t.Errorf("ParseFacts(%s): the description is not read", raw)
		}
	}
}

// A diff, answered while a commit is running, is not read as configuration.
func TestParseFactsRefusesADiff(t *testing.T) {
	_, err := ParseFacts([]string{"service", "https", "allow-client"}, []byte(`{"+address": "10.0.0.1/32"}`), nil)
	if !errors.Is(err, ErrUncommitted) {
		t.Errorf("ParseFacts() error = %v, want ErrUncommitted", err)
	}
}

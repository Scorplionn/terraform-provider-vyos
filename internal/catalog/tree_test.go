// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package catalog

import (
	"errors"
	"reflect"
	"testing"
)

func TestSplitPath(t *testing.T) {
	tests := []struct {
		in      string
		want    []string
		wantErr bool
	}{
		{"system host-name", []string{"system", "host-name"}, false},
		{"  interfaces   ethernet eth0 ", []string{"interfaces", "ethernet", "eth0"}, false},
		{"", nil, true},
		{"   ", nil, true},
	}
	for _, tt := range tests {
		got, err := SplitPath(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("SplitPath(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("SplitPath(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestLookup(t *testing.T) {
	tests := []struct {
		name         string
		path         []string
		wantKind     Kind
		wantDefined  bool
		wantCanon    []string
		wantTagValue bool
		wantMulti    bool
	}{
		{"leaf", []string{"system", "host-name"}, KindLeaf, true, []string{"system", "host-name"}, false, false},
		{"multi", []string{"system", "name-server"}, KindMulti, true, []string{"system", "name-server"}, false, false},
		{"one value of a multi node", []string{"system", "name-server", "1.1.1.1"}, KindMulti, true, []string{"system", "name-server"}, false, true},
		{"container", []string{"service", "https", "api", "rest"}, KindContainer, true, []string{"service", "https", "api", "rest"}, false, false},
		{"valueless", []string{"interfaces", "ethernet", "eth0", "disable"}, KindValueless, true, []string{"interfaces", "ethernet", "*", "disable"}, false, false},
		{"tag node", []string{"interfaces", "ethernet"}, KindTag, true, []string{"interfaces", "ethernet"}, false, false},
		{"value of a tag node", []string{"interfaces", "ethernet", "eth0"}, KindTag, true, []string{"interfaces", "ethernet"}, true, false},
		{"leaf under two tags", []string{"protocols", "static", "route", "10.0.0.0/8", "next-hop", "10.1.0.254", "distance"},
			KindLeaf, true, []string{"protocols", "static", "route", "*", "next-hop", "*", "distance"}, false, false},
		{"tag node under a tag value", []string{"protocols", "static", "route", "10.0.0.0/8", "next-hop"}, KindTag, true,
			[]string{"protocols", "static", "route", "*", "next-hop"}, false, false},
		{"value of a nested tag node", []string{"protocols", "static", "route", "10.0.0.0/8", "next-hop", "10.1.0.254"}, KindTag, true,
			[]string{"protocols", "static", "route", "*", "next-hop"}, true, false},
		{"leaf under a tag value", []string{"service", "https", "api", "keys", "id", "main", "key"}, KindLeaf, true,
			[]string{"service", "https", "api", "keys", "id", "*", "key"}, false, false},
	}
	tree := embeddedTree(t, "1.5.1")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tree.Lookup(tt.path)
			if err != nil {
				t.Fatalf("Lookup(%q) error: %v", tt.path, err)
			}
			if got.Defined != tt.wantDefined || got.Node.Kind != tt.wantKind {
				t.Errorf("node = %v (defined %v), want %s (defined %v)", got.Node.Kind, got.Defined, tt.wantKind, tt.wantDefined)
			}
			if !reflect.DeepEqual(got.Canonical, tt.wantCanon) {
				t.Errorf("canonical = %q, want %q", got.Canonical, tt.wantCanon)
			}
			if got.OnTagValue != tt.wantTagValue || got.OnMultiValue != tt.wantMulti {
				t.Errorf("on tag value = %v, on multi value = %v; want %v, %v",
					got.OnTagValue, got.OnMultiValue, tt.wantTagValue, tt.wantMulti)
			}
		})
	}
}

func TestLookupUnknown(t *testing.T) {
	tests := []struct {
		name string
		path []string
		at   int
	}{
		{"typo in a leaf", []string{"system", "host-nosuch"}, 1},
		{"typo deeper", []string{"interfaces", "ethernet", "eth0", "nosuch"}, 3},
		{"removed path", []string{"interfaces", "ethernet", "eth0", "vrrp-group"}, 3},
		{"component after a multi value", []string{"system", "name-server", "1.1.1.1", "extra"}, 2},
		{"value of a leaf", []string{"system", "host-name", "vyos"}, 2},
		{"empty component", []string{"system", "", "host-name"}, 1},
	}
	tree := embeddedTree(t, "1.5.1")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tree.Lookup(tt.path)
			var unknown *UnknownPathError
			if !errors.As(err, &unknown) {
				t.Fatalf("Lookup(%q) error = %v, want *UnknownPathError", tt.path, err)
			}
			if unknown.At != tt.at {
				t.Errorf("unknown at component %d, want %d", unknown.At, tt.at)
			}
		})
	}
}

func TestLookupExactNameWinsOverTagSlot(t *testing.T) {
	// "id" is a child of "service https api keys", so it is the node name,
	// not a value of anything.
	tree := embeddedTree(t, "1.5.1")
	got, err := tree.Lookup([]string{"service", "https", "api", "keys", "id"})
	if err != nil {
		t.Fatalf("Lookup() error: %v", err)
	}
	if got.Node.Kind != KindTag || got.OnTagValue {
		t.Errorf("got %s node, on tag value %v; want the tag node \"id\" itself", got.Node.Kind, got.OnTagValue)
	}
}

func TestUnknownPathError(t *testing.T) {
	err := &UnknownPathError{Path: []string{"system", "host-nosuch"}, At: 1}
	if got, want := err.Error(), `path "system host-nosuch" is not in the VyOS node catalog (unknown at "host-nosuch")`; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

func TestJoinPath(t *testing.T) {
	if got, want := JoinPath([]string{"a", "b"}), "a b"; got != want {
		t.Errorf("JoinPath([a b]) = %q, want %q", got, want)
	}
	if got := JoinPath(nil); got != "" {
		t.Errorf("JoinPath(nil) = %q, want empty", got)
	}
}

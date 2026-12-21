// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package catalog

import (
	"bytes"
	"compress/gzip"
	"reflect"
	"strings"
	"testing"
)

func mustEmbedded(t *testing.T) *Set {
	t.Helper()
	s, err := Embedded()
	if err != nil {
		t.Fatalf("Embedded() error: %v", err)
	}
	return s
}

// embeddedTree returns the lookup tree of an embedded catalog.
func embeddedTree(t *testing.T, version string) *Tree {
	t.Helper()
	for _, c := range mustEmbedded(t).Catalogs() {
		if c.VyOSVersion == version {
			return c.Tree()
		}
	}
	t.Fatalf("no embedded catalog for VyOS %s", version)
	return nil
}

const catalogJSON = `{"meta":{"vyos_version":"1.5.1"},"nodes":{` +
	`"a":{"kind":"leaf","type":"txt"},` +
	`"b":{"kind":"multi"},` +
	`"c":{"kind":"valueless"},` +
	`"d":{"kind":"container"},` +
	`"e":{"kind":"tag"},` +
	`"e * f":{"kind":"leaf"},` +
	`"e *":{"kind":"tag"},` +
	`"e * * g":{"kind":"leaf"}}}`

func mustParse(t *testing.T, in string) *Catalog {
	t.Helper()
	c, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	return c
}

func TestEmbedded(t *testing.T) {
	got := mustEmbedded(t).Catalogs()
	want := []string{"1.5.0", "1.5.1"}
	if len(got) != len(want) {
		t.Fatalf("got %d catalogs, want %d", len(got), len(want))
	}
	for i, c := range got {
		if c.VyOSVersion != want[i] {
			t.Errorf("catalogs[%d] is VyOS %s, want %s (sorted ascending)", i, c.VyOSVersion, want[i])
		}
	}
}

func TestEmbeddedCounts(t *testing.T) {
	// Counted from the catalog files. A file replaced by another version
	// without its name being changed shows up here.
	tests := []struct {
		version string
		total   int
		kinds   map[Kind]int
	}{
		{"1.5.0", 12188, map[Kind]int{KindLeaf: 5815, KindContainer: 2572, KindValueless: 2531, KindMulti: 681, KindTag: 589}},
		{"1.5.1", 12237, map[Kind]int{KindLeaf: 5845, KindContainer: 2582, KindValueless: 2539, KindMulti: 681, KindTag: 590}},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			var c *Catalog
			for _, x := range mustEmbedded(t).Catalogs() {
				if x.VyOSVersion == tt.version {
					c = x
				}
			}
			if c == nil {
				t.Fatalf("no embedded catalog for VyOS %s", tt.version)
			}
			if c.Len() != tt.total {
				t.Errorf("Len() = %d, want %d", c.Len(), tt.total)
			}
			got := map[Kind]int{}
			c.Each(func(_ string, n Node) { got[n.Kind]++ })
			if !reflect.DeepEqual(got, tt.kinds) {
				t.Errorf("kinds = %v, want %v", got, tt.kinds)
			}
		})
	}
}

func TestParseGZIP(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(catalogJSON)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	c, err := ParseGZIP(&buf)
	if err != nil {
		t.Fatalf("ParseGZIP() error: %v", err)
	}
	if c.VyOSVersion != "1.5.1" || c.Len() != 8 {
		t.Errorf("got VyOS %s with %d nodes, want 1.5.1 with 8", c.VyOSVersion, c.Len())
	}
}

func TestParseRejects(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"not json", "nope", "parse"},
		{"no nodes", `{"meta":{"vyos_version":"1.5.1"},"nodes":{}}`, "no nodes"},
		{"count mismatch", `{"meta":{"vyos_version":"1.5.1","node_count":5},"nodes":{"a":{"kind":"leaf"}}}`, "5 nodes"},
		{"unknown kind", `{"meta":{"vyos_version":"1.5.1"},"nodes":{"a":{"kind":"strange"}}}`, "unknown kind"},
		{"leaf with children", `{"nodes":{"a":{"kind":"leaf"},"a b":{"kind":"leaf"}}}`, "leaf node \"a\" has children"},
		{"multi with children", `{"nodes":{"a":{"kind":"multi"},"a b":{"kind":"leaf"}}}`, "multi node \"a\" has children"},
		{"valueless with children", `{"nodes":{"a":{"kind":"valueless"},"a b":{"kind":"leaf"}}}`, "valueless node \"a\" has children"},
		{"tag without slot", `{"nodes":{"a":{"kind":"tag"}}}`, "no tag slot"},
		{"slot under a leaf", `{"nodes":{"a":{"kind":"leaf"},"a * b":{"kind":"leaf"}}}`, "\"a\" is not a tag node"},
		{"empty component", `{"nodes":{"a  b":{"kind":"leaf"}}}`, "empty component"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tt.in))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Parse() error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestNode(t *testing.T) {
	c := mustParse(t, catalogJSON)
	n, ok := c.Node("e * f")
	if !ok || n.Kind != KindLeaf {
		t.Errorf("Node(\"e * f\") = %v, %v; want leaf, true", n, ok)
	}
	if _, ok := c.Node("e X f"); ok {
		t.Error("Node(\"e X f\") found; Node takes catalog paths, not concrete ones")
	}
}

func TestNewSet(t *testing.T) {
	a := mustParse(t, `{"meta":{"vyos_version":"1.5.1"},"nodes":{"a":{"kind":"leaf"}}}`)
	b := mustParse(t, `{"meta":{"vyos_version":"1.5.0"},"nodes":{"a":{"kind":"leaf"}}}`)
	s, err := NewSet(a, b)
	if err != nil {
		t.Fatalf("NewSet() error: %v", err)
	}
	got := s.Catalogs()
	if len(got) != 2 || got[0].VyOSVersion != "1.5.0" || got[1].VyOSVersion != "1.5.1" {
		t.Errorf("Catalogs() = %v, want 1.5.0 then 1.5.1", []string{got[0].VyOSVersion, got[1].VyOSVersion})
	}
}

func TestNewSetRejects(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want string
	}{
		{"no catalogs", nil, "empty"},
		{"no version", []string{""}, "does not name"},
		{"unparsable version", []string{"current"}, "unparsable"},
		{"two catalogs for one version", []string{"1.5.0", "1.5.0"}, "two catalogs for VyOS 1.5.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cs []*Catalog
			for _, v := range tt.in {
				cs = append(cs, mustParse(t, `{"meta":{"vyos_version":"`+v+`"},"nodes":{"a":{"kind":"leaf"}}}`))
			}
			_, err := NewSet(cs...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("NewSet() error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

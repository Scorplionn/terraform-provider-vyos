// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

// Package catalog knows what kind of node sits at every path of the VyOS
// configuration tree.
//
// At the CLI level a leaf, a multi-value node and a tag node are written the
// same way, yet each of them must be set, deleted and read differently. The
// catalog is what tells them apart: it is built from the router's own compiled
// templates with tools/vyos-node-catalog.py and is tied to one image version.
package catalog

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
)

// Kind is the kind of a configuration node.
type Kind string

const (
	// KindLeaf holds exactly one value; setting it replaces the value.
	KindLeaf Kind = "leaf"
	// KindMulti holds any number of values; each value is set and deleted
	// on its own.
	KindMulti Kind = "multi"
	// KindValueless is a flag: it either exists or does not.
	KindValueless Kind = "valueless"
	// KindContainer is an intermediate node that may be created bare, such
	// as "service ssh", but carries no value of its own.
	KindContainer Kind = "container"
	// KindTag is a node whose value becomes the name of a child, such as
	// "rule 10" or "ethernet eth0".
	KindTag Kind = "tag"
)

// TagValue stands in for the value of a tag node in catalog paths.
const TagValue = "*"

// Node is one entry of the catalog.
type Node struct {
	Kind Kind   `json:"kind"`
	Type string `json:"type,omitempty"`
}

// Catalog describes every node of one VyOS image.
type Catalog struct {
	// VyOSVersion is the image version the catalog was taken from, for
	// example "1.5.1".
	VyOSVersion string

	nodes map[string]Node
	tree  *Tree
}

type file struct {
	Meta struct {
		VyOSVersion string `json:"vyos_version"`
		NodeCount   int    `json:"node_count"`
	} `json:"meta"`
	Nodes map[string]Node `json:"nodes"`
}

// Parse reads a catalog in the JSON form written by vyos-node-catalog.py.
func Parse(r io.Reader) (*Catalog, error) {
	var f file
	dec := json.NewDecoder(r)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("catalog: parse: %w", err)
	}
	if len(f.Nodes) == 0 {
		return nil, fmt.Errorf("catalog: no nodes")
	}
	if f.Meta.NodeCount != 0 && f.Meta.NodeCount != len(f.Nodes) {
		return nil, fmt.Errorf("catalog: meta says %d nodes, file holds %d", f.Meta.NodeCount, len(f.Nodes))
	}

	tree, err := newTree(f.Nodes)
	if err != nil {
		return nil, err
	}
	return &Catalog{VyOSVersion: f.Meta.VyOSVersion, nodes: f.Nodes, tree: tree}, nil
}

// ParseGZIP reads a gzip-compressed catalog.
func ParseGZIP(r io.Reader) (*Catalog, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("catalog: gzip: %w", err)
	}
	defer func() { _ = zr.Close() }()
	return Parse(zr)
}

// Len returns the number of nodes in the catalog.
func (c *Catalog) Len() int { return len(c.nodes) }

// Each calls fn for every entry of the catalog, in no particular order.
// The path is a catalog path: it carries "*" in place of tag values.
func (c *Catalog) Each(fn func(path string, node Node)) {
	for path, node := range c.nodes {
		fn(path, node)
	}
}

// Node returns the entry for a catalog path, one that carries "*" in place of
// tag values. It is a lookup by exact key; to resolve a concrete path use
// Tree.Lookup.
func (c *Catalog) Node(path string) (Node, bool) {
	n, ok := c.nodes[path]
	return n, ok
}

// Tree returns the catalog as a prefix tree.
func (c *Catalog) Tree() *Tree { return c.tree }

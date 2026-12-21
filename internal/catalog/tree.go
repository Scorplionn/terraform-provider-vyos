// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package catalog

import (
	"fmt"
	"sort"
	"strings"
)

// Tree resolves concrete configuration paths against the catalog.
type Tree struct {
	root *treeNode
}

type treeNode struct {
	// children maps a component to the next node. The TagValue key is the
	// slot that accepts any value of a tag node.
	children map[string]*treeNode
	node     Node
	defined  bool
}

func newTree(nodes map[string]Node) (*Tree, error) {
	// Sorted, so that a broken catalog fails with the same message every
	// time.
	paths := make([]string, 0, len(nodes))
	for path := range nodes {
		paths = append(paths, path)
	}
	sort.Strings(paths)

	root := &treeNode{}
	for _, path := range paths {
		n := root
		for _, part := range strings.Split(path, " ") {
			if part == "" {
				return nil, fmt.Errorf("catalog: path %q has an empty component", path)
			}
			if n.children == nil {
				n.children = make(map[string]*treeNode)
			}
			child, ok := n.children[part]
			if !ok {
				child = &treeNode{}
				n.children[part] = child
			}
			n = child
		}
		if n.defined {
			return nil, fmt.Errorf("catalog: duplicate path %q", path)
		}
		n.node, n.defined = nodes[path], true
	}

	// A catalog that contradicts itself would make Lookup guess, so it is
	// rejected here rather than trusted. Slots first: a "*" under the wrong
	// node is the more basic defect.
	for _, path := range paths {
		parts := strings.Split(path, " ")
		for i, part := range parts {
			if part != TagValue {
				continue
			}
			parent := root
			for _, q := range parts[:i] {
				parent = parent.children[q]
			}
			if !parent.defined || parent.node.Kind != KindTag {
				return nil, fmt.Errorf("catalog: %q: %q is used as a tag value but %q is not a tag node",
					path, TagValue, strings.Join(parts[:i], " "))
			}
		}
	}
	for _, path := range paths {
		entry := nodes[path]
		n := root
		for _, part := range strings.Split(path, " ") {
			n = n.children[part]
		}
		switch entry.Kind {
		case KindLeaf, KindMulti, KindValueless:
			if len(n.children) != 0 {
				return nil, fmt.Errorf("catalog: %s node %q has children", entry.Kind, path)
			}
		case KindTag:
			if _, ok := n.children[TagValue]; !ok {
				return nil, fmt.Errorf("catalog: tag node %q has no tag slot", path)
			}
		case KindContainer:
			// May have children, may not.
		default:
			return nil, fmt.Errorf("catalog: %q: unknown kind %q", path, entry.Kind)
		}
	}
	return &Tree{root: root}, nil
}

// Resolution is the outcome of resolving a concrete path.
type Resolution struct {
	// Node is the definition of the node the path ends on. For a path that
	// ends on a value it is the definition of the node that value belongs
	// to.
	Node Node
	// Defined reports whether the path ends on a node the catalog knows.
	Defined bool
	// Canonical is the path with every tag value replaced by "*". A value
	// that ends the path is not part of it.
	Canonical []string
	// OnTagValue reports that the path ends on the value of a tag node, as
	// "ethernet eth0" or "route 10.0.0.0/8" does.
	OnTagValue bool
	// OnMultiValue reports that the path ends on the value of a multi node,
	// as "address 10.0.0.1" does. Whether that is allowed is up to the
	// caller: it is how the CLI addresses one value, and an error as a key
	// of a config tree.
	OnMultiValue bool
}

// UnknownPathError says that the catalog does not describe a path.
type UnknownPathError struct {
	// Path is the path that was resolved.
	Path []string
	// At is the index of the first component the catalog does not know.
	At int
}

func (e *UnknownPathError) Error() string {
	return fmt.Sprintf("path %q is not in the VyOS node catalog (unknown at %q)",
		strings.Join(e.Path, " "), e.Path[e.At])
}

// Lookup resolves a concrete path, such as ["interfaces", "ethernet",
// "eth0", "address"]. A component that matches a child by name takes
// precedence over the value slot of a tag node, which is also how the CLI
// resolves paths.
//
// The error is of type *UnknownPathError.
func (t *Tree) Lookup(path []string) (Resolution, error) {
	n := t.root
	res := Resolution{Canonical: make([]string, 0, len(path))}
	for i, part := range path {
		if part == "" {
			return Resolution{}, &UnknownPathError{Path: path, At: i}
		}
		if child, ok := n.children[part]; ok {
			n = child
			res.Canonical = append(res.Canonical, part)
			continue
		}
		slot, ok := n.children[TagValue]
		if ok {
			last := i == len(path)-1
			res.OnTagValue = last
			if !last {
				res.Canonical = append(res.Canonical, TagValue)
			}
			if last {
				res.Node, res.Defined = n.node, n.defined
				return res, nil
			}
			n = slot
			continue
		}
		if n.defined && n.node.Kind == KindMulti && i == len(path)-1 {
			res.OnMultiValue = true
			res.Node, res.Defined = n.node, true
			return res, nil
		}
		return Resolution{}, &UnknownPathError{Path: path, At: i}
	}
	res.Node, res.Defined = n.node, n.defined
	return res, nil
}

// SplitPath splits a path written the way the CLI shows it, components
// separated by single spaces.
func SplitPath(path string) ([]string, error) {
	parts := strings.Fields(path)
	if len(parts) == 0 {
		return nil, fmt.Errorf("path is empty")
	}
	return parts, nil
}

// JoinPath is the inverse of SplitPath.
func JoinPath(parts []string) string { return strings.Join(parts, " ") }

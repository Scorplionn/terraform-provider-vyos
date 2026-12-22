// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

// Package converge plans the commands that bring the configuration under a
// path to the state a resource declares. Facts come from the router; the
// node catalog tells a multi node shown as a bare string from a leaf.
package converge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
)

// KindOf reports the kind of the node at an absolute path. It may be nil.
type KindOf func(path []string) (kind catalog.Kind, ok bool)

// Facts is the configuration under a path, flattened for comparison. Paths
// are absolute, space-joined the way the CLI shows them.
type Facts struct {
	prefix []string
	// leaves holds a value per leaf.
	leaves map[string]string
	// multis holds the values of a multi node, sorted.
	multis map[string][]string
	// objects holds every node shown as a JSON object with the keys under
	// it, sorted: containers, valueless nodes and tag values alike.
	objects map[string][]string
}

// EmptyFacts is the configuration under path when there is none.
func EmptyFacts(prefix []string) Facts {
	return Facts{prefix: clone(prefix), leaves: map[string]string{}, multis: map[string][]string{}, objects: map[string][]string{}}
}

// ErrUncommitted says the answer is a diff: a commit is still running, or
// one has left the API's session with changes.
var ErrUncommitted = errors.New("the router's answer is a diff of changes not committed yet")

// ParseFacts reads the answer to showConfig for prefix: the node's content
// without the prefix itself. For a tag node, such as "system login user",
// the router answers with the content under the node's own name,
// {"user": {...}}; that wrapper is taken off.
func ParseFacts(prefix []string, raw json.RawMessage, kindOf KindOf) (Facts, error) {
	f := EmptyFacts(prefix)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return f, nil
	}
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return f, fmt.Errorf("configuration under %q: %w", catalog.JoinPath(prefix), err)
	}
	if _, ok := root.(map[string]any); !ok {
		return f, fmt.Errorf("configuration under %q is %s, not a node that has children",
			catalog.JoinPath(prefix), describe(root))
	}
	root = unwrapTag(f.prefix, root, kindOf)
	if err := f.walk(root, f.prefix, kindOf); err != nil {
		return f, err
	}
	return f, nil
}

// unwrapTag returns the content of a tag node answered under its own name.
// Only the catalog can tell a tag node, so without it the answer is taken as is.
func unwrapTag(prefix []string, root any, kindOf KindOf) any {
	if kindOf == nil || len(prefix) == 0 {
		return root
	}
	if kind, ok := kindOf(prefix); !ok || kind != catalog.KindTag {
		return root
	}
	if m, ok := root.(map[string]any); ok && len(m) == 1 {
		if content, ok := m[prefix[len(prefix)-1]].(map[string]any); ok {
			return content
		}
	}
	return root
}

func describe(node any) string {
	switch node.(type) {
	case nil:
		return "empty"
	case string:
		return "a value"
	case []any:
		return "a list of values"
	case bool:
		return "a boolean"
	case float64, json.Number:
		return "a number"
	default:
		return "of an unknown form"
	}
}

func (f *Facts) walk(node any, path []string, kindOf KindOf) error {
	k := catalog.JoinPath(path)
	switch n := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(n))
		for key := range n {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		// While the API's session holds changes not committed yet, showConfig
		// answers a diff, marking node names with +, - or >. Read as nodes,
		// these would be planned for removal.
		for _, key := range keys {
			if strings.HasPrefix(key, "+") || strings.HasPrefix(key, "-") || strings.HasPrefix(key, ">") {
				return fmt.Errorf("%w: it shows %q under %q", ErrUncommitted, key, k)
			}
		}
		// The prefix itself is the resource's path, not a fact about it.
		if len(path) > len(f.prefix) {
			f.objects[k] = keys
		}
		for _, key := range keys {
			child := append(clone(path), key)
			if err := f.walk(n[key], child, kindOf); err != nil {
				return err
			}
		}
	case string:
		if isMulti(kindOf, path) {
			f.multis[k] = []string{n}
		} else {
			f.leaves[k] = n
		}
	case []any:
		values := make([]string, 0, len(n))
		for _, v := range n {
			s, ok := v.(string)
			if !ok {
				return fmt.Errorf("configuration: %s holds %s, want a value", k, describe(v))
			}
			values = append(values, s)
		}
		sort.Strings(values)
		f.multis[k] = values
	default:
		return fmt.Errorf("configuration: %s is %s, want a value, a list of values or a node", k, describe(n))
	}
	return nil
}

func isMulti(kindOf KindOf, path []string) bool {
	if kindOf == nil {
		return false
	}
	kind, ok := kindOf(path)
	return ok && kind == catalog.KindMulti
}

// Leaf returns the value of the leaf at path.
func (f Facts) Leaf(path string) (string, bool) {
	v, ok := f.leaves[path]
	return v, ok
}

// Empty reports whether the router has nothing here at all.
func (f Facts) Empty() bool {
	return len(f.leaves) == 0 && len(f.multis) == 0 && len(f.objects) == 0
}

// Has reports whether a node is configured at path, whatever its form.
func (f Facts) Has(path string) bool {
	return f.hasLeaf(path) || f.hasMulti(path) || f.hasObject(path)
}

func (f Facts) hasLeaf(path string) bool {
	_, ok := f.leaves[path]
	return ok
}

func (f Facts) hasMulti(path string) bool {
	_, ok := f.multis[path]
	return ok
}

func (f Facts) hasObject(path string) bool {
	_, ok := f.objects[path]
	return ok
}

// Under returns every fact strictly under path, sorted.
func (f Facts) Under(path string) []string {
	var out []string
	add := func(k string) {
		if strings.HasPrefix(k, path+" ") {
			out = append(out, k)
		}
	}
	f.EachNode(add)
	sort.Strings(out)
	return out
}

// Object returns the keys under the node at path; ok is false when it is not one.
func (f Facts) Object(path string) ([]string, bool) {
	keys, ok := f.objects[path]
	return keys, ok
}

// Values returns the node's values: a multi node's values, a leaf's one
// value, or a tag node's keys when tag is set.
func (f Facts) Values(path string, tag bool) []string {
	if tag {
		return f.objects[path]
	}
	if v, ok := f.multis[path]; ok {
		return v
	}
	if v, ok := f.leaves[path]; ok {
		return []string{v}
	}
	return nil
}

// EachLeaf calls fn for every leaf.
func (f Facts) EachLeaf(fn func(path, value string)) {
	for k, v := range f.leaves {
		fn(k, v)
	}
}

// EachMulti calls fn for every multi node, with its values.
func (f Facts) EachMulti(fn func(path string, values []string)) {
	for k, v := range f.multis {
		fn(k, v)
	}
}

// EachObject calls fn for every object node with the keys under it.
func (f Facts) EachObject(fn func(path string, keys []string)) {
	for k, v := range f.objects {
		fn(k, v)
	}
}

// EachNode calls fn for every node, in no particular order.
func (f Facts) EachNode(fn func(path string)) {
	for k := range f.leaves {
		fn(k)
	}
	for k := range f.multis {
		fn(k)
	}
	for k := range f.objects {
		fn(k)
	}
}

// Within returns the facts under prefix, leaving out ignored paths and the
// prefix itself; an empty prefix is the whole configuration.
func (f Facts) Within(prefix []string, ignore []string) Facts {
	w := EmptyFacts(prefix)
	base := catalog.JoinPath(prefix) + " "
	keep := func(path string) bool {
		if len(prefix) > 0 && !strings.HasPrefix(path, base) {
			return false
		}
		return !underAny(path, ignore)
	}
	for k, v := range f.leaves {
		if keep(k) {
			w.leaves[k] = v
		}
	}
	for k, v := range f.multis {
		if keep(k) {
			w.multis[k] = v
		}
	}
	for k, v := range f.objects {
		if keep(k) {
			w.objects[k] = v
		}
	}
	return w
}

// underAny reports whether path equals or lies under one of the bases.
func underAny(path string, bases []string) bool {
	for _, b := range bases {
		if path == b || strings.HasPrefix(path, b+" ") {
			return true
		}
	}
	return false
}

// clone copies a path, so that appending to it touches nothing else.
func clone(path []string) []string { return append([]string(nil), path...) }

// split is the inverse of catalog.JoinPath for components without spaces.
func split(path string) []string { return strings.Split(path, " ") }

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func contains(values []string, v string) bool {
	for _, x := range values {
		if x == v {
			return true
		}
	}
	return false
}

func sortedUnique(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	uniq := out[:0]
	for i, v := range out {
		if i == 0 || out[i-1] != v {
			uniq = append(uniq, v)
		}
	}
	return uniq
}

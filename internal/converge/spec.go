// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package converge

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
)

// Mode is how much of the configuration under Path a resource owns.
type Mode string

const (
	// Declared: the resource owns the nodes it declares and nothing else.
	// What else the router has under Path is not its business.
	Declared Mode = "declared"
	// Subtree: the resource owns everything under Path. What it does not
	// declare is removed.
	Subtree Mode = "subtree"
)

// ParseMode reads Mode from its name; the empty name is Declared.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case "", Declared:
		return Declared, nil
	case Subtree:
		return Subtree, nil
	}
	return "", fmt.Errorf("mode %q: want %q or %q", s, Declared, Subtree)
}

// Spec is what a resource declares about the configuration under Path.
// The keys of Values, Lists and Flags and the entries of Ignore are paths
// relative to Path, written the way the CLI shows them.
type Spec struct {
	Mode Mode
	// Path is the node the resource is about, such as ["system"]. It may
	// be empty for the whole configuration.
	Path []string
	// Values holds, per node, the one value it must carry: the value of a
	// leaf, or the one value of a multi node, which makes the node carry
	// that value alone. The empty value asks only for the node to exist.
	Values map[string]string
	// Lists holds, per multi node, the complete set of its values, or, per
	// tag node, the complete set of its values, each of which is a node.
	Lists map[string][]string
	// Flags holds the nodes that must exist and carry no value of their
	// own. A node that has children on the router keeps them: a flag is a
	// claim on existence, not on contents.
	Flags map[string]bool
	// Drop holds the nodes the resource once set by a value it no longer
	// has, as a write-only secret: whatever they carry now, they are not
	// the resource's any more, and go when they are there. A node that is
	// declared otherwise is left to that declaration.
	Drop map[string]bool
	// WriteOnly holds the paths of the write-only secrets, which are sent
	// and never compared: the router rewrites or drops such a value when it
	// commits. They are declared all the same, so that what the router put
	// where they were is told from what is nobody's; see rewritten.
	WriteOnly []string
	// Ignore holds paths that are not the resource's to touch: in Subtree
	// mode they are left alone, and so are the nodes they are under.
	Ignore [][]string
}

// managed is a Spec with every path resolved against Path, so that the
// plan for one declaration is always the same.
type managed struct {
	mode   Mode
	prefix []string
	// The paths below are absolute. Values with an empty value are flags.
	values map[string]string
	lists  map[string][]string
	flags  map[string]bool
	drop   map[string]bool
	wo     []string
	ignore []string
}

func (s Spec) resolve() (*managed, error) {
	m := &managed{
		mode:   s.Mode,
		prefix: clone(s.Path),
		values: map[string]string{},
		lists:  map[string][]string{},
		flags:  map[string]bool{},
		drop:   map[string]bool{},
	}
	if m.mode == "" {
		m.mode = Declared
	}
	if _, err := ParseMode(string(m.mode)); err != nil {
		return nil, err
	}

	abs := func(what, rel string) (string, error) {
		parts, err := catalog.SplitPath(rel)
		if err != nil {
			return "", fmt.Errorf("%s %q: %w", what, rel, err)
		}
		return catalog.JoinPath(append(clone(m.prefix), parts...)), nil
	}
	seen := map[string]string{}
	claim := func(path, group string) error {
		if was, ok := seen[path]; ok {
			return fmt.Errorf("%s is declared in both %s and %s", path, was, group)
		}
		seen[path] = group
		return nil
	}

	for _, rel := range sortedKeys(s.Values) {
		path, err := abs("values", rel)
		if err != nil {
			return nil, err
		}
		if err := claim(path, "values"); err != nil {
			return nil, err
		}
		if s.Values[rel] == "" {
			m.flags[path] = true
		} else {
			m.values[path] = s.Values[rel]
		}
	}
	for _, rel := range sortedKeys(s.Lists) {
		path, err := abs("lists", rel)
		if err != nil {
			return nil, err
		}
		if err := claim(path, "lists"); err != nil {
			return nil, err
		}
		for _, v := range s.Lists[rel] {
			// The values of a multi node are values of their own, and may
			// have spaces in them. The values of a tag node are names of
			// nodes: the catalog's check refuses those with spaces in them.
			if strings.TrimSpace(v) == "" {
				return nil, fmt.Errorf("lists %q: %q is not one value", rel, v)
			}
		}
		m.lists[path] = sortedUnique(s.Lists[rel])
	}
	for _, rel := range sortedKeys(s.Flags) {
		if !s.Flags[rel] {
			continue
		}
		path, err := abs("flags", rel)
		if err != nil {
			return nil, err
		}
		if err := claim(path, "flags"); err != nil {
			return nil, err
		}
		m.flags[path] = true
	}
	for _, rel := range sortedKeys(s.Drop) {
		if !s.Drop[rel] {
			continue
		}
		path, err := abs("drop", rel)
		if err != nil {
			return nil, err
		}
		m.drop[path] = true
	}
	for _, rel := range s.WriteOnly {
		path, err := abs("write-only", rel)
		if err != nil {
			return nil, err
		}
		if !contains(m.wo, path) {
			m.wo = append(m.wo, path)
		}
	}
	sort.Strings(m.wo)
	for _, rel := range s.Ignore {
		path, err := abs("ignore", catalog.JoinPath(rel))
		if err != nil {
			return nil, err
		}
		if !contains(m.ignore, path) {
			m.ignore = append(m.ignore, path)
		}
	}

	// A dropped node that is declared, or that has something declared under
	// it, is left to that declaration: taking it would take that too. What
	// is declared above it is no reason: the flag a login user is, say,
	// loses nothing by the password under it going.
	declared := m.declared()
	for d := range m.drop {
		if contains(declared, d) || firstUnder(declared, d) != "" {
			delete(m.drop, d)
		}
	}

	if err := m.check(); err != nil {
		return nil, err
	}
	return m, nil
}

// check rejects a declaration that contradicts itself, before the router
// is asked anything.
func (m *managed) check() error {
	declared := m.declared()

	// A node that carries a value has nothing declared under it.
	for _, withValue := range []map[string]string{m.values} {
		for k := range withValue {
			if under := firstUnder(declared, k); under != "" {
				return fmt.Errorf("%s is declared with a value, and %s is declared under it; a node either has a value or children", k, under)
			}
		}
	}
	// What is declared under a list starts with one of its values: the
	// values of a tag node are nodes.
	for k, want := range m.lists {
		for _, under := range allUnder(declared, k) {
			value, _, _ := strings.Cut(strings.TrimPrefix(under, k+" "), " ")
			if !contains(want, value) {
				return fmt.Errorf("%s is declared under %s, but %s is not among the values declared for it", under, k, value)
			}
		}
	}
	// What is ignored is not declared, save for what is under a flag: a
	// flag claims the existence of a node, not its contents.
	for _, ig := range m.ignore {
		for k := range m.values {
			if k == ig || strings.HasPrefix(k, ig+" ") {
				return fmt.Errorf("%s is declared with a value, but %s is ignored", k, ig)
			}
		}
		for k := range m.lists {
			if k == ig || strings.HasPrefix(k, ig+" ") {
				return fmt.Errorf("%s is declared as a list, but %s is ignored", k, ig)
			}
		}
		for k := range m.flags {
			if k == ig || strings.HasPrefix(k, ig+" ") {
				return fmt.Errorf("%s is declared as a flag, but %s is ignored", k, ig)
			}
		}
	}
	return nil
}

// declared returns every declared path, sorted: the write-only secrets
// with the rest, for they are the resource's claim on their nodes too.
func (m *managed) declared() []string {
	all := append([]string{}, m.wo...)
	for k := range m.values {
		all = append(all, k)
	}
	for k := range m.lists {
		all = append(all, k)
	}
	for k := range m.flags {
		all = append(all, k)
	}
	sort.Strings(all)
	return all
}

// firstUnder returns the first of the sorted paths that lies strictly
// under base, or "".
func firstUnder(sorted []string, base string) string {
	for _, p := range sorted {
		if strings.HasPrefix(p, base+" ") {
			return p
		}
	}
	return ""
}

func allUnder(sorted []string, base string) []string {
	var out []string
	for _, p := range sorted {
		if strings.HasPrefix(p, base+" ") {
			out = append(out, p)
		}
	}
	return out
}

// relative turns an absolute path under the prefix back into the form the
// Spec uses.
func (m *managed) relative(path string) string {
	if len(m.prefix) == 0 {
		return path
	}
	return strings.TrimPrefix(path, catalog.JoinPath(m.prefix)+" ")
}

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
	// Declared: the resource owns only the nodes it declares.
	Declared Mode = "declared"
	// Subtree: the resource owns everything under Path; undeclared nodes
	// are removed.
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

// Spec is what a resource declares about the configuration under Path. The
// map keys and Ignore entries are paths relative to Path, space-joined.
type Spec struct {
	Mode Mode
	// Path is the node the resource is about, such as ["system"]; empty
	// means the whole configuration.
	Path []string
	// Values holds, per node, the one value it must carry (leaf or multi).
	// The empty value only asks for the node to exist.
	Values map[string]string
	// Lists holds the complete set of values of a multi node, or of a tag
	// node, whose values are nodes.
	Lists map[string][]string
	// Flags holds the nodes that must exist and carry no value. Children on
	// the router are kept: a flag claims existence, not contents.
	Flags map[string]bool
	// Drop holds nodes once set as write-only secrets: they go when
	// present, whatever they carry now. Nodes declared otherwise are left
	// to that declaration.
	Drop map[string]bool
	// WriteOnly holds the paths of write-only secrets: sent, never
	// compared, since the router rewrites or drops the value on commit.
	// See rewritten.
	WriteOnly []string
	// Ignore holds paths to leave alone in Subtree mode, with everything
	// under them.
	Ignore [][]string
}

// managed is a Spec with every path resolved against Path.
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
			// Multi values may contain spaces; tag values are node names and
			// may not.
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

	// A dropped node that is declared, or has something declared under it,
	// is left to that declaration: deleting it would delete that too.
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

// check rejects a self-contradictory declaration before any router call.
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
	// Anything declared under a list starts with one of its values.
	for k, want := range m.lists {
		for _, under := range allUnder(declared, k) {
			value, _, _ := strings.Cut(strings.TrimPrefix(under, k+" "), " ")
			if !contains(want, value) {
				return fmt.Errorf("%s is declared under %s, but %s is not among the values declared for it", under, k, value)
			}
		}
	}
	// An ignored path is not declared, except under a flag.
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

// declared returns every declared path, sorted, write-only secrets included.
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

// firstUnder returns the first sorted path strictly under base, or "".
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

// relative turns an absolute path back into the Spec's relative form.
func (m *managed) relative(path string) string {
	if len(m.prefix) == 0 {
		return path
	}
	return strings.TrimPrefix(path, catalog.JoinPath(m.prefix)+" ")
}

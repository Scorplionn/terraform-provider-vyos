// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package converge

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
)

// Issue is a declared path the catalog has something against.
type Issue struct {
	// Path is the declared path, relative to Path.
	Path string
	// Message says what is wrong with it.
	Message string
}

func (i Issue) String() string { return i.Path + " " + i.Message }

// TreeKindOf is a KindOf that answers from a catalog.
func TreeKindOf(tree *catalog.Tree) KindOf {
	return func(path []string) (catalog.Kind, bool) {
		res, err := tree.Lookup(path)
		if err != nil || !res.Defined || res.OnTagValue || res.OnMultiValue {
			return "", false
		}
		return res.Node.Kind, true
	}
}

// Validate checks the declared paths against the catalog. It reports what
// the catalog knows; whether that is an error or a warning is for the
// caller to say, for a catalog of another image version may simply not
// know a node yet. A path that is not a path at all is left to the Spec's
// own check.
func Validate(s Spec, tree *catalog.Tree) []Issue {
	var issues []Issue
	add := func(rel, msg string) { issues = append(issues, Issue{rel, msg}) }

	// resolve follows a declared path through the catalog. ok is false
	// when it does not lead to a node, which is reported on the way. A
	// path that ends on the value of a tag node is how flags ask for that
	// node to exist; for the others it is a mistake.
	resolve := func(rel string, tagValueOK bool) (res catalog.Resolution, ok bool) {
		parts, err := catalog.SplitPath(rel)
		if err != nil {
			return res, false
		}
		res, err = tree.Lookup(append(clone(s.Path), parts...))
		if err != nil {
			add(rel, err.Error())
			return res, false
		}
		if res.OnTagValue && tagValueOK {
			return res, true
		}
		last, parent := parts[len(parts)-1], catalog.JoinPath(parts[:len(parts)-1])
		switch {
		case res.OnTagValue:
			add(rel, fmt.Sprintf("ends with %q, a value of the tag node %q: a tag node has no value of its own. "+
				"Ask for it to exist in flags, or list the values of %q in lists", last, parent, parent))
			return res, false
		case res.OnMultiValue:
			add(rel, fmt.Sprintf("ends with %q, a value of the multi node %q: the value belongs in values or lists, not in the path",
				last, parent))
			return res, false
		}
		return res, true
	}
	// ofKind reports a node that is not of a kind the group takes. For a
	// path ending on a tag value the node is the tag node itself.
	ofKind := func(rel string, res catalog.Resolution, ok bool, kinds ...catalog.Kind) {
		if ok && !slices.Contains(kinds, res.Node.Kind) {
			add(rel, "is a "+string(res.Node.Kind)+" node"+kindAdvice[res.Node.Kind])
		}
	}

	for _, rel := range sortedKeys(s.Values) {
		if s.Values[rel] != "" {
			res, ok := resolve(rel, false)
			ofKind(rel, res, ok, catalog.KindLeaf, catalog.KindMulti)
		}
	}
	for _, rel := range sortedKeys(s.Lists) {
		res, ok := resolve(rel, false)
		ofKind(rel, res, ok, catalog.KindMulti, catalog.KindTag)
		// The value of a tag node is the name of a node, and is written
		// into the path: a space in it would split the path.
		if ok && res.Node.Kind == catalog.KindTag {
			for _, v := range s.Lists[rel] {
				if strings.ContainsFunc(v, unicode.IsSpace) {
					add(rel, fmt.Sprintf("lists the tag value %q, which has whitespace in it: a tag value is one component of the path", v))
				}
			}
		}
	}
	for _, rel := range sortedKeys(s.Flags) {
		if s.Flags[rel] {
			resolve(rel, true)
		}
	}
	for _, ignored := range s.Ignore {
		resolve(catalog.JoinPath(ignored), true)
	}
	sort.Slice(issues, func(i, j int) bool { return issues[i].Path < issues[j].Path })
	return issues
}

// kindAdvice says where a node of the kind belongs.
var kindAdvice = map[catalog.Kind]string{
	catalog.KindLeaf:      ": its value belongs in values",
	catalog.KindMulti:     ": its values belong in lists",
	catalog.KindValueless: ": it has no value of its own. Ask for it to exist in flags",
	catalog.KindContainer: ": it has no value of its own. Ask for it to exist in flags",
	catalog.KindTag:       ": it has no value of its own. Its values are nodes: list them in lists, or ask for one to exist in flags",
}

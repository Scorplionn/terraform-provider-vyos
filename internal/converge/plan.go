// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package converge

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyosapi"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyossecret"
)

// Change is one command for the router and the reason for it.
type Change struct {
	Operation vyosapi.Operation
	Reason    string
}

// String writes the change the way the CLI shows the command.
func (c Change) String() string {
	parts := append([]string{c.Operation.Op}, c.Operation.Path...)
	if c.Operation.Value != "" {
		parts = append(parts, c.Operation.Value)
	}
	return strings.Join(parts, " ")
}

// Plan is the set of commands for the router. Deletes come before Sets: a
// changed node is removed and set again.
type Plan struct {
	Deletes []Change
	Sets    []Change
	// Notes say what the plan leaves alone on purpose.
	Notes []string
}

// Empty reports whether the router already is in the declared state.
func (p Plan) Empty() bool { return len(p.Deletes) == 0 && len(p.Sets) == 0 }

// Operations is the plan as one configure request: deletes then sets,
// sorted by path so a parent comes before its children.
func (p Plan) Operations() []vyosapi.Operation {
	ops := make([]vyosapi.Operation, 0, len(p.Deletes)+len(p.Sets))
	for _, c := range p.Deletes {
		ops = append(ops, c.Operation)
	}
	for _, c := range p.Sets {
		ops = append(ops, c.Operation)
	}
	return ops
}

// Explain lists every command with its reason, for logs and errors.
func (p Plan) Explain() []string {
	out := make([]string, 0, len(p.Deletes)+len(p.Sets)+len(p.Notes))
	for _, c := range p.Deletes {
		out = append(out, fmt.Sprintf("%s (%s)", c, c.Reason))
	}
	for _, c := range p.Sets {
		out = append(out, fmt.Sprintf("%s (%s)", c, c.Reason))
	}
	return append(out, p.Notes...)
}

// collector builds a Plan without repeating a command.
type collector struct {
	plan Plan
	seen map[string]bool
	// taken are the nodes whose deletion was planned whole, everything
	// under them included.
	taken []string
}

func newCollector() *collector { return &collector{seen: map[string]bool{}} }

func (c *collector) add(side *[]Change, op vyosapi.Operation, reason string) {
	id := op.Op + "\x00" + catalog.JoinPath(op.Path) + "\x00" + op.Value
	if c.seen[id] {
		return
	}
	c.seen[id] = true
	*side = append(*side, Change{Operation: op, Reason: reason})
}

func (c *collector) delete(op vyosapi.Operation, reason string) { c.add(&c.plan.Deletes, op, reason) }
func (c *collector) set(op vyosapi.Operation, reason string)    { c.add(&c.plan.Sets, op, reason) }

// take plans deletion of node k whole, everything under it included. Nodes
// under an already taken node, and deletes planned under k, are dropped:
// deleting the parent covers them, and send order is not tree order.
func (c *collector) take(k, reason string) {
	for _, t := range c.taken {
		if strings.HasPrefix(k, t+" ") {
			return
		}
	}
	kept := c.plan.Deletes[:0]
	for _, ch := range c.plan.Deletes {
		if _, under := strings.CutPrefix(catalog.JoinPath(ch.Operation.Path), k+" "); !under {
			kept = append(kept, ch)
		}
	}
	c.plan.Deletes = kept
	c.taken = append(c.taken, k)
	c.delete(deleteNode(k), reason)
}

// remove deletes each node not covered by a deletion above it and with no
// ignored node under it; such a node stays.
func (c *collector) remove(nodes, ignore []string, reason string) {
	// Sorted, so that a node comes before everything under it.
	sort.Strings(nodes)
	var top []string
	for _, k := range nodes {
		if underAny(k, top) || shelters(k, ignore) {
			continue
		}
		top = append(top, k)
		c.delete(deleteNode(k), reason)
	}
}

func (c *collector) done() Plan {
	c.plan.Deletes = outermost(c.plan.Deletes)
	sort.Slice(c.plan.Deletes, func(i, j int) bool { return c.plan.Deletes[i].String() < c.plan.Deletes[j].String() })
	sort.Slice(c.plan.Sets, func(i, j int) bool { return c.plan.Sets[i].String() < c.plan.Sets[j].String() })
	return c.plan
}

// outermost leaves out the deletions of what goes with a node above it: a
// secret's node, say, under a node nobody declares any more. The router has
// nothing there to delete once the node above is gone.
func outermost(deletes []Change) []Change {
	paths := map[string]bool{}
	for _, d := range deletes {
		paths[catalog.JoinPath(d.Operation.Path)] = true
	}
	var out []Change
	for _, d := range deletes {
		covered := false
		for i := 1; i < len(d.Operation.Path) && !covered; i++ {
			covered = paths[catalog.JoinPath(d.Operation.Path[:i])]
		}
		if !covered {
			out = append(out, d)
		}
	}
	return out
}

// shelters reports whether an ignored path lies strictly under k.
func shelters(k string, ignore []string) bool {
	for _, ig := range ignore {
		if strings.HasPrefix(ig, k+" ") {
			return true
		}
	}
	return false
}

func setNode(path string) vyosapi.Operation {
	return vyosapi.Operation{Op: "set", Path: split(path)}
}

func setValue(path, value string) vyosapi.Operation {
	return vyosapi.Operation{Op: "set", Path: split(path), Value: value}
}

func deleteNode(path string) vyosapi.Operation {
	return vyosapi.Operation{Op: "delete", Path: split(path)}
}

func deleteValue(path, value string) vyosapi.Operation {
	return vyosapi.Operation{Op: "delete", Path: append(split(path), value)}
}

// Check rejects a self-contradictory or unownable declaration without any
// router call.
func Check(s Spec) error {
	m, err := s.resolve()
	if err != nil {
		return err
	}
	return refused(m)
}

// CheckContents is Check for a declaration whose path is not known yet (at
// validate, or a path computed from values known only at apply). What it
// declares is checked; where it is - and so whether it would own the whole
// configuration - waits for the path, since an unknown path is not the empty
// one.
func CheckContents(s Spec) error {
	_, err := s.resolve()
	return err
}

// Diff says what has to be done so that the router matches the Spec.
func Diff(s Spec, f Facts, kindOf KindOf) (Plan, error) {
	m, err := s.resolve()
	if err != nil {
		return Plan{}, err
	}
	if err := refused(m); err != nil {
		return Plan{}, err
	}
	return m.diff(f, kindOf)
}

// refused rejects a declaration the provider will not own.
func refused(m *managed) error {
	// Owning the whole configuration would let delete take the API's keys
	// off the router.
	if m.mode == Subtree && len(m.prefix) == 0 {
		return fmt.Errorf("the whole configuration cannot be owned in subtree mode: taking the resource away would take the API's keys off the router with everything else, and with them the way back in; " +
			"own a part of the configuration, or declare the nodes under the root in declared mode")
	}
	return nil
}

func (m *managed) diff(f Facts, kindOf KindOf) (Plan, error) {
	c := newCollector()
	f = f.Within(m.prefix, m.ignore)
	declared := m.declared()

	// Dropped write-only secrets go with the hash the router made of them.
	for _, k := range sortedKeys(m.drop) {
		if f.Has(k) && !m.makes(k) {
			c.take(k, "no longer a write-only secret")
		}
	}
	for _, k := range m.rewritten(f, declared, sortedKeys(m.drop)) {
		c.take(k, "what the router made of a write-only secret")
	}

	for _, k := range sortedKeys(m.values) {
		want := m.values[k]
		if old, ok := f.leaves[k]; ok && old == want {
			continue
		}
		switch {
		case f.hasMulti(k):
			// The resource owns the node's values, as a set of one.
			have := f.multis[k]
			for _, x := range have {
				if x != want {
					c.delete(deleteValue(k, x), "no longer declared")
				}
			}
			if !contains(have, want) {
				c.set(setValue(k, want), "declared value")
			}
		case f.hasLeaf(k):
			old := f.leaves[k]
			// Setting replaces a leaf's value, but on a multi node shown as
			// a bare string it would leave both values; delete the node
			// first unless the catalog says leaf.
			if !kindIs(kindOf, k, catalog.KindLeaf) {
				c.delete(deleteNode(k), "replaced")
			}
			c.set(setValue(k, want), "declared value, was "+old)
		default:
			c.set(setValue(k, want), "declared value")
		}
	}

	for _, k := range sortedKeys(m.lists) {
		want := m.lists[k]
		tag := ListIsTag(k, f, kindOf)
		have := f.Values(k, tag)
		for _, x := range have {
			if !contains(want, x) {
				c.delete(deleteOf(k, x, tag), "no longer declared")
			}
		}
		for _, x := range want {
			if !contains(have, x) {
				c.set(setOf(k, x, tag), "declared")
			}
		}
	}

	for _, k := range sortedKeys(m.flags) {
		if !f.Has(k) {
			c.set(setNode(k), "declared, missing")
		}
	}

	if m.mode == Subtree {
		c.remove(m.foreign(f, declared), m.ignore, "not declared")
	}
	return c.done(), nil
}

// Removal takes the Spec off the router, leaving what was never the
// resource's; unownable declarations are refused as in Check.
func Removal(s Spec, f Facts, kindOf KindOf) (Plan, error) {
	m, err := s.resolve()
	if err != nil {
		return Plan{}, err
	}
	if err := refused(m); err != nil {
		return Plan{}, err
	}
	return m.removal(f, kindOf, "resource removed")
}

// Update plans a change of declaration in one commit: dropped nodes go
// first, then the diff. In Subtree mode the diff alone suffices.
func Update(before, now Spec, f Facts, kindOf KindOf) (Plan, error) {
	n, err := now.resolve()
	if err != nil {
		return Plan{}, err
	}
	if err := refused(n); err != nil {
		return Plan{}, err
	}
	plan, err := n.diff(f, kindOf)
	if err != nil || n.mode == Subtree {
		return plan, err
	}
	b, err := before.resolve()
	if err != nil {
		return Plan{}, err
	}
	gone, err := retire(b, n).removal(f, kindOf, "no longer declared")
	if err != nil {
		return Plan{}, err
	}
	return together(gone, plan), nil
}

// retire is what before declared and now does not; nodes still declared,
// or still needed as parents, are kept.
func retire(before, now *managed) *managed {
	r := &managed{
		mode:   Declared,
		prefix: clone(now.prefix),
		values: map[string]string{},
		lists:  map[string][]string{},
		flags:  map[string]bool{},
		drop:   map[string]bool{},
		ignore: now.ignore,
	}
	declared := now.declared()
	// A node still needed as a parent of declared paths stays.
	stillNeeded := func(k string) bool {
		return contains(declared, k) || firstUnder(declared, k) != ""
	}
	for k, v := range before.values {
		if !stillNeeded(k) {
			r.values[k] = v
		}
	}
	for k, v := range before.lists {
		if !stillNeeded(k) {
			r.lists[k] = v
		}
	}
	for k := range before.flags {
		if !stillNeeded(k) {
			r.flags[k] = true
		}
	}
	// A write-only secret goes with what the router made of it, sent now
	// or not.
	for k := range before.drop {
		if !stillNeeded(k) && firstUnder(declared, k) == "" && !now.replaces(k, declared) {
			r.drop[k] = true
		}
	}
	for _, k := range before.wo {
		if !stillNeeded(k) && !now.replaces(k, declared) {
			r.drop[k] = true
		}
	}
	return r
}

// together merges the two plans, deletes first, with no command twice.
func together(gone, next Plan) Plan {
	p := Plan{
		Sets:  next.Sets,
		Notes: append(append([]string{}, gone.Notes...), next.Notes...),
	}
	seen := map[string]bool{}
	for _, c := range append(gone.Deletes, next.Deletes...) {
		id := c.Operation.Op + " " + catalog.JoinPath(c.Operation.Path)
		if seen[id] {
			continue
		}
		seen[id] = true
		p.Deletes = append(p.Deletes, c)
	}
	p.Deletes = outermost(p.Deletes)
	return p
}

// removal is Removal for a managed spec; reason says why nodes go.
func (m *managed) removal(f Facts, kindOf KindOf, reason string) (Plan, error) {
	c := newCollector()
	f = f.Within(m.prefix, m.ignore)

	if m.mode == Subtree {
		// Nothing to spare under the path: delete the path whole, one command.
		var all []string
		f.EachNode(func(k string) { all = append(all, k) })
		if len(m.prefix) > 0 && len(m.ignore) == 0 && len(all) > 0 {
			c.delete(deleteNode(catalog.JoinPath(m.prefix)), reason)
			return c.done(), nil
		}
		c.remove(all, m.ignore, reason)
		return c.done(), nil
	}

	// gone holds every fact the plan takes off the router.
	gone := map[string]bool{}
	take := func(k string) {
		c.take(k, reason)
		gone[k] = true
		for _, under := range f.Under(k) {
			gone[under] = true
		}
	}
	declared := m.declared()
	for _, k := range sortedKeys(m.values) {
		if f.Has(k) {
			take(k)
		}
	}
	for _, k := range sortedKeys(m.lists) {
		if ListIsTag(k, f, kindOf) {
			// Only the listed values go; the tag node itself stays.
			for _, x := range m.lists[k] {
				if child := k + " " + x; f.Has(child) {
					take(child)
				}
			}
			continue
		}
		if f.Has(k) {
			take(k)
		}
	}

	// Dropped write-only secrets and the hash the router made of them go,
	// before the flags.
	for _, k := range sortedKeys(m.drop) {
		if f.Has(k) {
			take(k)
		}
	}
	for _, k := range m.rewritten(f, declared, sortedKeys(m.drop)) {
		take(k)
	}
	// A node left with nothing under it goes too; deepest first.
	objects := make([]string, 0, len(f.objects))
	for o := range f.objects {
		objects = append(objects, o)
	}
	sort.Slice(objects, func(i, j int) bool { return strings.Count(objects[i], " ") > strings.Count(objects[j], " ") })
	for _, o := range objects {
		under := f.Under(o)
		if gone[o] || len(under) == 0 {
			continue
		}
		left := false
		for _, u := range under {
			if !gone[u] {
				left = true
				break
			}
		}
		if !left {
			gone[o] = true
		}
	}

	// A flag goes only when nothing under it stays; deepest first.
	flags := sortedKeys(m.flags)
	sort.Slice(flags, func(i, j int) bool { return strings.Count(flags[i], " ") > strings.Count(flags[j], " ") })
	for _, k := range flags {
		if !f.Has(k) {
			continue
		}
		stays := ""
		for _, under := range f.Under(k) {
			if !gone[under] {
				stays = under
				break
			}
		}
		if stays != "" {
			c.plan.Notes = append(c.plan.Notes, fmt.Sprintf("%s is left in place: %s under it is not this resource's", k, stays))
			continue
		}
		take(k)
	}
	return c.done(), nil
}

// Observed is the Spec's part of the configuration as the router has it;
// it goes into state. Missing nodes are absent, their lists empty.
type Observed struct {
	Values map[string]string
	Lists  map[string][]string
	Flags  map[string]bool
	// Foreign lists, relative to Path, the nodes Subtree mode removes at
	// the next apply; empty in Declared mode.
	Foreign []string
}

// Observe reports the Spec's nodes as they are on the router.
func Observe(s Spec, f Facts, kindOf KindOf) (Observed, error) {
	m, err := s.resolve()
	if err != nil {
		return Observed{}, err
	}
	f = f.Within(m.prefix, m.ignore)
	o := Observed{Values: map[string]string{}, Lists: map[string][]string{}, Flags: map[string]bool{}}
	for _, k := range sortedKeys(m.values) {
		if v, ok := f.leaves[k]; ok {
			o.Values[m.relative(k)] = v
		} else if have, ok := f.multis[k]; ok && len(have) == 1 {
			o.Values[m.relative(k)] = have[0]
		}
	}
	for _, k := range sortedKeys(m.lists) {
		o.Lists[m.relative(k)] = f.Values(k, ListIsTag(k, f, kindOf))
	}
	for _, k := range sortedKeys(m.flags) {
		if f.Has(k) {
			o.Flags[m.relative(k)] = true
		}
	}
	if m.mode == Subtree {
		c := newCollector()
		c.remove(m.foreign(f, m.declared()), m.ignore, "")
		for _, d := range c.plan.Deletes {
			o.Foreign = append(o.Foreign, m.relative(catalog.JoinPath(d.Operation.Path)))
		}
	}
	return o, nil
}

// Unshown returns, relative to Path, what an update from before to now
// removes that neither the change of the description nor foreign, the nodes
// already recorded as undeclared, shows: configuration before never declared,
// having ignored it or left it alone in Declared mode. Whole nodes are
// compared by what is under them, as a removal is planned at the topmost
// node: of a rule whose every line was declared, only the rule is removed.
func Unshown(before, now Spec, foreign []string, f Facts, kindOf KindOf) ([]string, error) {
	// Everything before did not declare, ignored or not, whatever its mode.
	before.Mode, before.Ignore = Subtree, nil
	never, err := Observe(before, f, kindOf)
	if err != nil {
		return nil, err
	}
	removed, err := Observe(now, f, kindOf)
	if err != nil {
		return nil, err
	}
	var out []string
	add := func(k string) {
		if !underAny(k, foreign) && !underAny(k, out) {
			out = append(out, k)
		}
	}
	for _, k := range removed.Foreign {
		if underAny(k, never.Foreign) {
			add(k)
			continue
		}
		// The node was declared in part: name the parts that were not.
		for _, n := range never.Foreign {
			if strings.HasPrefix(n, k+" ") {
				add(n)
			}
		}
	}
	return out, nil
}

// ListIsTag reports whether the node at k is a tag node, whose values are
// nodes. The catalog decides; without it a node whose children are all
// nodes counts as a tag node, a childless one as a multi node.
func ListIsTag(k string, f Facts, kindOf KindOf) bool {
	if kindOf != nil {
		if kind, ok := kindOf(split(k)); ok {
			return kind == catalog.KindTag
		}
	}
	keys, ok := f.objects[k]
	if !ok || len(keys) == 0 || f.hasLeaf(k) || f.hasMulti(k) {
		return false
	}
	for _, key := range keys {
		if _, ok := f.objects[k+" "+key]; !ok {
			return false
		}
	}
	return true
}

// foreign returns the nodes under Path that the declaration does not cover.
func (m *managed) foreign(f Facts, declared []string) []string {
	var out []string
	// What the router made of the write-only secrets is not foreign.
	made := m.rewritten(f, declared, m.secrets())
	for k, v := range f.leaves {
		// A secret the router keeps where it was set is declared, though its
		// value is compared with nothing.
		if underAny(k, made) || contains(m.wo, k) {
			continue
		}
		if _, mine := m.values[k]; mine {
			continue
		}
		if want, mine := m.lists[k]; mine && contains(want, v) {
			continue
		}
		if _, mine := m.flags[k]; mine {
			continue
		}
		out = append(out, k)
	}
	for k := range f.multis {
		if _, mine := m.lists[k]; !mine && !contains(m.wo, k) {
			out = append(out, k)
		}
	}
	for k := range f.objects {
		if !m.keepsObject(k, declared) {
			out = append(out, k)
		}
	}
	return out
}

// keepsObject reports whether a node under Path is not foreign.
func (m *managed) keepsObject(k string, declared []string) bool {
	if m.flags[k] {
		return true
	}
	// A tag node is there for the values declared for it.
	if _, listed := m.lists[k]; listed {
		return true
	}
	// A node that a declared path runs through is needed by that path.
	if firstUnder(declared, k) != "" {
		return true
	}
	// A listed tag node keeps the values in its list.
	parts := split(k)
	for i := range parts {
		parent := strings.Join(parts[:i], " ")
		want, listed := m.lists[parent]
		if listed && contains(want, parts[i]) {
			return true
		}
	}
	return false
}

// makes reports whether k is where the router puts what it makes of a
// write-only secret declared now: the encrypted-password beside a
// plaintext-password. Such a node is the secret's, whoever declared it before.
func (m *managed) makes(k string) bool {
	for _, p := range m.wo {
		name := p[strings.LastIndex(p, " ")+1:]
		if hash, known := vyossecret.Beside(name); known && strings.TrimSuffix(p, name)+hash == k {
			return true
		}
	}
	return false
}

// replaces reports whether what is declared now takes the place of the
// write-only secret once set at k: the same password under the other of its
// two names. Nothing of it is to be taken away then, or every commit would
// take what the same commit sets.
func (m *managed) replaces(k string, declared []string) bool {
	if m.makes(k) {
		return true
	}
	name := k[strings.LastIndex(k, " ")+1:]
	hash, known := vyossecret.Beside(name)
	return known && contains(declared, strings.TrimSuffix(k, name)+hash)
}

// secrets lists the write-only secret paths: those sent now and those
// dropped earlier.
func (m *managed) secrets() []string {
	return append(append([]string{}, m.wo...), sortedKeys(m.drop)...)
}

// rewritten returns what the router made of the write-only secrets at
// paths. A secret the commit removes, as plaintext-password, leaves a hash
// under its node; the node goes whole when the hash is alone under it, the
// hash alone otherwise. A secret the router keeps where it was is not
// rewritten.
func (m *managed) rewritten(f Facts, declared, paths []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range paths {
		name := p[strings.LastIndex(p, " ")+1:]
		hash, known := vyossecret.Beside(name)
		if !known || f.Has(p) {
			continue
		}
		node, _ := strings.CutSuffix(p, " "+name)
		if node == p || seen[node] {
			continue
		}
		seen[node] = true
		made := node + " " + hash
		if !f.hasLeaf(made) || contains(declared, made) {
			continue
		}
		if keys, ok := f.Object(node); ok && len(keys) == 1 {
			out = append(out, node)
			continue
		}
		out = append(out, made)
	}
	sort.Strings(out)
	return out
}

func deleteOf(k, x string, tag bool) vyosapi.Operation {
	if tag {
		return deleteNode(k + " " + x)
	}
	return deleteValue(k, x)
}

func setOf(k, x string, tag bool) vyosapi.Operation {
	if tag {
		return setNode(k + " " + x)
	}
	return setValue(k, x)
}

func kindIs(kindOf KindOf, k string, kind catalog.Kind) bool {
	if kindOf == nil {
		return false
	}
	got, ok := kindOf(split(k))
	return ok && got == kind
}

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

// Plan is what has to be done to the router. Deletes come before Sets: a
// node whose value changes is removed and set again.
type Plan struct {
	Deletes []Change
	Sets    []Change
	// Notes say what the plan leaves alone on purpose.
	Notes []string
}

// Empty reports whether the router already is in the declared state.
func (p Plan) Empty() bool { return len(p.Deletes) == 0 && len(p.Sets) == 0 }

// Operations is the plan as one configure request: all deletes, then all
// sets. Sorted by path, so that a parent comes before its children.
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
	// taken are the nodes whose deletion was planned whole: it takes
	// everything under them along.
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

// take plans the deletion of the node k, whole: everything under it goes
// with it. A node under one already taken is not deleted on its own, and
// what was planned under k is not either: the router needs no command for
// what the command above already takes, and the order the commands are
// sent in is not the order of the nodes.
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

// remove deletes every node of the list that is not taken along by the
// deletion of a node above it, and that has no ignored node under it: such
// a node stays, and its other children are removed on their own.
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
	sort.Slice(c.plan.Deletes, func(i, j int) bool { return c.plan.Deletes[i].String() < c.plan.Deletes[j].String() })
	sort.Slice(c.plan.Sets, func(i, j int) bool { return c.plan.Sets[i].String() < c.plan.Sets[j].String() })
	return c.plan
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

// Check reports a declaration that contradicts itself, and one the
// provider will not own. It needs no router, so that a plan can be refused
// before anything is asked of one.
func Check(s Spec) error {
	m, err := s.resolve()
	if err != nil {
		return err
	}
	return refused(m)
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

// refused says what a declaration the provider will not own looks like.
func refused(m *managed) error {
	// Taking the whole configuration away in subtree mode takes the API's
	// keys off the router with everything else, and with them the way back
	// in.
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

	// What the resource set by a value it no longer has goes, whatever it
	// carries now; and so does what the router made of it.
	for _, k := range sortedKeys(m.drop) {
		if f.Has(k) {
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
			// A leaf's value is replaced by setting it. But only the catalog
			// says that it is a leaf: a multi node may be shown with its one
			// value as a bare string, and setting another value would leave
			// both. So the node is removed first unless it is known to be a
			// leaf.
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

// Removal is what has to be done to take the Spec off the router, leaving
// what was never the resource's. A declaration the provider will not own
// is refused here as anywhere else: what is not written is not taken away
// either.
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

// Update is the plan for a resource that declared before and declares now,
// in one commit: what it gave up goes off the router first, then what it
// declares is brought about. A node dropped from the declaration is not
// left on the router. In Subtree mode what is not declared goes anyway,
// and the plan is the Diff alone.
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

// retire is what before declared and now does not. A node that is declared
// some other way now, as a list where it was a value or as a write-only
// secret, is not given up. A write-only secret is known by its path alone.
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
	// A node the declaration still needs, as a parent of what it declares
	// now, is not given up: the diff brings about what is declared under
	// it, and the node stays for that.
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
	// A write-only secret is dropped with what the router made of it,
	// whether it is sent now or not.
	for k := range before.drop {
		if !stillNeeded(k) && firstUnder(declared, k) == "" {
			r.drop[k] = true
		}
	}
	for _, k := range before.wo {
		if !stillNeeded(k) {
			r.drop[k] = true
		}
	}
	return r
}

// together is the plan gone makes first and next makes after, with no
// command twice.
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
	return p
}

// removal is Removal for a managed spec; reason says why nodes go.
func (m *managed) removal(f Facts, kindOf KindOf, reason string) (Plan, error) {
	c := newCollector()
	f = f.Within(m.prefix, m.ignore)

	if m.mode == Subtree {
		// With nothing under the path to spare, the path goes as a whole:
		// one command, and one that does not depend on what is under it.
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
			// Only the listed values are the resource's; the tag node
			// itself stays.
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

	// What the resource set by a value it no longer has goes, whatever it
	// carries now, and so does what the router made of it. Before the
	// flags, so that a flag over it sees it go.
	for _, k := range sortedKeys(m.drop) {
		if f.Has(k) {
			take(k)
		}
	}
	for _, k := range m.rewritten(f, declared, sortedKeys(m.drop)) {
		take(k)
	}
	// A node that only held what goes goes with it on the router. Deepest
	// first, so that a node sees what is under it go.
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

	// A flag claims that a node exists. It is removed only when nothing
	// that stays lives under it, so the deepest flags go first.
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

// Observed is the Spec's part of the configuration as the router has it.
// It is what goes into state: a node the router does not have is missing
// from Values and Flags, and its list is empty.
type Observed struct {
	Values map[string]string
	Lists  map[string][]string
	Flags  map[string]bool
	// Foreign lists, relative to Path, the nodes that Subtree mode removes
	// at the next apply. Empty in Declared mode: what is not declared is
	// not tracked.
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

// ListIsTag tells whether the node at k is a tag node, whose values are
// nodes. The catalog decides; without it, a node whose children are all
// nodes is taken for a tag node, and one that has no children yet for a
// multi node, which is what setting a value creates in either case.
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

// foreign returns the nodes under Path that the declaration does not
// cover.
func (m *managed) foreign(f Facts, declared []string) []string {
	var out []string
	// What the router made of the write-only secrets came of the
	// declaration: it is no stranger.
	made := m.rewritten(f, declared, m.secrets())
	for k, v := range f.leaves {
		if underAny(k, made) {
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
		if _, mine := m.lists[k]; !mine {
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

// keepsObject reports why a node under Path is not foreign.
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
	// The value of a tag node: a listed tag node keeps the values that are
	// in its list.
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

// secrets are the paths of every write-only secret the declaration speaks
// of: those it sends, and those it once sent and no longer does.
func (m *managed) secrets() []string {
	return append(append([]string{}, m.wo...), sortedKeys(m.drop)...)
}

// rewritten returns what the router made of the write-only secrets at
// paths. A secret whose leaf the router's commit takes away, as
// plaintext-password, is gone from the router after the commit, and a hash
// is under its node: it came of the secret, and goes with it. The node goes
// as a whole when the hash is all there is under it, and the hash alone
// when something else is. A secret the router keeps where it was is not
// rewritten, and goes by its own path.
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

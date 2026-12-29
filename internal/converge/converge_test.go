// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package converge

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
)

// kinds is a catalog for the tests: absolute path → kind.
type kinds map[string]catalog.Kind

func (k kinds) at(path []string) (catalog.Kind, bool) {
	kind, ok := k[catalog.JoinPath(path)]
	return kind, ok
}

func (k kinds) of() KindOf { return k.at }

func factsOf(t *testing.T, prefix, config string, kindOf KindOf) Facts {
	t.Helper()
	var prefixParts []string
	if prefix != "" {
		prefixParts = strings.Split(prefix, " ")
	}
	f, err := ParseFacts(prefixParts, json.RawMessage(config), kindOf)
	if err != nil {
		t.Fatalf("ParseFacts() error: %v", err)
	}
	return f
}

// commands lists the plan's commands in order, without reasons.
func commands(p Plan) []string {
	out := []string{}
	for _, c := range p.Deletes {
		out = append(out, c.String())
	}
	for _, c := range p.Sets {
		out = append(out, c.String())
	}
	return out
}

func diff(t *testing.T, s Spec, f Facts, kindOf KindOf) Plan {
	t.Helper()
	p, err := Diff(s, f, kindOf)
	if err != nil {
		t.Fatalf("Diff() error: %v", err)
	}
	return p
}

func removal(t *testing.T, s Spec, f Facts, kindOf KindOf) Plan {
	t.Helper()
	p, err := Removal(s, f, kindOf)
	if err != nil {
		t.Fatalf("Removal() error: %v", err)
	}
	return p
}

func want(items ...string) []string { return items }

func TestDiffValues(t *testing.T) {
	const config = `{
		"host-name": "vyos",
		"domain-name": "example.net",
		"name-server": ["1.1.1.1"],
		"time-zone": "UTC"
	}`
	leaf := kinds{"system host-name": catalog.KindLeaf, "system name-server": catalog.KindMulti}
	tests := []struct {
		name   string
		values map[string]string
		kindOf KindOf
		config string
		want   []string
	}{
		{name: "unchanged", values: map[string]string{"host-name": "vyos"}, kindOf: leaf.of()},
		{name: "a leaf gets its new value set", values: map[string]string{"host-name": "r1"}, kindOf: leaf.of(),
			want: want("set system host-name r1")},
		{name: "not known to be a leaf: removed first, so a multi node shown as a string keeps no old value",
			values: map[string]string{"host-name": "r1"},
			want:   want("delete system host-name", "set system host-name r1")},
		{name: "missing", values: map[string]string{"host-name": "r1"}, kindOf: leaf.of(), config: `{}`,
			want: want("set system host-name r1")},
		{name: "multi node with one value, unchanged", values: map[string]string{"name-server": "1.1.1.1"}, kindOf: leaf.of()},
		{name: "multi node with one value, replaced", values: map[string]string{"name-server": "9.9.9.9"}, kindOf: leaf.of(),
			want: want("delete system name-server 1.1.1.1", "set system name-server 9.9.9.9")},
		{name: "multi node with several values, owned down to the one declared",
			values: map[string]string{"name-server": "9.9.9.9"}, kindOf: leaf.of(),
			config: `{"name-server": ["1.1.1.1", "9.9.9.9"]}`,
			want:   want("delete system name-server 1.1.1.1")},
		{name: "the router shows a multi node's one value as a bare string: the catalog tells it from a leaf",
			values: map[string]string{"name-server": "9.9.9.9"}, kindOf: leaf.of(), config: `{"name-server": "1.1.1.1"}`,
			want: want("delete system name-server 1.1.1.1", "set system name-server 9.9.9.9")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.config
			if cfg == "" {
				cfg = config
			}
			p := diff(t, Spec{Path: []string{"system"}, Values: tt.values}, factsOf(t, "system", cfg, tt.kindOf), tt.kindOf)
			if got := commands(p); !slices.Equal(got, tt.want) {
				t.Errorf("commands = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDiffLists(t *testing.T) {
	tests := []struct {
		name   string
		prefix string
		config string
		kindOf KindOf
		lists  map[string][]string
		want   []string
	}{
		{name: "multi: one value goes, one comes", prefix: "system", config: `{"name-server": ["1.1.1.1", "8.8.8.8"]}`,
			lists: map[string][]string{"name-server": {"1.1.1.1", "9.9.9.9"}},
			want:  want("delete system name-server 8.8.8.8", "set system name-server 9.9.9.9")},
		{name: "multi: an empty list takes every value", prefix: "system", config: `{"name-server": ["1.1.1.1", "8.8.8.8"]}`,
			lists: map[string][]string{"name-server": {}},
			want:  want("delete system name-server 1.1.1.1", "delete system name-server 8.8.8.8")},
		{name: "multi: a list on a node the router does not have", prefix: "system", config: `{}`,
			lists: map[string][]string{"name-server": {"1.1.1.1", "9.9.9.9"}},
			want:  want("set system name-server 1.1.1.1", "set system name-server 9.9.9.9")},
		{name: "multi: one value shown as a bare string is a list of one", prefix: "system", config: `{"name-server": "1.1.1.1"}`,
			lists: map[string][]string{"name-server": {"1.1.1.1"}}, want: want()},
		{name: "multi: a bare string that is not wanted goes", prefix: "system", config: `{"name-server": "8.8.8.8"}`,
			lists: map[string][]string{"name-server": {"1.1.1.1"}},
			want:  want("delete system name-server 8.8.8.8", "set system name-server 1.1.1.1")},
		{name: "tag: a rule that is not listed goes as a node, a new one comes", prefix: "firewall name OUTSIDE",
			config: `{"rule": {"10": {"action": "accept"}, "20": {"action": "drop"}}}`,
			kindOf: kinds{"firewall name OUTSIDE rule": catalog.KindTag}.of(),
			lists:  map[string][]string{"rule": {"10", "30"}},
			want:   want("delete firewall name OUTSIDE rule 20", "set firewall name OUTSIDE rule 30")},
		{name: "tag without a catalog: a node whose children are nodes is a tag node", prefix: "firewall name OUTSIDE",
			config: `{"rule": {"10": {"action": "accept"}, "20": {"action": "drop"}}}`,
			lists:  map[string][]string{"rule": {"10"}},
			want:   want("delete firewall name OUTSIDE rule 20")},
		{name: "not on the router yet: values are set the same way for either kind", prefix: "firewall name OUTSIDE",
			config: `{}`,
			lists:  map[string][]string{"rule": {"10", "30"}},
			want:   want("set firewall name OUTSIDE rule 10", "set firewall name OUTSIDE rule 30")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := factsOf(t, tt.prefix, tt.config, tt.kindOf)
			s := Spec{Path: strings.Split(tt.prefix, " "), Lists: tt.lists}
			p := diff(t, s, f, tt.kindOf)
			if got := commands(p); !slices.Equal(got, tt.want) {
				t.Errorf("commands = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDiffFlags(t *testing.T) {
	const config = `{
		"static": {"route": {"10.0.0.0/8": {"next-hop": {"192.0.2.1": {"distance": "5"}}}}},
		"bgp": {"64512": {}},
		"domain-name": "example.net"
	}`
	tests := []struct {
		name   string
		values map[string]string
		flags  map[string]bool
		want   []string
	}{
		{name: "a node with children exists", flags: map[string]bool{"static route 10.0.0.0/8 next-hop 192.0.2.1": true}},
		{name: "a childless node exists", flags: map[string]bool{"bgp 64512": true}},
		{name: "a leaf counts as existing", flags: map[string]bool{"domain-name": true}},
		{name: "missing", flags: map[string]bool{"static route 10.0.0.0/8 next-hop 192.0.2.9": true},
			want: want("set protocols static route 10.0.0.0/8 next-hop 192.0.2.9")},
		{name: "an empty value is a flag", values: map[string]string{"bgp 64513": ""},
			want: want("set protocols bgp 64513")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Spec{Path: []string{"protocols"}, Values: tt.values, Flags: tt.flags}
			p := diff(t, s, factsOf(t, "protocols", config, nil), nil)
			if got := commands(p); !slices.Equal(got, tt.want) {
				t.Errorf("commands = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDiffDeclaredLeavesTheRestAlone(t *testing.T) {
	f := factsOf(t, "system", `{"host-name": "vyos", "name-server": ["1.1.1.1"], "login": {"user": {"vyos": {"level": "admin"}}}}`, nil)
	p := diff(t, Spec{Path: []string{"system"}, Values: map[string]string{"host-name": "vyos"}}, f, nil)
	if !p.Empty() {
		t.Errorf("declared mode touched nodes it does not declare: %v", commands(p))
	}
}

const interfacesConfig = `{
	"ethernet": {
		"eth0": {"hw-id": "50:56:00:00:00:01", "address": ["192.0.2.1/24"], "description": "uplink"},
		"eth1": {"address": ["192.0.2.2/24"]}
	},
	"dummy": {"dum0": {}}
}`

func TestDiffSubtree(t *testing.T) {
	tests := []struct {
		name   string
		spec   Spec
		config string
		want   []string
	}{
		{name: "a leaf that is not declared goes",
			spec: Spec{Mode: Subtree, Path: []string{"interfaces", "ethernet", "eth0"},
				Lists: map[string][]string{"address": {"192.0.2.1/24"}}},
			config: `{"address": ["192.0.2.1/24"], "description": "uplink"}`,
			want:   want("delete interfaces ethernet eth0 description")},
		{name: "whole nodes that are not declared go with their children, in one command each",
			spec: Spec{Mode: Subtree, Path: []string{"interfaces"},
				Values: map[string]string{"ethernet eth0 description": "uplink"},
				Flags:  map[string]bool{"ethernet eth0": true, "ethernet eth0 hw-id": true},
				Lists:  map[string][]string{"ethernet eth0 address": {"192.0.2.1/24"}}},
			want: want("delete interfaces dummy", "delete interfaces ethernet eth1")},
		{name: "the parent of a declared node stays",
			spec: Spec{Mode: Subtree, Path: []string{"interfaces"},
				Values: map[string]string{"ethernet eth0 description": "uplink"},
				Flags:  map[string]bool{"ethernet eth0 hw-id": true},
				Lists:  map[string][]string{"ethernet eth0 address": {"192.0.2.1/24"}}},
			want: want("delete interfaces dummy", "delete interfaces ethernet eth1")},
		{name: "a multi node that is not declared goes as a node; an ignored one stays",
			spec:   Spec{Mode: Subtree, Path: []string{"interfaces", "ethernet", "eth0"}, Ignore: [][]string{{"hw-id"}}},
			config: `{"hw-id": "50:56:00:00:00:01", "address": ["192.0.2.1/24"], "description": "uplink"}`,
			want:   want("delete interfaces ethernet eth0 address", "delete interfaces ethernet eth0 description")},
		{name: "an ignored node stays, and so does every node it is under",
			spec: Spec{Mode: Subtree, Path: []string{"interfaces"}, Ignore: [][]string{{"ethernet", "eth0", "hw-id"}}},
			want: want("delete interfaces dummy", "delete interfaces ethernet eth0 address",
				"delete interfaces ethernet eth0 description", "delete interfaces ethernet eth1")},
		{name: "a changed value is set, not removed as foreign",
			spec: Spec{Mode: Subtree, Path: []string{"interfaces", "ethernet", "eth0"}, Ignore: [][]string{{"hw-id"}},
				Values: map[string]string{"description": "peering"}},
			config: `{"hw-id": "50:56:00:00:00:01", "address": ["192.0.2.1/24"], "description": "uplink"}`,
			want: want("delete interfaces ethernet eth0 address", "delete interfaces ethernet eth0 description",
				"set interfaces ethernet eth0 description peering")},
		// Measured on a router: a tag node declared by its list alone was
		// taken for foreign, deleted and set again at every apply.
		{name: "a tag node is there for the values declared for it",
			spec:   Spec{Mode: Subtree, Path: []string{"system", "login"}, Lists: map[string][]string{"user": {"admin"}}},
			config: `{"user": {"admin": {}}}`},
		{name: "with what is declared under its values",
			spec: Spec{Mode: Subtree, Path: []string{"system", "login"}, Lists: map[string][]string{"user": {"admin"}},
				Values: map[string]string{"user admin full-name": "Admin"}},
			config: `{"user": {"admin": {"full-name": "Admin"}}}`},
		{name: "and what the router made of a write-only secret",
			spec: Spec{Mode: Subtree, Path: []string{"system", "login"}, Lists: map[string][]string{"user": {"admin"}},
				Values:    map[string]string{"user admin full-name": "Admin"},
				WriteOnly: []string{"user admin authentication plaintext-password"}},
			config: `{"user": {"admin": {"full-name": "Admin", "authentication": {"encrypted-password": "$6$"}}}}`},
		{name: "but not another node the router has beside it",
			spec: Spec{Mode: Subtree, Path: []string{"system", "login"}, Lists: map[string][]string{"user": {"admin"}},
				Values:    map[string]string{"user admin full-name": "Admin"},
				WriteOnly: []string{"user admin authentication plaintext-password"}},
			config: `{"user": {"admin": {"full-name": "Admin", "authentication": {"encrypted-password": "$6$"}}}, "banner": "hi"}`,
			want:   want("delete system login banner")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.config
			if cfg == "" {
				cfg = interfacesConfig
			}
			p := diff(t, tt.spec, factsOf(t, catalog.JoinPath(tt.spec.Path), cfg, nil), nil)
			if got := commands(p); !slices.Equal(got, tt.want) {
				t.Errorf("commands = %v, want %v", got, tt.want)
			}
		})
	}
}

// A node once set as a write-only secret goes whatever it carries now; one
// declared otherwise, absent, or ignored is left alone.
func TestDiffDrop(t *testing.T) {
	leaf := kinds{"system proxy password": catalog.KindLeaf}
	tests := []struct {
		name   string
		spec   Spec
		config string
		kindOf KindOf
		want   []string
	}{
		{name: "it goes, whatever it carries",
			spec:   Spec{Path: []string{"system"}, Values: map[string]string{"host-name": "r1"}, Drop: map[string]bool{"proxy password": true}},
			config: `{"host-name": "r1", "proxy": {"password": "old"}}`,
			want:   want("delete system proxy password")},
		{name: "not there, nothing to ask",
			spec:   Spec{Path: []string{"system"}, Drop: map[string]bool{"proxy password": true}},
			config: `{"host-name": "r1"}`},
		{name: "declared with a value now: left to that",
			spec:   Spec{Path: []string{"system"}, Values: map[string]string{"proxy password": "new"}, Drop: map[string]bool{"proxy password": true}},
			config: `{"proxy": {"password": "old"}}`, kindOf: leaf.of(),
			want: want("set system proxy password new")},
		{name: "with a declared node under it: left to that",
			spec: Spec{Path: []string{"system"}, Values: map[string]string{"login user admin full-name": "Admin"},
				Drop: map[string]bool{"login user admin": true}},
			config: `{"login": {"user": {"admin": {"full-name": "Admin"}}}}`},
		{name: "ignored: left alone",
			spec:   Spec{Path: []string{"system"}, Drop: map[string]bool{"proxy password": true}, Ignore: [][]string{{"proxy"}}},
			config: `{"proxy": {"password": "old"}}`},
		// Measured on a router: the commit takes plaintext-password and puts
		// encrypted-password beside where it was.
		{name: "the hash the router made of it goes with it, and the flag above loses nothing",
			spec: Spec{Path: []string{"system"}, Flags: map[string]bool{"login user admin": true},
				Drop: map[string]bool{"login user admin authentication plaintext-password": true}},
			config: `{"login": {"user": {"admin": {"authentication": {"encrypted-password": "$6$"}}}}}`,
			want:   want("delete system login user admin authentication")},
		{name: "a node under it that is somebody's keeps the rest of the node",
			spec: Spec{Path: []string{"system"}, Flags: map[string]bool{"login user admin": true},
				Drop: map[string]bool{"login user admin authentication plaintext-password": true}},
			config: `{"login": {"user": {"admin": {"authentication": {"encrypted-password": "$6$", "public-keys": {"main": {"key": "ssh-ed25519 ..."}}}}}}}`,
			want:   want("delete system login user admin authentication encrypted-password")},
		{name: "a leaf under it that is declared keeps the rest of the node",
			spec: Spec{Path: []string{"system"}, Values: map[string]string{"login user admin authentication otp-key": "123456"},
				Drop: map[string]bool{"login user admin authentication plaintext-password": true}},
			config: `{"login": {"user": {"admin": {"authentication": {"encrypted-password": "$6$", "otp-key": "123456"}}}}}`,
			want:   want("delete system login user admin authentication encrypted-password")},
		{name: "nothing under its node but what is declared: nothing of it to take",
			spec: Spec{Path: []string{"system"}, Values: map[string]string{"login user admin authentication otp-key": "123456"},
				Drop: map[string]bool{"login user admin authentication plaintext-password": true}},
			config: `{"login": {"user": {"admin": {"authentication": {"otp-key": "123456"}}}}}`},
		{name: "a leaf of another name beside where it was is not a hash: not taken",
			spec: Spec{Path: []string{"system"}, Flags: map[string]bool{"login user admin": true},
				Drop: map[string]bool{"login user admin authentication plaintext-password": true}},
			config: `{"login": {"user": {"admin": {"authentication": {"other": "x"}}}}}`},
		{name: "the hash declared with a value now is left to that",
			spec: Spec{Path: []string{"system"}, Values: map[string]string{"login user admin authentication encrypted-password": "$6$"},
				Drop: map[string]bool{"login user admin authentication plaintext-password": true}},
			config: `{"login": {"user": {"admin": {"authentication": {"encrypted-password": "$6$"}}}}}`},
		{name: "a secret of a name the router keeps goes by its path, not by a hash",
			spec:   Spec{Path: []string{"system"}, Drop: map[string]bool{"login user admin full-name": true}},
			config: `{"login": {"user": {"admin": {"full-name": "Admin"}}}}`,
			want:   want("delete system login user admin full-name")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := diff(t, tt.spec, factsOf(t, "system", tt.config, tt.kindOf), tt.kindOf)
			if got := commands(p); !slices.Equal(got, tt.want) {
				t.Errorf("commands = %v, want %v", got, tt.want)
			}
		})
	}
}

// The whole configuration in subtree mode is refused: deleting it would
// take the API's keys off the router.
func TestRemovalRefusesTheWholeConfiguration(t *testing.T) {
	_, err := Removal(Spec{Mode: Subtree}, EmptyFacts(nil), nil)
	if err == nil || !strings.Contains(err.Error(), "cannot be owned in subtree mode") {
		t.Errorf("Removal() error = %v, want the refusal", err)
	}
}

func TestRemoval(t *testing.T) {
	tests := []struct {
		name   string
		spec   Spec
		prefix string
		config string
		kindOf KindOf
		want   []string
		notes  int
	}{
		{name: "declared: a leaf goes; a flag over nodes that are not the resource's stays",
			spec:   Spec{Path: []string{"system"}, Values: map[string]string{"host-name": "vyos"}, Flags: map[string]bool{"login": true}},
			prefix: "system", config: `{"host-name": "vyos", "name-server": ["1.1.1.1"], "login": {"user": {"vyos": {"level": "admin"}}}}`,
			want: want("delete system host-name"), notes: 1},
		{name: "declared: a flag with nothing of anyone else under it goes",
			spec:   Spec{Path: []string{"system"}, Flags: map[string]bool{"login user admin": true}},
			prefix: "system", config: `{"login": {"user": {"admin": {}}}}`,
			want: want("delete system login user admin")},
		{name: "declared: a multi node goes as a node",
			spec:   Spec{Path: []string{"system"}, Lists: map[string][]string{"name-server": {"1.1.1.1"}}},
			prefix: "system", config: `{"name-server": ["1.1.1.1"]}`,
			want: want("delete system name-server")},
		{name: "declared: the listed values of a tag node go one by one; the others stay",
			spec:   Spec{Path: []string{"firewall"}, Lists: map[string][]string{"name OUTSIDE rule": {"10", "30"}}},
			prefix: "firewall", config: `{"name": {"OUTSIDE": {"rule": {"10": {"action": "accept"}, "20": {"action": "drop"}}}}}`,
			kindOf: kinds{"firewall name OUTSIDE rule": catalog.KindTag}.of(),
			want:   want("delete firewall name OUTSIDE rule 10")},
		{name: "declared: nothing on the router, nothing to do",
			spec: Spec{Path: []string{"system"}, Values: map[string]string{"host-name": "vyos"}}, prefix: "system", config: `{}`},
		{name: "subtree: everything under the path, and the path with it, in one command",
			spec: Spec{Mode: Subtree, Path: []string{"interfaces", "dummy"}}, prefix: "interfaces dummy",
			config: `{"dum0": {"address": ["10.0.0.1/24"]}}`,
			want:   want("delete interfaces dummy")},
		{name: "subtree: nothing under the path, nothing to do",
			spec: Spec{Mode: Subtree, Path: []string{"system"}}, prefix: "system", config: `{}`},
		{name: "declared: a leaf is replaced, unless the catalog says it is a leaf",
			spec:   Spec{Path: []string{"system"}, Values: map[string]string{"host-name": "r1"}},
			prefix: "system", config: `{"host-name": "r1"}`,
			want: want("delete system host-name")},
		{name: "declared: a leaf without the declared value was never the resource's",
			spec:   Spec{Path: []string{"system"}, Values: map[string]string{"host-name": "r1"}},
			prefix: "system", config: `{"host-name": "r2"}`,
			want: want("delete system host-name")},
		// Deleting a node removes what is under it too.
		{name: "declared: a value under a listed value of a tag node goes with it, in one command",
			spec: Spec{Path: []string{"system", "syslog"}, Values: map[string]string{"remote 192.0.2.99 port": "514"},
				Lists: map[string][]string{"remote": {"192.0.2.99"}}},
			prefix: "system syslog", config: `{"remote": {"192.0.2.99": {"port": "514"}}}`,
			kindOf: kinds{"system syslog remote": catalog.KindTag}.of(),
			want:   want("delete system syslog remote 192.0.2.99")},
		{name: "declared: a flag under a listed value of a tag node goes with it too",
			spec: Spec{Path: []string{"protocols", "static"}, Flags: map[string]bool{"route 10.0.0.0/8 next-hop 192.0.2.1": true},
				Lists: map[string][]string{"route": {"10.0.0.0/8"}}},
			prefix: "protocols static", config: `{"route": {"10.0.0.0/8": {"next-hop": {"192.0.2.1": {}}}}}`,
			kindOf: kinds{"protocols static route": catalog.KindTag, "protocols static route 10.0.0.0/8 next-hop": catalog.KindTag}.of(),
			want:   want("delete protocols static route 10.0.0.0/8")},
		{name: "declared: a node once set by a write-only secret goes with the rest",
			spec:   Spec{Path: []string{"system"}, Values: map[string]string{"host-name": "r1"}, Drop: map[string]bool{"proxy password": true}},
			prefix: "system", config: `{"host-name": "r1", "proxy": {"password": "old"}}`,
			want: want("delete system host-name", "delete system proxy password")},
		// Measured on a router: the commit turns plaintext-password into
		// encrypted-password; destroy must take the user or it stays
		// on the router with a password.
		{name: "declared: a user that is a flag goes with the hash of its password, in one command",
			spec: Spec{Path: []string{"system"}, Flags: map[string]bool{"login user admin": true},
				Values: map[string]string{"login user admin full-name": "Admin"},
				Drop:   map[string]bool{"login user admin authentication plaintext-password": true}},
			prefix: "system", config: `{"login": {"user": {"admin": {"full-name": "Admin", "authentication": {"encrypted-password": "$6$"}}}}}`,
			want: want("delete system login user admin")},
		{name: "declared: a user that is a value of a tag node goes with the hash too",
			spec: Spec{Path: []string{"system"}, Lists: map[string][]string{"login user": {"admin"}},
				Drop: map[string]bool{"login user admin authentication plaintext-password": true}},
			prefix: "system", config: `{"login": {"user": {"admin": {"authentication": {"encrypted-password": "$6$"}}}}}`,
			want: want("delete system login user admin")},
		{name: "declared: the hash goes from a user that stays for something else under it",
			spec: Spec{Path: []string{"system"}, Flags: map[string]bool{"login user admin": true},
				Drop: map[string]bool{"login user admin authentication plaintext-password": true}},
			prefix: "system", config: `{"login": {"user": {"admin": {"authentication": {"encrypted-password": "$6$", "public-keys": {"main": {"key": "ssh-ed25519 ..."}}}}}}}`,
			want: want("delete system login user admin authentication encrypted-password"), notes: 1},
		{name: "declared: a user with one more declared leaf goes whole once the hash is gone",
			spec: Spec{Path: []string{"system"}, Flags: map[string]bool{"login user admin": true},
				Values: map[string]string{"login user admin authentication otp-key": "123456"},
				Drop:   map[string]bool{"login user admin authentication plaintext-password": true}},
			prefix: "system", config: `{"login": {"user": {"admin": {"authentication": {"encrypted-password": "$6$", "otp-key": "123456"}}}}}`,
			want: want("delete system login user admin")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := removal(t, tt.spec, factsOf(t, tt.prefix, tt.config, tt.kindOf), tt.kindOf)
			if got := commands(p); !slices.Equal(got, tt.want) {
				t.Errorf("commands = %v, want %v", got, tt.want)
			}
			if len(p.Notes) != tt.notes {
				t.Errorf("%d notes (%v), want %d", len(p.Notes), p.Notes, tt.notes)
			}
		})
	}
}

func TestRemovalSubtreeKeepsTheNodeOfAnIgnoredPath(t *testing.T) {
	// hw-id is the router's; everything else under eth0 is the resource's.
	s := Spec{Mode: Subtree, Path: []string{"interfaces", "ethernet", "eth0"}, Ignore: [][]string{{"hw-id"}}}
	p := removal(t, s, factsOf(t, "interfaces ethernet eth0",
		`{"hw-id": "50:56:00:00:00:01", "address": ["192.0.2.1/24"], "description": "uplink"}`, nil), nil)
	got := commands(p)
	want := want("delete interfaces ethernet eth0 address", "delete interfaces ethernet eth0 description")
	if !slices.Equal(got, want) {
		t.Errorf("commands = %v, want %v: eth0 itself stays for hw-id", got, want)
	}
}

func TestObserve(t *testing.T) {
	s := Spec{Path: []string{"system"}, Values: map[string]string{"host-name": "vyos", "name-server": "9.9.9.9"},
		Lists: map[string][]string{"ntp server": {"192.0.2.50"}}, Flags: map[string]bool{"login": true}}
	f := factsOf(t, "system", `{"host-name": "r1", "name-server": ["1.1.1.1", "9.9.9.9"], "ntp": {"server": ["192.0.2.50"]}}`, nil)
	o, err := Observe(s, f, nil)
	if err != nil {
		t.Fatalf("Observe() error: %v", err)
	}
	if want := map[string]string{"host-name": "r1"}; !reflect.DeepEqual(o.Values, want) {
		t.Errorf("Values = %v, want %v: host-name as the router has it, and no name-server since it has two values", o.Values, want)
	}
	if want := map[string][]string{"ntp server": {"192.0.2.50"}}; !reflect.DeepEqual(o.Lists, want) {
		t.Errorf("Lists = %v, want %v", o.Lists, want)
	}
	if len(o.Flags) != 0 {
		t.Errorf("Flags = %v, want none: login is not on the router", o.Flags)
	}
	if len(o.Foreign) != 0 {
		t.Errorf("Foreign = %v in declared mode, want none", o.Foreign)
	}

	// The same declaration in subtree mode: the name servers are foreign.
	s.Mode = Subtree
	o, err = Observe(s, f, nil)
	if err != nil {
		t.Fatalf("Observe() error: %v", err)
	}
	if want := []string{"name-server"}; !reflect.DeepEqual(o.Foreign, want) {
		t.Errorf("Foreign = %v, want %v", o.Foreign, want)
	}

	// The hash of a write-only secret is not foreign either; it would be
	// deleted and remade at every apply.
	s.Lists["login user"] = []string{"admin"}
	s.Values["login user admin full-name"] = "Admin"
	s.WriteOnly = []string{"login user admin authentication plaintext-password"}
	f = factsOf(t, "system", `{"name-server": ["1.1.1.1", "9.9.9.9"],
		"login": {"user": {"admin": {"full-name": "Admin", "authentication": {"encrypted-password": "$6$"}}}}}`, nil)
	o, err = Observe(s, f, nil)
	if err != nil {
		t.Fatalf("Observe() error: %v", err)
	}
	if want := []string{"name-server"}; !reflect.DeepEqual(o.Foreign, want) {
		t.Errorf("Foreign = %v, want %v alone", o.Foreign, want)
	}
}

// A secret the router keeps where it was set is not foreign in subtree mode:
// it would be deleted by every update that does not send it again.
func TestSubtreeKeepsAWriteOnlySecret(t *testing.T) {
	s := Spec{
		Mode:      Subtree,
		Path:      []string{"interfaces", "wireguard", "wg1"},
		Values:    map[string]string{"port": "51820"},
		WriteOnly: []string{"private-key"},
	}
	f := factsOf(t, "interfaces wireguard wg1", `{"port": "51820", "private-key": "k"}`, nil)
	plan, err := Diff(s, f, nil)
	if err != nil {
		t.Fatalf("Diff() error: %v", err)
	}
	if !plan.Empty() {
		t.Errorf("Diff() = %v, want nothing to do", plan.Operations())
	}
	o, err := Observe(s, f, nil)
	if err != nil {
		t.Fatalf("Observe() error: %v", err)
	}
	if len(o.Foreign) != 0 {
		t.Errorf("Foreign = %v, want none", o.Foreign)
	}
}

func TestSpecRejected(t *testing.T) {
	tests := []struct {
		name string
		spec Spec
		want string
	}{
		{"a path in two groups", Spec{Values: map[string]string{"a": "x"}, Flags: map[string]bool{"a": true}}, "both values and flags"},
		{"a value over a child", Spec{Values: map[string]string{"a": "x", "a b": "y"}}, "either has a value or children"},
		{"a value under a list", Spec{Lists: map[string][]string{"a": {"x"}}, Values: map[string]string{"a y b": "z"}}, "not among the values"},
		{"a list and ignored", Spec{Lists: map[string][]string{"a": {"x"}}, Ignore: [][]string{{"a"}}}, "ignored"},
		{"a flag and ignored", Spec{Flags: map[string]bool{"a": true}, Ignore: [][]string{{"a"}}}, "ignored"},
		{"an empty path", Spec{Values: map[string]string{"  ": "x"}}, "path is empty"},
		{"the whole configuration in subtree mode", Spec{Mode: Subtree}, "cannot be owned in subtree mode"},
		{"an unknown mode", Spec{Mode: "yolo"}, `want "declared" or "subtree"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Diff(tt.spec, EmptyFacts(nil), nil)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Diff() error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

// CheckContents is for a spec whose path is not known yet: such a spec has no
// path, which must not be taken for the whole configuration, while a spec that
// contradicts itself is wrong wherever it is.
func TestCheckContents(t *testing.T) {
	if err := CheckContents(Spec{Mode: Subtree, Values: map[string]string{"description": "x"}}); err != nil {
		t.Errorf("CheckContents() of a subtree spec without its path = %v, want nil", err)
	}
	if err := Check(Spec{Mode: Subtree}); err == nil {
		t.Errorf("Check() of the whole configuration in subtree mode = nil, want the refusal")
	}
	err := CheckContents(Spec{Mode: Subtree, Values: map[string]string{"a": "x", "a b": "y"}})
	if err == nil || !strings.Contains(err.Error(), "either has a value or children") {
		t.Errorf("CheckContents() error = %v, want the contradiction", err)
	}
}

func TestSpecResolved(t *testing.T) {
	s := Spec{Mode: Subtree, Path: []string{"interfaces", "ethernet", "eth0"},
		Values: map[string]string{"description": "uplink"},
		Lists:  map[string][]string{"address": {"192.0.2.9/24", "192.0.2.1/24"}},
		Flags:  map[string]bool{"disable": true},
		Ignore: [][]string{{"hw-id"}, {"mtu"}},
	}
	m, err := s.resolve()
	if err != nil {
		t.Fatalf("resolve() error: %v", err)
	}
	if got, w := m.lists["interfaces ethernet eth0 address"], []string{"192.0.2.1/24", "192.0.2.9/24"}; !slices.Equal(got, w) {
		t.Errorf("list = %v, want %v: sorted, whatever order it was declared in", got, w)
	}
	if w := []string{"interfaces ethernet eth0 hw-id", "interfaces ethernet eth0 mtu"}; !reflect.DeepEqual(m.ignore, w) {
		t.Errorf("ignore = %v, want %v", m.ignore, w)
	}
	if !m.flags["interfaces ethernet eth0 disable"] || len(m.flags) != 1 {
		t.Errorf("flags = %v", m.flags)
	}
	if got := m.relative("interfaces ethernet eth0 address"); got != "address" {
		t.Errorf("relative() = %q, want %q", got, "address")
	}
}

func TestParseFacts(t *testing.T) {
	f := factsOf(t, "a b", `{"c": "x", "d": ["y", "x"], "e": {}, "f": {"g": {"h": {}}}}`, nil)
	if v, ok := f.Leaf("a b c"); !ok || v != "x" {
		t.Errorf(`Leaf("a b c") = %q, %v`, v, ok)
	}
	if got := f.Values("a b d", false); !reflect.DeepEqual(got, []string{"x", "y"}) {
		t.Errorf(`Values("a b d") = %v, want the values sorted`, got)
	}
	if !f.Has("a b e") || !f.Has("a b f g h") {
		t.Error("an object is a fact of its own, childless or not")
	}
	if keys, ok := f.Object("a b f"); !ok || !reflect.DeepEqual(keys, []string{"g"}) {
		t.Errorf(`Object("a b f") = %v, %v`, keys, ok)
	}
	if f.Has("a b") || f.Has("a b c x") {
		t.Error("the prefix is not a fact, and neither is anything made up")
	}
	if got := f.Under("a b f"); !reflect.DeepEqual(got, []string{"a b f g", "a b f g h"}) {
		t.Errorf("Under() = %v", got)
	}
	if v := f.Values("a b d", false); !reflect.DeepEqual(v, []string{"x", "y"}) {
		t.Errorf("Values() of a multi node = %v", v)
	}
	if v := f.Values("a b c", false); !reflect.DeepEqual(v, []string{"x"}) {
		t.Errorf("Values() of a leaf = %v, want its one value", v)
	}
	if v := f.Values("a b f", true); !reflect.DeepEqual(v, []string{"g"}) {
		t.Errorf("Values() of a node taken for a tag node = %v, want its keys", v)
	}

	multi := kinds{"a b c": catalog.KindMulti}.of()
	f = factsOf(t, "a b", `{"c": "x"}`, multi)
	if _, ok := f.Leaf("a b c"); ok {
		t.Error("with the catalog saying multi, a bare string is one value of a multi node, not a leaf")
	}
	if got := f.Values("a b c", false); !reflect.DeepEqual(got, []string{"x"}) {
		t.Errorf(`Values() = %v, want the one value of the multi node`, got)
	}

	for _, empty := range []json.RawMessage{nil, []byte("null")} {
		f, err := ParseFacts([]string{"a"}, empty, nil)
		if err != nil {
			t.Fatalf("ParseFacts(%s) error: %v", empty, err)
		}
		if f.Has("a") || f.Has("a b") {
			t.Errorf("ParseFacts(%s) made facts out of nothing", empty)
		}
	}
}

func TestParseFactsRejected(t *testing.T) {
	tests := []struct {
		name   string
		config string
		want   string
	}{
		{"not JSON", `<html>`, "configuration under \"a\""},
		{"a value at the root", `"x"`, "configuration under \"a\" is a value"},
		{"a list at the root", `["x"]`, "is a list of values"},
		{"a number in a list", `{"a": [1]}`, "holds a number"},
		{"a number as a value", `{"a": 1}`, "is a number"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseFacts([]string{"a"}, json.RawMessage(tt.config), nil)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("ParseFacts() error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestWithin(t *testing.T) {
	f := factsOf(t, "interfaces", interfacesConfig, nil)
	w := f.Within([]string{"interfaces", "ethernet", "eth0"}, []string{"interfaces ethernet eth0 hw-id"})
	if w.Has("interfaces ethernet eth0 hw-id") || w.Has("interfaces ethernet eth1") || w.Has("interfaces ethernet eth0") {
		t.Error("Within() kept a fact outside its path, an ignored one, or the path itself")
	}
	if !w.Has("interfaces ethernet eth0 address") || !w.Has("interfaces ethernet eth0 description") {
		t.Error("Within() dropped a fact of its own")
	}
}

func TestPlanIsStable(t *testing.T) {
	// The same declaration and facts must give the same plan, whatever the
	// map iteration order.
	s := Spec{Path: []string{"system"}, Values: map[string]string{"host-name": "r1", "domain-name": "x", "time-zone": "y"}}
	f := factsOf(t, "system", `{"host-name": "vyos", "name-server": ["1.1.1.1"]}`, nil)
	first := commands(diff(t, s, f, nil))
	for i := 1; i < 50; i++ {
		if got := commands(diff(t, s, f, nil)); !reflect.DeepEqual(got, first) {
			t.Fatalf("plan changed between runs: %v then %v", first, got)
		}
	}
}

func TestExplain(t *testing.T) {
	f := factsOf(t, "system", `{"host-name": "vyos"}`, kinds{"system host-name": catalog.KindLeaf}.of())
	p := diff(t, Spec{Path: []string{"system"}, Values: map[string]string{"host-name": "r1"}}, f, kinds{"system host-name": catalog.KindLeaf}.of())
	if got, w := p.Explain(), []string{"set system host-name r1 (declared value, was vyos)"}; !slices.Equal(got, w) {
		t.Errorf("Explain() = %v, want %v", got, w)
	}
	if got, w := len(p.Operations()), 1; got != w {
		t.Errorf("Operations() has %d commands, want %d", got, w)
	}
}

// Multi values may contain spaces, as an openvpn-option does; tag values
// are node names, refused by the catalog when they have whitespace.
func TestListValuesWithSpaces(t *testing.T) {
	s := Spec{Lists: map[string][]string{"openvpn-option": {"--tls-version-min 1.2", "--verb 3"}}}
	plan, err := Diff(s, EmptyFacts(nil), nil)
	if err != nil {
		t.Fatalf("Diff() error: %v", err)
	}
	want := []string{"set openvpn-option --tls-version-min 1.2", "set openvpn-option --verb 3"}
	if got := commands(plan); !slices.Equal(got, want) {
		t.Errorf("the plan is %q, want %q", got, want)
	}
}

// Update takes what is no longer declared off the router in the same plan,
// deletes first; a node still needed as a parent stays.
func TestUpdateTakesWhatIsNoLongerDeclared(t *testing.T) {
	before := Spec{
		Path:   []string{"a"},
		Values: map[string]string{"description": "uplink", "mtu": "9000"},
		Lists:  map[string][]string{"name-server": {"192.0.2.53"}},
		Flags:  map[string]bool{"disable": true},
	}
	now := Spec{Path: []string{"a"}, Values: map[string]string{"description": "uplink"}}
	f := func(t *testing.T, conf string) Facts {
		t.Helper()
		f, err := ParseFacts([]string{"a"}, json.RawMessage(conf), nil)
		if err != nil {
			t.Fatalf("ParseFacts() error: %v", err)
		}
		return f
	}
	full := f(t, `{"description":"uplink","mtu":"9000","name-server":["192.0.2.53"],"disable":{}}`)

	// Nothing on the router but what the resource declared.
	plan, err := Update(before, now, full, nil)
	if err != nil {
		t.Fatalf("Update() error: %v", err)
	}
	// A value declared alone took its node with it.
	want := []string{"delete a disable", "delete a mtu", "delete a name-server"}
	if got := commands(plan); !slices.Equal(got, want) {
		t.Errorf("the plan is %q, want %q", got, want)
	}
	if !plan.Empty() == (len(plan.Deletes) == 0 && len(plan.Sets) == 0) {
		t.Errorf("Empty() disagrees with the plan")
	}

	// A flag with something declared under it now stays.
	now = Spec{Path: []string{"a"}, Values: map[string]string{"disable mtu": "9000"}}
	plan, err = Update(before, now, full, nil)
	if err != nil {
		t.Fatalf("Update() error: %v", err)
	}
	if got := commands(plan); !slices.Equal(got, []string{"delete a description", "delete a mtu", "delete a name-server", "set a disable mtu 9000"}) {
		t.Errorf("the plan is %q, want the parent flag left in place", got)
	}

	// What is already gone is not deleted twice.
	plan, err = Update(before, now, f(t, `{"description":"uplink","disable":{}}`), nil)
	if err != nil {
		t.Fatalf("Update() error: %v", err)
	}
	if got := commands(plan); !slices.Equal(got, []string{"delete a description", "set a disable mtu 9000"}) {
		t.Errorf("the plan is %q, want the sets alone", got)
	}

	// A given-up write-only secret goes with what the router made of it.
	before = Spec{Path: []string{"a"}, Values: map[string]string{"description": "uplink"}, WriteOnly: []string{"secret"}}
	now = Spec{Path: []string{"a"}, Values: map[string]string{"description": "uplink", "other": "x"}}
	plan, err = Update(before, now, f(t, `{"description":"uplink","other":"x","secret":"value","hashed":"of the secret"}`), nil)
	if err != nil {
		t.Fatalf("Update() error: %v", err)
	}
	// other is on the router as declared already: only the secret goes.
	if got := commands(plan); !slices.Equal(got, []string{"delete a secret"}) {
		t.Errorf("the plan is %q, want the secret's node gone", got)
	}

	// In subtree mode undeclared nodes go anyway.
	now = Spec{Mode: Subtree, Path: []string{"a"}, Values: map[string]string{"description": "uplink"}}
	plan, err = Update(before, now, full, nil)
	if err != nil {
		t.Fatalf("Update() error in subtree mode: %v", err)
	}
	if got := commands(plan); !slices.Equal(got, []string{"delete a disable", "delete a mtu", "delete a name-server"}) {
		t.Errorf("the plan is %q, want the same nodes gone once", got)
	}
}

// What an update removes and the plan does not show: configuration the old
// description ignored or left alone, and nothing it declared.
func TestUnshown(t *testing.T) {
	const (
		vpn      = `{"ipsec":{"interface":"eth0","log":{"level":"1"}},"bgp":{}}`
		firewall = `{"rule":{"10":{"action":"accept","source":{"address":"192.0.2.1"}},"20":{"action":"drop"}}}`
		login    = `{"user":{"x":{"authentication":{"encrypted-password":"$6$a"}}}}`
	)
	rules := map[string]string{"rule 10 action": "accept", "rule 10 source address": "192.0.2.1", "rule 20 action": "drop"}
	left := map[string]string{"rule 20 action": "drop"}
	tests := []struct {
		name        string
		path        string
		config      string
		before, now Spec
		foreign     []string
		want        []string
	}{
		{name: "a line taken out of ignore_keys", path: "vpn", config: vpn, foreign: want("bgp"),
			before: Spec{Mode: Subtree, Ignore: [][]string{{"ipsec"}}}, now: Spec{Mode: Subtree}, want: want("ipsec")},
		{name: "ignore_keys narrowed to a node deeper down", path: "vpn", config: vpn, foreign: want("bgp"),
			before: Spec{Mode: Subtree, Ignore: [][]string{{"ipsec"}}}, now: Spec{Mode: Subtree, Ignore: [][]string{{"ipsec", "log"}}},
			want: want("ipsec interface")},
		{name: "the mode changed, and a flag given up: what is under the flag was never declared", path: "vpn", config: vpn,
			before: Spec{Flags: map[string]bool{"ipsec": true}}, now: Spec{Mode: Subtree},
			want: want("bgp", "ipsec interface", "ipsec log")},
		{name: "a rule given up with every line of it", path: "firewall", config: firewall,
			before: Spec{Mode: Subtree, Values: rules}, now: Spec{Mode: Subtree, Values: left}},
		{name: "a value of a tag node's list given up", path: "firewall", config: firewall,
			before: Spec{Mode: Subtree, Lists: map[string][]string{"rule": {"10", "20"}}, Values: rules},
			now:    Spec{Mode: Subtree, Lists: map[string][]string{"rule": {"20"}}, Values: left}},
		{name: "a nested write-only secret given up", path: "system login", config: login,
			before: Spec{Mode: Subtree, WriteOnly: []string{"user x authentication plaintext-password"}}, now: Spec{Mode: Subtree}},
		{name: "nothing changed", path: "vpn", config: vpn, foreign: want("bgp", "ipsec"), before: Spec{Mode: Subtree}, now: Spec{Mode: Subtree}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.before.Path, tt.now.Path = strings.Split(tt.path, " "), strings.Split(tt.path, " ")
			got, err := Unshown(tt.before, tt.now, tt.foreign, factsOf(t, tt.path, tt.config, nil), nil)
			if err != nil {
				t.Fatalf("Unshown() error: %v", err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("Unshown() = %v, want %v", got, tt.want)
			}
		})
	}
}

// A password given under the other of its two names, plaintext-password or
// encrypted-password: what the router holds is the new secret's, and taking
// it away as the old one's would take it with every commit, without end.
func TestUpdateKeepsAPasswordGivenUnderItsOtherName(t *testing.T) {
	const (
		plain = "user x authentication plaintext-password"
		hash  = "user x authentication encrypted-password"
	)
	keys := map[string]string{"user x authentication public-keys me key": "AAAA"}
	alone := `{"user":{"x":{"authentication":{"encrypted-password":"$6$a"}}}}`
	beside := `{"user":{"x":{"authentication":{"encrypted-password":"$6$a","public-keys":{"me":{"key":"AAAA"}}}}}}`
	path := []string{"system", "login"}
	for _, mode := range []Mode{Subtree, Declared} {
		for _, way := range [][2]string{{plain, hash}, {hash, plain}} {
			for config, values := range map[string]map[string]string{alone: nil, beside: keys} {
				before := Spec{Path: path, Mode: mode, Values: values, WriteOnly: []string{way[0]}}
				now := Spec{Path: path, Mode: mode, Values: values, WriteOnly: []string{way[1]}, Drop: map[string]bool{way[0]: true}}
				plan, err := Update(before, now, factsOf(t, "system login", config, nil), nil)
				if err != nil {
					t.Fatalf("Update() error: %v", err)
				}
				if !plan.Empty() {
					t.Errorf("%s, from %q to %q over %s: %v, want nothing taken away", mode, way[0], way[1], config, commands(plan))
				}
			}
		}
		// Given up with nothing in its place, it goes as before.
		before := Spec{Path: path, Mode: mode, Values: keys, WriteOnly: []string{plain}}
		now := Spec{Path: path, Mode: mode, Values: keys, Drop: map[string]bool{plain: true}}
		plan, err := Update(before, now, factsOf(t, "system login", beside, nil), nil)
		if err != nil {
			t.Fatalf("Update() error: %v", err)
		}
		if got := commands(plan); !slices.Equal(got, []string{"delete system login " + hash}) {
			t.Errorf("%s: the password given up: %v, want its hash gone", mode, got)
		}
	}
}

// A write-only secret given up together with the node it is under: one
// command takes both.
func TestUpdateDeletesNothingUnderADeletedNode(t *testing.T) {
	const secret = "id a key"
	path := []string{"service", "https", "api", "keys"}
	facts := factsOf(t, "service https api keys", `{"id":{"a":{"key":"SECRET"},"b":{"key":"OTHER"}}}`, nil)
	before := Spec{Path: path, Lists: map[string][]string{"id": {"a"}}, WriteOnly: []string{secret}}
	for mode, want := range map[Mode][]string{
		Subtree:  {"delete service https api keys id"},
		Declared: {"delete service https api keys id a"},
	} {
		plan, err := Update(before, Spec{Path: path, Mode: mode, Drop: map[string]bool{secret: true}}, facts, nil)
		if err != nil {
			t.Fatalf("Update() error: %v", err)
		}
		if got := commands(plan); !slices.Equal(got, want) {
			t.Errorf("%s: Update() = %q, want %q", mode, got, want)
		}
	}
}

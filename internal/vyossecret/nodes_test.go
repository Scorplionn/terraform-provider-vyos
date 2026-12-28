// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package vyossecret

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
)

func TestIsSecret(t *testing.T) {
	for path, want := range map[string]bool{
		"service https api keys id terraform key":                       true,
		"system login user admin authentication encrypted-password":     true,
		"system login user admin authentication plaintext-password":     true,
		"vpn ipsec authentication psk peer secret":                      true,
		"interfaces wireguard wg0 private-key":                          true,
		"interfaces wireguard wg0 peer a preshared-key":                 true,
		"service snmp v3 user monitor auth encrypted-password":          true,
		"service snmp trap-target 192.0.2.1 community":                  true,
		"high-availability vrrp group INT authentication password":      true,
		"vpn openconnect authentication local-users username x otp key": true,
		"vpn sstp authentication radius server 192.0.2.1 key":           true,
		"pki certificate web private key":                               true,
		"system login user admin authentication public-keys me key":     false,
		"interfaces wireguard wg0 peer a public-key":                    false,
		"interfaces tunnel tun0 parameters ip key":                      false,
		"firewall ipv4 name X rule 10 gre key":                          false,
		"pki key-pair a public key":                                     false,
		"policy route-map X rule 10 match community community-list":     false,
		"service https api graphql authentication secret-length":        false,
		"vpn ipsec authentication psk peer secret-type":                 false,
		"system host-name": false,
		"key":              false,
	} {
		if got := IsSecret(path); got != want {
			t.Errorf("IsSecret(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestHideNames(t *testing.T) {
	tests := []struct {
		name, base  string
		nodes, want []string
	}{
		{"a community is numbered", "service snmp",
			[]string{"community topsecret", "location"}, []string{"community (sensitive value 1)", "location"}},
		{"one community has one number", "service snmp",
			[]string{"community b network", "community a", "community b client"},
			[]string{"community (sensitive value 2) network", "community (sensitive value 1)", "community (sensitive value 2) client"}},
		{"the resource is about the tag node", snmpCommunity,
			[]string{"topsecret authorization"}, []string{"(sensitive value 1) authorization"}},
		{"the resource is about more", "service",
			[]string{"snmp community topsecret"}, []string{"snmp community (sensitive value 1)"}},
		{"the resource is about everything", "",
			[]string{"service snmp community topsecret"}, []string{"service snmp community (sensitive value 1)"}},
		{"the tag node whole names nothing", "service snmp", []string{"community"}, []string{"community"}},
		{"the resource is about one community", snmpCommunity + " topsecret", []string{"network"}, []string{"network"}},
		{"other nodes stay", "vpn", []string{"ipsec", "ipsec interface"}, []string{"ipsec", "ipsec interface"}},
		{"nothing", "vpn", nil, []string{}},
	}
	for _, tt := range tests {
		if got := HideNames(tt.base, tt.nodes); !slices.Equal(got, tt.want) {
			t.Errorf("%s: HideNames() = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// Every leaf of the catalogs that looks like a secret is either taken for one
// or named here as none: a new version of VyOS brings new nodes.
func TestSecretNodesOfTheCatalog(t *testing.T) {
	looksLike := regexp.MustCompile(`pass|secret|key|token|community|md5|credential|private`)
	known := map[string]bool{
		// Numbers, choices and lengths.
		"credentials-ttl": true, "key-exchange": true, "keyboard-layout": true, "rsa-key-size": true,
		"secret-length": true, "secret-type": true, "token-type": true,
		"passive-interface": true, "ipv6-peer-interface-id-secret": true,
		// Lists matched by a route map.
		"community-list": true, "large-community-list": true, "extcommunity": true, "rpki-extcommunity": true,
		// Names of keys that pki keeps, and what is public.
		"auth-key": true, "crypt-key": true, "key-name": true, "local-key": true, "master-key": true,
		"public-key": true, "remote-key": true, "shared-secret-key": true,
	}
	set, err := catalog.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range set.Catalogs() {
		c.Each(func(path string, node catalog.Node) {
			name := path[strings.LastIndex(path, " ")+1:]
			if node.Kind != catalog.KindLeaf || !looksLike.MatchString(name) || known[name] || name == "key" {
				return
			}
			if !IsSecret(path) {
				t.Errorf("%q looks like a secret: add it to secretLeaves, or say here that it is none", path)
			}
		})
	}
}

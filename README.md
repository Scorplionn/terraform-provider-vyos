# Terraform and OpenTofu provider for VyOS

A provider that configures a [VyOS](https://vyos.io) router through its HTTPS API. You say what the configuration under a path has to be, written the way the router's CLI shows it; the provider commits it and reads the router back.

The provider opens nothing but the API: no SSH session, no console. It depends on the Terraform plugin framework and on nothing else.

## Why this provider

- **A plan after a successful apply is empty.** A write is one commit, and the router is read back afterwards: the resource reports success only when the router has what was declared. A value the router reports differently from what was sent is not accepted as done. A `secrets_wo` value is not compared as values are, for the router may not keep it as it was sent; it is checked all the same: the router has to hold it, as it was sent or as the hash it makes of it.
- **Nodes are told apart.** In VyOS a node has one value (`host-name`), several values (`address`, `name-server`), or a named node per value (`route`, `rule`, `user`). They need different handling when a value is removed, and the provider knows which is which from the node catalog of the router's version, not from guessing at the value.
- **A flat map for renderers.** `declaration` holds the whole declaration under `path` in one map: the node catalog says for every entry whether it is a leaf, a multi node, a tag node or a flag, so what a renderer emits goes in as it is. A node that only has to exist is a flag — an empty value in `values` is refused.
- **A move from the earlier provider without import blocks.** A `moved` block carries the old `vyos_config_block_tree` or `vyos_config` state over: the path is kept, the router is read back, and the first apply follows the new configuration's mode — `declared` (the default) adds and touches nothing else, `subtree` removes what is not declared.
- **A typo is found at `plan`, not on the router.** Every path is checked against the catalog of the router's version before anything is sent. A catalog of another version of the same line gives a warning instead of an error; a rolling build is named by its date and taken for a line of its own, so without a catalog of its own nothing is checked; without any catalog the paths are sent as written.
- **One path, one resource.** A resource owns the nodes it declares and nothing else, so resources can share a path: one for the interface, one for its addresses.
- **Secrets stay secret, and are not left unchecked.** Values that must not appear in a plan go in `secrets`; values that must not be written anywhere, not even to the state, go in `secrets_wo`. The provider checks that the router holds each of them all the same, as it was sent or as the hash it makes of it, and every plan tells when one was changed on the router.
- **A change under `service https` is applied like any other.** Such a change restarts the API, and VyOS runs that commit in the background. The provider waits for the API to answer steadily, reads the router, and makes again whatever the restart swallowed. A commit the router refuses in the background is not said to the caller: the provider says that the router still differs, and that the router's log says why.

## Requirements

- OpenTofu or Terraform. For `secrets_wo`, 1.11 or later.
- VyOS 1.5 or newer, with the REST API of the HTTPS service configured. The provider is measured against VyOS 1.5.1 and calls `/info` at startup, which older versions may not answer.
- A node catalog is not needed: the provider carries those of VyOS 1.5.0 and 1.5.1. For another version, including a rolling build, see [The node catalog](#the-node-catalog).

## Getting started

### On the router

```
set service https api keys id terraform key 'A_LONG_RANDOM_SECRET'
set service https api rest
```

The key grants full access to the router: treat it like the root password. Without a certificate of its own the service serves a built-in self-signed one, and says so in its log. Give the router's certificate to the provider, so that the router is known by its certificate. The built-in one is made out to the router's host name, not to its address: when `url` carries the address, name that host in `tls_server_name`.

```
openssl s_client -connect 192.0.2.10:443 -showcerts </dev/null 2>/dev/null \
  | openssl x509 -outform PEM > router-192.0.2.10.pem
openssl x509 -noout -subject -in router-192.0.2.10.pem    # subject=CN = edge-01
```

Check the fingerprint against the one the router's console shows, out of band, the first time.

### Provider

```terraform
terraform {
  required_providers {
    vyos = {
      source = "Scorplionn/vyos"
    }
  }
}

provider "vyos" {
  url = "https://192.0.2.10"

  # The key is in the environment as VYOS_KEY, and so in no file.
  ca_cert_file = "router-192.0.2.10.pem"

  # The built-in certificate is made out to the router's host name, and
  # url carries its address.
  tls_server_name = "edge-01"
}
```

To point OpenTofu or Terraform at a build of your own instead of a release, see [A development build](#a-development-build).

### First resources

```terraform
resource "vyos_config_tree" "system" {
  path = "system"

  values = {
    "host-name"   = "edge-01"
    "domain-name" = "example.net"
    "time-zone"   = "Europe/Berlin"
  }

  # Owned in full: any other name server on the router goes.
  lists = {
    "name-server" = ["192.0.2.53", "2001:db8::53"]
  }
}

resource "vyos_config_tree" "wan" {
  path = "interfaces ethernet eth0"

  values = {
    "description" = "uplink"
    "mtu"         = "9000"
  }

  lists = {
    "address" = ["192.0.2.10/24", "2001:db8::10/64"]
  }
}
```

What is already on the router is imported, not recreated:

```
terraform import vyos_config_tree.system system
```

The state then holds everything the router has under the path; cut it down in the configuration to what the resource should own, and the plan shows what that changes.

The arguments of the provider and of every resource are described in [docs](docs/index.md).

## How it works

### A write

`create` and `update` do the same thing, in this order:

1. Read the configuration under `path`.
2. Make the commands that bring it to what is declared: `set` for what differs or is missing, `delete` for what the resource owns and should not be there.
3. Send them as one commit.
4. Read the router again, and compare. If the router still differs, the plan is made again from what the router now has, and sent; at most twice.

Success is reported only when step 4 finds no difference. A commit the router refuses leaves the configuration as it was, and is reported in the router's own words. A change under `service https` is the exception in form: VyOS answers before the commit has run, and a commit script that refuses it says so to the router's log alone. The provider's error says as much when the router still differs after such a change.

### Kinds of nodes

| The node in VyOS | Example | Argument |
| --- | --- | --- |
| One value | `system host-name` | `values` |
| Several values | `interfaces ethernet eth0 address` | `lists` |
| A named node per value | `protocols static route` | `lists`, with what is under each value declared by a path through it |
| There without a value of its own | `interfaces ethernet eth1 disable` | `flags` |
| One value, not to be shown | a key the router keeps as it is | `secrets` |
| One value, not to be written anywhere | a password the router replaces with a hash | `secrets_wo` |

`values` also takes a node with several values, and asks for that one value to be the only one. The order of a node's values means nothing to the router, and so none to `lists`. The values of a multi node may have spaces in them, as an `openvpn-option` does. The values of a tag node are names of nodes, one component of the path each, and may not.

### What a resource owns

With `mode = "declared"`, the default, a resource owns the nodes it declares and nothing else: whatever else is under `path` stays. With `mode = "subtree"` it owns everything under `path`: what it does not declare, and does not list in `ignore_keys`, is removed — the refresh writes it to the state as `foreign`, the plan shows it as a change, and the apply removes it. Creating such a resource over configuration that is already there is warned of at the plan and refused at the apply, since creating it would remove it; import it first. A plan that changes what an existing `subtree` resource declares, ignores, or its mode, warns when the change makes more configuration foreign, naming the nodes: the apply removes it, and the plan does not show the removal. What the resource declared at the last apply and does not declare any more is removed at the next apply, in the same commit as the rest of the change. The whole configuration cannot be owned in `subtree` mode: taking such a resource away would take the API's keys off the router with everything else, and with them the way back in.

`foreign` lists what the router has under `path` that the resource does not own, as paths; one can be a secret of its own, as the community of an SNMP server, and the plan and the state show it.

### Changes under `service https`

Such a change makes VyOS restart its API. The commit for it runs in the background, and a request arriving meanwhile is answered and not committed. The provider waits for the API to answer steadily again, reads the router, and makes again whatever did not go through.

A commit script that refuses such a change writes so to the router's log alone, and the router keeps its configuration as it was. The provider cannot see the log: it reports that the router still differs after every attempt, and says that the log names the reason. On a router, that is what a change leaving the API without a key comes to.

A change that takes the key the provider signs with off the router leaves nothing to read back with. It is reported with a warning, not an error. A resource being destroyed leaves the state, for no later run could read the router to take it out; a resource that was created or updated stays in the state as declared, and the next refresh fails until the provider is configured with a key the router still has.

### Secrets

`secrets` is `values` for what must not be shown in a plan; it is still written to the state, and compared with the router, so it is for what the router keeps as it was sent. `secrets_wo` is `values` for what must not be written anywhere: it is sent when the resource is created, whenever `secrets_wo_version` changes, and whenever the router does not hold what `secrets_wo` name — every plan compares the two, and what differs is sent at the apply, without a new `secrets_wo_version`. A secret changed on the router is set back, and the plan warns of it. The values are still never compared as values are, since the router may rewrite them when it commits: after they were sent the router is checked to hold them, as it was sent, as for an IPsec pre-shared key, or as what the router made of it. The provider makes that again from the secret and compares the two: for the password of a login user, which the router replaces with a hash, and for the passphrase of an SNMPv3 user, which it replaces with a key. What the router holds is kept in the state as a digest, `secrets_wo_digests`, and nothing of the value. A new `secrets_wo_version` sends everything again, and is what sends a secret the provider cannot check on the router. and fails when a write-only secret was changed on the router, naming the nodes. The value is in no state to be sent again from; change `secrets_wo_version` to have it sent again. What the router made of the value goes with it, when the secret is no longer declared and when the resource is destroyed.

The API key itself is in the state, as every provider's key is. `VYOS_KEY` keeps it out of the configuration file; it does not keep it out of the state.

## Importing what the router already has

A resource takes over a part of the configuration the router already has by import, by the path it is about: the router is the source, and the state has nothing to move over. For each resource:

1. Write the `vyos_config_tree` resource for the path.
2. Import it by its path: `terraform import vyos_config_tree.lan "interfaces ethernet eth1"`.
3. Plan. A plan with nothing to do says the configuration is what the router has. With `mode = "subtree"`, read the plan first: it shows what the resource will remove.

## Development

The checks are the same here and in CI: with no target, `make` runs them all.

```
make            # the checks CI runs, with no target
make test       # unit tests, with the race detector
make e2e        # through a real OpenTofu CLI, against the fake router
make docs       # the schema sections of docs/, from templates/
```

`make docs` regenerates the schema sections of `docs/` with tfplugindocs (a Go tool, see `go.mod`) from `templates/` and the provider's schema: the text around the schema is hand-written, the schema itself is not. tfplugindocs downloads a Terraform CLI to talk to the provider through, so it needs the network. CI refuses a commit where the two have drifted.

`make e2e` runs OpenTofu itself, through [terraform-plugin-testing](https://github.com/hashicorp/terraform-plugin-testing), against a fake router in the same process: no containers, and nothing is installed. An OpenTofu binary named by `TF_ACC_TERRAFORM_PATH` is used as is, a `tofu` in `PATH` is next; only when neither is there does `make e2e` download the OpenTofu release `E2E_TOFU_VERSION` names into `.tofu/`, where the binary is cached across runs. Without any OpenTofu binary the test skips. The test has OpenTofu refuse a configuration that contradicts itself, import, apply, find the next plan empty, change the router behind Terraform's back and find it changed back, lose a commit in a restart of the API, and destroy, the write-only secret included.

```
internal/
  catalog/     the node catalogs of VyOS versions, embedded, and the tree made of one
  converge/    the engine: what the router has, what is declared, and the commands between
  vyosapi/     the client of the HTTPS API
  provider/    the provider and its resources
  fakerouter/  a stand-in for the VyOS API, for the tests; nothing of it is in the provider
test/e2e/      the end-to-end test, and the configuration it applies
tools/         the script that takes a node catalog from a router
docs/          the provider's documentation, as the registries read it
examples/      the examples shown with it
```

### A development build

To try a change on a router before there is a release, build the provider and point a development override at the build:

```
go build -o bin/ .
```

and, in `~/.tofurc` for OpenTofu (or `~/.terraformrc` for Terraform):

```hcl
provider_installation {
  dev_overrides {
    "registry.opentofu.org/Scorplionn/vyos" = "/path/to/terraform-provider-vyos/bin"
  }
}
```

No install, no version, no init: the next `tofu plan` says a development override is in effect and talks to the fresh build. For Terraform the override names the provider as `registry.terraform.io/Scorplionn/vyos`.

### The node catalog

A catalog tells the provider what kind of node each path is, and which paths exist at all. The provider carries those of VyOS 1.5.0 and 1.5.1.

For any other image, including a rolling build, take the catalog from the router and give it to the provider in `catalog_file`:

```
scp tools/vyos-node-catalog.py vyos:/tmp/
ssh vyos python3 /tmp/vyos-node-catalog.py -o /tmp/catalog.json
scp vyos:/tmp/catalog.json .
```

Without one, the provider goes by the line of the router's version. A rolling build is named by its date, `2025.06.12-0025-rolling`, and is taken for a line of its own: without a catalog of its own the paths are sent as written, and nothing is checked. A build of a line the provider carries a catalog for, as `1.5-stream-…`, is checked against the newest catalog of that line, and a path that catalog does not know is a warning. A warning says which of the two it was.

## License

[MIT](LICENSE)

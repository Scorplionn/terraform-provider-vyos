---
page_title: "vyos_config_tree Resource - vyos"
subcategory: ""
description: |-
  The configuration under one path of a VyOS router, declared in full.
---

# Resource: vyos_config_tree

The configuration under one path of a VyOS router, declared in full. The paths are written the way the router's CLI shows them, and the provider knows what kind of node each one is from the node catalog of the router's version or, without one, from what the router reports.

A write is one commit, and the router is read back afterwards: the resource reports success only when the router has the declared configuration. What the resource declared at the last apply and does not declare any more is removed at the next apply, in the same commit. A value that the router reports differently from what was sent is not accepted as done. A `secrets_wo` value is not compared as values are, for the router may not keep it as it was sent; it is checked all the same, see [Secrets](#secrets).

## Example Usage

### A node with one value, and a node with many

`values` asks for a node to carry exactly one value. `lists` asks for a node to carry exactly these values and no others: the router may hold several, and what is not listed goes.

```terraform
resource "vyos_config_tree" "system" {
  path = "system"

  values = {
    "host-name"   = "edge-01"
    "domain-name" = "example.net"
    "time-zone"   = "Europe/Berlin"
  }

  lists = {
    "name-server" = ["192.0.2.53", "2001:db8::53"]
  }
}
```

### Tag nodes

A tag node holds a named node for each of its values, such as a static route per prefix. Its values are listed, and what is under each one is declared by a path through it. A value of a tag node is the name of a node, one component of the path, and cannot have whitespace in it.

```terraform
resource "vyos_config_tree" "static_routes" {
  path = "protocols static"

  # Every other static route goes.
  lists = {
    "route" = ["10.0.0.0/8", "172.16.0.0/12"]
  }

  # next-hop is a tag node too: its value, the address, ends the path.
  flags = [
    "route 10.0.0.0/8 next-hop 192.0.2.1",
    "route 172.16.0.0/12 next-hop 192.0.2.2",
  ]

  values = {
    "route 10.0.0.0/8 description" = "to the lab"
  }
}
```

### One path, two resources

A resource owns the nodes it declares and nothing else, so two resources can share a path when each declares different nodes. What a resource leaves alone is also said in `ignore_keys`, for what the router sets itself.

Moving a node from one resource to another takes two applies: the one that stops declaring it removes it from the router, so the other has to come after it, in its own apply or behind a `depends_on`. In one apply, whichever resource is applied first wins, and the next apply brings the configuration the rest of the way.

```terraform
resource "vyos_config_tree" "wan" {
  path = "interfaces ethernet eth0"

  values = {
    "description" = "uplink"
    "mtu"         = "9000"
  }

  ignore_keys = [
    "address",  # vyos_config_tree.wan_addresses
    "hw-id",    # the router's own
  ]
}

resource "vyos_config_tree" "wan_addresses" {
  path = "interfaces ethernet eth0"

  lists = {
    "address" = ["192.0.2.10/24", "2001:db8::10/64"]
  }
}
```

### Everything under a path

With `mode = "subtree"` the resource owns everything under `path`, and what it does not declare, and does not ignore, is removed. What appears there that the resource does not declare — set by hand, by a script, or left by a resource that is gone — is written to the state by the refresh, as `foreign`, and the plan shows it as a change, to be read before the apply; the apply removes it. A plan that creates such a resource over configuration the router already has warns of it, naming the nodes, and the apply refuses, since creating it would remove it: import the resource first, and the plan shows the whole change. The whole configuration cannot be owned in subtree mode: taking such a resource away would take the API's keys off the router with everything else, and with them the way back in.

```terraform
resource "vyos_config_tree" "syslog" {
  path = "system syslog"

  mode = "subtree"

  # Every other server the router is configured to log to goes.
  lists = {
    "remote" = ["192.0.2.99"]
  }

  values = {
    "remote 192.0.2.99 port" = "514"
  }
}
```

A subtree resource that declares nothing keeps a section clean: whatever appears under its path goes, save what other resources own, named in `ignore_keys`.

```terraform
resource "vyos_config_tree" "vpn" {
  path = "vpn"
  mode = "subtree"

  ignore_keys = ["ipsec"]  # vyos_config_tree.ipsec
}
```

A plan that changes the description of an existing subtree resource — the declaration, `ignore_keys`, or the mode — warns when the change makes more configuration foreign, naming the nodes: the apply removes it, and the plan does not show the removal. A line taken out of `ignore_keys` shows itself in the plan, and what it brings down does not; the warning is where that is said. What the state already holds as `foreign` goes as the plan shows it.

`foreign` holds paths, and a path can be a secret of its own, as the community of an SNMP server is the name of a node under `service snmp community`: such a name is shown as `(sensitive value N)`, one number per name, in `foreign`, in warnings and in errors.

### Secrets

A value that must not be shown in a plan goes in `secrets`. It is still written to the state, and the router is asked whether it has it, as for any value: it is for what the router keeps as it was sent, such as the key of an API key, which the router shows as it is.

A value that must not be written anywhere goes in `secrets_wo`. It is sent when the resource is created, whenever `secrets_wo_version` changes, and whenever the router does not hold it. After the commit the router is checked all the same, and the resource reports success only when the router holds the secret:

- **As it was sent**, when the router keeps the value as it is. That is how a VyOS router keeps most secrets, an IPsec pre-shared key or a WireGuard key among them: what is under the node has to be the value.
- **As what the router makes of it**, where the commit takes the value away and puts a hash beside it. That is so for the password of a login user, where `plaintext-password` becomes `encrypted-password`, and for the passphrase of an SNMPv3 user, where it becomes a key of the router's `engineid`. The provider makes the hash again from the secret, with the salt or the engine identifier the router names, and compares the two.

Where the provider cannot tell what the router holds from the secret, a hash of a kind it does not know, it says so in a warning, and checks only that the router goes on holding it.

#### What is sent, and when

Every plan compares `secrets_wo` with the router, and what differs is sent at the next apply, without a new `secrets_wo_version`: a key added, a value changed where it comes from, a secret changed on the router. After the apply the state holds the digests of what the router came to hold, and the next plan has nothing to do.

A secret changed on the router is set back from `secrets_wo`, and the plan warns of it, naming the node. If a value in the source changed between the plan and the apply, the new value is what is sent.

`secrets_wo_version` stays: changing it sends everything again, and it is the way to send a secret the provider cannot check on the router — one the router holds in a form it cannot tell the value from, said in a warning after the commit. A node that `secrets_wo` no longer names is a change of its own: the plan shows it in `secrets_wo_keys`, and the apply takes it away. All of them go when the resource is destroyed.

```terraform
resource "vyos_config_tree" "login" {
  path = "system login"

  values = {
    "user admin full-name" = "Administrator"
  }

  # The router replaces the password with a hash when it commits. The
  # provider checks that the hash is this password's, and keeps a digest of
  # it: a password changed on the router is set back at the next apply, and
  # the plan warns of it.
  secrets_wo = {
    "user admin authentication plaintext-password" = "correct horse battery staple"
  }

  # Change this to send the password again.
  secrets_wo_version = "1"
}
```

```terraform
resource "vyos_config_tree" "api" {
  path = "service https"

  lists = {
    "api keys id" = ["terraform"]
  }

  secrets_wo = {
    "api keys id terraform key" = "A_LONG_RANDOM_SECRET"
  }

  # The router keeps the key as it is. The provider checks that it holds
  # it, and goes on checking that it is not changed.

  # Change this to send the key again.
  secrets_wo_version = "1"
}
```

`secrets_wo` needs OpenTofu 1.11 or later, or Terraform 1.11 or later.

### One map for everything

For a configuration a renderer produces, `declaration` holds what `values`, `lists` and `flags` split by the kind of the node. The key is a path relative to `path`; the catalog of the router's version says what the node is, and the value follows:

```terraform
resource "vyos_config_tree" "system" {
  path = "system"

  declaration = {
    "host-name"     = "edge-01"
    "name-server"   = jsonencode(["192.0.2.53", "8.8.8.8"])
    "syslog"        = ""
    "syslog remote" = jsonencode(["192.0.2.99"])
  }
}
```

A leaf takes the value; a multi or a tag node takes a JSON array made with `jsonencode` — the multi's values, or the tag node's node names; an empty string declares the node as a flag, which is also the one way to declare a node that only has to exist: an empty value in `values` or `secrets` is refused. The catalog must know the node, and no other argument may declare it. The arrays are read as sets: their order means nothing, and the state keeps them as written while the router holds the same values.

### The API's own keys

A resource that owns the keys of the API works like any other, with two limits, measured on a router:

- **The last key stays.** A change that leaves the API without a key is answered as committed, and refused in the background: the router keeps its configuration as it was, and the provider reports that the router still differs. The router's log (`show log`) says why.
- **Destroying the key the provider signs with leaves nothing to read back with.** The provider reports such a change with a warning instead of an error, and the resource leaves the state: no later run could read the router to take it out. Configure the provider with a key the router still has before the next run.

### Values the router refuses

A value with a double or single quote in it (`"` or `'`) is refused by the router, and with it the whole commit. The router's words are in the error.

## Coming from the earlier provider

A `moved` block carries the state of the earlier provider's resource over, without hand-made import blocks. The path goes with it, the router is read back on the refresh that follows, and the first apply follows the mode of the new configuration: in `declared` mode (the default) it adds what the configuration declares and touches nothing else; in `subtree` mode everything under the path that the configuration does not declare is removed, as `subtree` always does — read the plan first. What the old configuration owned but the new one does not declare stays on the router in `declared` mode: declare it, or import the resource to take it down.

```terraform
moved {
  from = vyos_config_block_tree.lan
  to   = vyos_config_tree.lan
}
```

The earlier provider's `vyos_config_block_tree` and `vyos_config` are accepted; anything else is refused. The move needs Terraform or OpenTofu 1.8 or later. Several `vyos_config` under one parent move into several trees on the same path, which resources support: each declares its own nodes.

## Import

A resource is imported by its path. The state then holds everything the router has under the path, as the router has it: copy what the resource should own into the configuration, and the next plan shows what that changes. The router has to have configuration under the path: an ID the router has nothing under is refused.

The leaves that hold secrets — the key of an API key, a pre-shared key, the hash of a password — are imported as write-only ones: their paths are in `secrets_wo_keys`, a digest of what the router holds is in `secrets_wo_digests`, and their values are in neither the plan nor the state. Name them in `secrets_wo` (the value the router is to hold, which it keeps as it was sent or rewrites when it commits) or in `secrets` (a value that is all right to keep in the state), and nothing is sent where the router already holds what is named. A secret that stays un-named goes off the router when the secrets are next sent, and all of them go with the resource when it is destroyed.

The name of an SNMP community is a secret of its own: in `foreign`, in warnings and in errors it is shown as `(sensitive value N)`, one number per name. What the provider takes for a secret is its own list of the nodes; a secret declared in `values`, `lists` or `declaration` is shown as what it is, and a community imported together with its tag node is one of the tag node's values in `lists` — it is seen there, as are the keys of WEP, which a node with several values holds.

```
terraform import vyos_config_tree.system system
```

The ID `root` is the resource about the whole configuration, whose path is the empty string.

<!-- schema generated by tfplugindocs -->
## Schema

### Required

- `path` (String) The configuration path the resource is about, such as `system`, `interfaces ethernet eth0` or `protocols static`. The empty string is the whole configuration. Changing it replaces the resource.

### Optional

> **NOTE**: [Write-only arguments](https://developer.hashicorp.com/terraform/language/resources/ephemeral#write-only-arguments) are supported in Terraform 1.11 and later.

- `declaration` (Map of String) Paths are relative to `path` and written the way the CLI shows them. One map for what `values`, `lists` and `flags` split by the kind of the node: the key is a path relative to `path`, and the catalog of the router's version says what the node is. A leaf takes the value; a multi or a tag node takes a JSON array of strings, made with `jsonencode` (the multi's values, or the tag node's node names); an empty string declares the node as a flag. An entry may not name a node that `values`, `secrets`, `lists` or `flags` name, and the catalog must know the node, or the entry is refused. The arrays are read as sets: their order means nothing, and the state keeps them as written while the router holds the same values.
- `flags` (Set of String) Paths are relative to `path` and written the way the CLI shows them. Nodes that must exist, whatever their contents: `disable`, or `ethernet eth0` for an interface that other resources fill. A flag never removes what is under the node. This is the one way to declare a node that only has to exist: an empty value in `values` or `secrets` is refused.
- `ignore_keys` (Set of String) Paths are relative to `path` and written the way the CLI shows them. What this resource leaves alone, such as `hw-id`, which the router sets itself. In `subtree` mode it is not removed, and neither is any node it is under.
- `lists` (Map of Set of String) Paths are relative to `path` and written the way the CLI shows them. Each names a node that must carry exactly these values and no others: a multi node (`name-server = ["1.1.1.1", "8.8.8.8"]`), or a tag node, whose values are nodes of their own (`rule = ["10", "20"]` removes every other rule, with what is under it). The order of the values means nothing. An empty list removes every value.
- `mode` (String) How much of what is under `path` the resource owns. `declared`: the nodes it declares and nothing else. `subtree`: everything under `path`; what it does not declare, and does not ignore, is removed. Default `declared`.
- `secrets` (Map of String, Sensitive) Paths are relative to `path` and written the way the CLI shows them. What `values` is, for values that must not be shown in the plan. They are still written to the state, and compared with the router: for what the router keeps as it was sent.
- `secrets_wo` (Map of String, Sensitive, [Write-only](https://developer.hashicorp.com/terraform/language/resources/ephemeral#write-only-arguments)) Paths are relative to `path` and written the way the CLI shows them. What `values` is, for values that must not be written anywhere, neither to the plan nor to the state. Needs Terraform or OpenTofu 1.11 or later. They are sent when the resource is created, whenever `secrets_wo_version` changes, and whenever the router does not hold them: every plan compares the two, and what differs is sent at the apply. It fits nodes whose value the router rewrites when it commits, such as `plaintext-password`. After they were sent the router is asked to hold them all the same: as they were sent, or as the hash it makes of them, which is checked for the password of a login user and for the key of an SNMPv3 user. What it holds then is kept as a digest, with which every later plan tells whether a write-only secret was changed on the router. What the router made of such a value, as the hash of a password, goes with it.
- `secrets_wo_version` (String) Any string; a new one sends all of `secrets_wo` again. It is not needed when `secrets_wo` change: the provider compares `secrets_wo` with the router at every plan, and sends what differs. A secret the router holds in a form the provider cannot check is the exception: its new value is sent only with a new `secrets_wo_version`.
- `values` (Map of String) Paths are relative to `path` and written the way the CLI shows them. Each names a node that must carry exactly this one value: a leaf (`host-name = "vyos"`), or a multi node that must be left with this one value alone (`address = "192.0.2.1/24"` takes the node's other values away). The empty value is refused: a node that only has to exist is declared in `flags`.

### Read-Only

- `foreign` (Set of String) Paths are relative to `path` and written the way the CLI shows them. What the router has under `path` that this resource does not declare and does not ignore. `subtree` mode removes it: the refresh writes it here, the plan shows it as a change, and the next apply removes it. `declared` mode leaves it and reports nothing. The names are paths, and one can be a secret of its own, as the community of an SNMP server: such a name is shown as `(sensitive value N)`, one number per name, in `foreign`, in warnings and in errors. The list of the nodes the provider takes for secrets is its own; a secret declared in `values`, `lists` or `declaration` is shown as what it is.
- `id` (String) The path, or `root` for the whole configuration.
- `secrets_wo_digests` (Map of String, Sensitive) Paths are relative to `path` and written the way the CLI shows them. For every node `secrets_wo` set, a digest of what the router came to hold under it, which is not the value: the value is in no state. Every plan compares the router with these digests: what the router does not hold as it did is sent again, and what changed on the router is said in a warning, naming the nodes. In a plan that changes anything, the digests are shown as known after apply, for the apply decides them. The digests are marked sensitive: a salted hash still lets a weak password be told apart by brute force. Sensitive hides them from the plan and the CLI output; the state still holds them — restrict who can read it.
- `secrets_wo_keys` (Set of String) Paths are relative to `path` and written the way the CLI shows them. The nodes that `secrets_wo` set, by path. The values are kept nowhere, not in the state; the paths are, and are what the resource takes away when it is destroyed, or at the next apply after `secrets_wo` no longer names one of them. The plan writes them as the configuration has them: a key added or taken out is a change of its own there.



# Changelog

All notable changes to the provider are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the versions follow [Semantic Versioning](https://semver.org/).

## [0.1.9] - 2026-12-29

### Fixed

- What the router has under a `subtree` resource's path, and the resource does not declare, was written to the state as `foreign` and made no change in the plan: the plan said `No changes`, and the removal waited for a change of its own. `foreign` is a change of its own now: the plan shows it going, and the apply removes it. **The first plan after the upgrade may show removals: read it before the apply.** With that the only change, `secrets_wo_digests` is shown as known after apply, for the apply decides it. Found in 0.1.8.
- A plan that changes the description of an existing `subtree` resource — its declaration, `ignore_keys`, or the mode — warns of the configuration the change makes foreign, naming the nodes: the apply removes it, and without the warning the plan would not show the removal. A line taken out of `ignore_keys`, or a change of the mode, measures what is under the path against the new description. Found in 0.1.8.
- A key added to `secrets_wo` without a new `secrets_wo_version` was never sent, and nothing said so. In `subtree` mode, with the node on the router already, the state held it as `foreign` for good. Found in 0.1.8.
- A password moved in `secrets_wo` from `encrypted-password` to `plaintext-password`, or in `declared` mode the other way, never settled: every commit set the new one and took away what the router held as the old one, and the apply failed with "the router still differs". Found in 0.1.8.

### Changed

- `secrets_wo` is compared with the router at every plan, and what differs is sent, without a new `secrets_wo_version`: a key added, a value changed where it comes from, a secret changed on the router. **A secret changed on the router no longer fails the plan: the plan warns, naming it, and the apply sets it back from `secrets_wo`. The first plan after the upgrade may show secrets that were changed without a new version: read it before the apply.** A new `secrets_wo_version` still sends them all, and is what sends a secret the provider cannot check on the router.
- A key taken out of `secrets_wo` is a change of its own: the plan shows it in `secrets_wo_keys`, and the apply removes the node.

### Added

- A plan that creates a `subtree` resource over configuration the router already has warns of it, naming the nodes in its summary; the apply refuses, as before, and says how to import the resource first. The warning waits for values that are not known yet and for the router to answer.

### Security

- An import wrote every value under the path to `values`, secrets among them: an API key, a pre-shared key or the hash of a password was in the plan and in the state as open text. A secret is imported as a write-only one now: its path is in `secrets_wo_keys`, a digest in `secrets_wo_digests`, and the value nowhere. **If a resource with secrets was imported with an earlier version, look for them in the logs of its first plan and in the old versions of the state, and change them.** Found in 0.1.8.
- The name of an SNMP community, which is a secret, is shown as `(sensitive value N)` in `foreign`, in warnings and in errors.
- Errors and the log show `(sensitive value)` in place of what `secrets` and `secrets_wo` hold, also where the router repeats a value in its answer.

## [0.1.8] - 2026-12-22

### Security

- `secrets_wo_digests` is marked sensitive. The digests are salted hashes of what the router holds of a `secrets_wo` value — as the hash of a password — and a plan printed them: no open password is there, but a weak password can be told apart from such a hash by brute force. The plan and the CLI output now show `(sensitive value)` in their place. Sensitive hides them from the plan and the CLI output; the state still holds them, and its access needs restricting.

## [0.1.7] - 2026-12-22

### Fixed

- A read made while the router is still committing a change under `service https` is waited out. The answer is then a diff, with `+`, `-` or `>` before the node names, and those were read as nodes: the next attempt tried to delete them and the router refused it ("Configuration path: [service https allow-client +address] is not valid"). Found in 0.1.6.

## [0.1.6] - 2026-12-22

### Fixed

- A resource whose `path` is a tag node, such as `system login user`, `vpn ipsec ike-group` or `interfaces virtual-ethernet`, reads the router's answer. The router puts the content under the node's own name, and that was read as one more level: nothing declared was found ("the router still differs … delete … user user (not declared)"), a write-only secret under it was reported as not held, and in `subtree` mode entries to remove were not seen. With the answer read, `subtree` removes what is not declared under such a path, as it says. Found in 0.1.5.

## [0.1.5] - 2026-12-22

### Fixed

- A `subtree` resource no longer takes a write-only secret for a node that is not declared. A secret the router keeps where it was set (a WireGuard private key, an IPsec pre-shared key, an API key) was deleted and set again in one commit while it was being sent, so the write never converged ("the router still differs after 2 attempts: delete … (not declared)"), and an update that did not send it, `secrets_wo_version` unchanged, would have deleted it. Found in 0.1.4.
- `flags = []` no longer fails the apply with "Provider produced inconsistent result after apply": the state turned the empty set into null. Found in 0.1.4.

## [0.1.4] - 2026-12-22

### Fixed

- A `declaration` array written in another order than sorted no longer fails the plan with "Provider produced invalid plan … does not match config value". The plan sorted the arrays, and the plan of an argument that is not computed must be its configuration. The plan now keeps the array as written, and so does the state while the router holds the same values, in any order and with any repeats; values the router holds besides come back sorted, and the next plan shows the declared array. A state written by 0.1.3 or earlier holds the arrays sorted: a configuration in another order shows the array as changed once, with nothing sent to the router. Found in 0.1.3.

## [0.1.3] - 2026-12-22

### Fixed

- The release page carries the version's own section of the changelog; the bodies of 0.1.0, 0.1.1 and 0.1.2 were empty. The release workflow sets the body now, and the three releases were filled in.
- A `subtree` resource whose `path` is not known yet no longer fails `tofu validate` and plan with "the whole configuration cannot be owned in subtree mode". An unknown path was taken for the empty one, which is the whole configuration; every path is unknown at `validate` of a module whose paths are variables (`for_each = var.paths`). What such a resource declares is still checked, and the empty path is still refused in subtree mode. Found in 0.1.2.

## [0.1.2] - 2026-12-21

### Fixed

- `declaration` no longer fails `tofu validate` and the first plan: with the provider not configured yet — a configure deferred over unknown arguments — the split by node kinds waits for the catalog the configured provider will have, instead of refusing. Found in 0.1.1.

## [0.1.1] - 2026-12-21

### Added

- `declaration`: everything the resource is to hold under `path`, in one flat map, for what a renderer emits. The key is a path relative to `path`, and the node catalog of the router's version says what the node is, so the value follows: a leaf takes the value, a multi or a tag node takes a JSON array made with `jsonencode`, an empty string declares the node as a flag. An entry may not name a node another argument declares, and the catalog must know the node. The arrays are read as sets: their order means nothing, and the state keeps them sorted.
- A `moved` block from the earlier provider's `vyos_config_block_tree` and `vyos_config` (Terraform or OpenTofu 1.8 or later). The path is carried over, the router is read back on the refresh that follows, and the first apply follows the mode of the new configuration: `declared` (the default) adds and touches nothing else, `subtree` removes what is not declared under the path, as subtree always does. Several `vyos_config` under one parent move into several trees on the same path, which resources support.

### Changed

- An empty value in `values` or `secrets` is refused: a node that only has to exist is declared in `flags`, which is the one way.

## [0.1.0] - 2026-12-20

### Added

- The provider, talking to one VyOS router through its HTTPS API and by nothing else.
- `vyos_config_tree`: the configuration under one path, declared in full. A write is one commit, and the router is read back before success is reported. `values`, `lists`, `flags`, `secrets`, `secrets_wo` and `ignore_keys`; `declared` and `subtree` modes; `foreign` for what the router has that the resource does not own; import by path. A `secrets_wo` value is in no plan and in no state; its path is in the state, so that the node is taken away when the resource is destroyed, together with what the router made of the value, as the hash of a password.
- After `secrets_wo` values were sent, the router is checked to hold them: as they were sent, or as what its commit makes of them, which the provider makes again from the value and compares. It is checked for the password of a login user (`plaintext-password`, which the router replaces with a SHA-512 crypt hash) and for the passphrase of an SNMPv3 user (which it replaces with a key of its `engineid`). What the router holds is kept in the state as a digest, `secrets_wo_digests`, and nothing of the value. Every plan checks the router against these digests, and fails with `A write-only secret was changed on the router` when one was changed on the router, naming the nodes; change `secrets_wo_version` to have the secrets sent again. A state from before keeps no digests and is checked as before.
- Node catalogs of VyOS 1.5.0 and 1.5.1, embedded in the provider. Every path is checked at plan time. A catalog of the router's own version, taken from the router with `tools/vyos-node-catalog.py`, can be given in `catalog_file`.
- A change under `service https`, which restarts the API, is applied like any other: the provider waits for the API and makes again what the restart swallowed. When the router still differs after such a change, the error says that the commit may have been refused in the background, where only the router's log tells of it.
- A warning, not an error, when a change takes the key the provider signs with off the router: nothing can be read back then. A resource being destroyed leaves the state; one that was created or updated stays in the state, and the next refresh fails until the provider is configured with a key the router still has.
- A warning when the router's address is `http://` and not a loopback address: the API key then travels unencrypted.
- What the resource declared at the last apply and does not declare any more is removed from the router at the next apply, in the same commit as the rest of the change, in either mode.
- The values of a multi node in `lists` may have spaces in them, as an `openvpn-option`; the value of a tag node, which is a component of the path, is refused when the catalog knows the node for a tag node.
- `VYOS_URL` works: `url` was required in the configuration, so the environment variable was never read. Any argument that is not known yet, as when a value comes from another resource's attribute, defers configuring the provider to apply.
- A request that failed in a way that may be sent again waits before the router is read again: as after a change under `service https`, or for a pause that grows with the attempts. A reading that meets the restart of the API is tried a couple of times over a couple of seconds, and one that goes on is said as it is.
- Importing an ID the router has nothing under is refused, instead of making a resource over nothing.
- The whole configuration cannot be owned in `subtree` mode.
- A value of `VYOS_SAVE` or `VYOS_INSECURE_SKIP_VERIFY` that is not a boolean is an error, naming the words it takes.

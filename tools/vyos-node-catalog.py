#!/usr/bin/env python3
# Copyright (c) 2026 Konstantin Satvaldyev
# SPDX-License-Identifier: MIT

"""
Builds a machine-readable catalog of VyOS node types from the compiled
vyatta-cfg templates, for the provider's catalog_file.

Why: at the CLI level a multi-value leaf and a tag node look identical.
    set interfaces ethernet eth1 address 10.0.0.1/24   <- multi-value leaf
    set protocols static route 10.0.0.0/8 ...          <- tag node
The provider has to know which is which: to take one value of a node
without taking its others with it, to delete a node whole, and to write
the values the way the router's CLI takes them.

The router itself is the source of truth:
    "multi:" in node.def       -> multi-value leaf
    a node.tag subdirectory    -> tag node

Run on the router:
    python3 vyos-node-catalog.py -o catalog.json

Locally, against a copied tree:
    scp -r vyos:/opt/vyatta/share/vyatta-cfg/templates ./templates
    python3 vyos-node-catalog.py --root ./templates --version 1.5.0 -o catalog.json

The catalog names the image version it was taken from, which is how the
provider picks it, so the version has to be right: pass --version when it
cannot be told from the templates. On an image change regenerate the
catalog and diff it: VyOS migrations rename paths between releases.
"""

import argparse
import json
import os
import sys

DEFAULT_ROOT = "/opt/vyatta/share/vyatta-cfg/templates"

# Node classification:
#   tag        - the value becomes a child node name (node.tag); encoded
#                with the value in the key: {"route 10.0.0.0/8 distance": "1"}
#   multi      - a leaf accepting several values; encoded as a JSON list:
#                {"address": jsonencode([...])}
#   leaf       - a leaf with a single value: {"mtu": "1500"}
#   valueless  - a leaf with no value:       {"parameters nolearning": ""}
#   container  - an intermediate node, never emitted on its own
KINDS = ("tag", "multi", "leaf", "valueless", "container")


def parse_node_def(path):
    """Extracts the multi: flag and the declared type: from node.def."""
    multi = False
    node_type = None
    try:
        with open(path, "r", errors="replace") as fh:
            for line in fh:
                if line.startswith("multi:"):
                    multi = True
                elif line.startswith("type:") and node_type is None:
                    node_type = line.split(":", 1)[1].strip()
    except OSError as exc:
        print("warn: %s: %s" % (path, exc), file=sys.stderr)
    return multi, node_type


def detect_version(root):
    """Image version. Without it the catalog is useless - it is tied to one."""
    try:
        with open("/usr/share/vyos/version.json") as fh:
            data = json.load(fh)
            if isinstance(data, dict) and data.get("version"):
                return data["version"]
    except Exception:
        pass
    for candidate in ("/opt/vyatta/etc/version", "/etc/vyos/version"):
        try:
            with open(candidate) as fh:
                text = fh.read().strip()
                if text:
                    return text.split()[-1]
        except Exception:
            continue
    return "unknown"


def build(root):
    nodes = {}
    for dirpath, dirnames, filenames in os.walk(root):
        if "node.def" not in filenames:
            continue

        rel = os.path.relpath(dirpath, root)
        if rel == ".":
            continue

        parts = rel.split(os.sep)

        # node.tag is the value slot of the parent tag node, not a node
        # in its own right.
        if parts[-1] == "node.tag":
            continue

        cli_path = " ".join("*" if p == "node.tag" else p for p in parts)

        multi, node_type = parse_node_def(os.path.join(dirpath, "node.def"))
        is_tag = os.path.isdir(os.path.join(dirpath, "node.tag"))
        child_dirs = [d for d in dirnames if d != "node.tag"]

        if is_tag:
            kind = "tag"
        elif multi:
            kind = "multi"
        elif node_type:
            kind = "leaf"
        elif child_dirs:
            kind = "container"
        else:
            kind = "valueless"

        entry = {"kind": kind}
        if node_type:
            entry["type"] = node_type
        nodes[cli_path] = entry

    return nodes


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=DEFAULT_ROOT,
                    help="template directory (default %s)" % DEFAULT_ROOT)
    ap.add_argument("--version", default=None,
                    help="image version; auto-detected by default")
    ap.add_argument("-o", "--output", default="-",
                    help="output file, '-' for stdout")
    ap.add_argument("--stats", action="store_true",
                    help="print a per-kind summary to stderr")
    args = ap.parse_args()

    if not os.path.isdir(args.root):
        print("error: no template directory at %s" % args.root, file=sys.stderr)
        return 2

    nodes = build(args.root)
    if not nodes:
        print("error: no nodes found, check --root", file=sys.stderr)
        return 2

    version = args.version or detect_version(args.root)
    if version == "unknown":
        print("error: cannot tell the image version from the templates; pass --version, e.g. --version 1.5.1",
              file=sys.stderr)
        return 2

    catalog = {
        "meta": {
            "vyos_version": version,
            "template_root": args.root,
            "node_count": len(nodes),
        },
        "nodes": dict(sorted(nodes.items())),
    }

    text = json.dumps(catalog, indent=2, sort_keys=False, ensure_ascii=False)
    if args.output == "-":
        print(text)
    else:
        with open(args.output, "w") as fh:
            fh.write(text + "\n")
        print("wrote %s (%d nodes)" % (args.output, len(nodes)), file=sys.stderr)

    if args.stats:
        counts = {}
        for entry in nodes.values():
            counts[entry["kind"]] = counts.get(entry["kind"], 0) + 1
        for kind in KINDS:
            print("%-10s %d" % (kind, counts.get(kind, 0)), file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())

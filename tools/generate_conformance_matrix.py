#!/usr/bin/env python3
"""Generate the cross-binding conformance coverage matrix.

Reads conformance/v1/manifest.json and conformance/bindings/*.json (or
conformance/capabilities.json from local binding checkouts with
--bindings-root), snapshots capabilities into conformance/bindings/, and
updates the matrix in docs/cross-binding-conformance.adoc.

Usage:
  tools/generate_conformance_matrix.py [--bindings-root DIR]
"""

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BINDINGS = [
    ("rnp-rs", "rnp-rs"),
    ("rnp-wasm", "rnp-wasm"),
    ("ruby-rnp", "ruby-rnp"),
    ("py-rnp", "py-rnp"),
    ("php-rnp", "php-rnp"),
    ("swift-librnp", "swift-librnp"),
]
BEGIN = "// BEGIN GENERATED MATRIX"
END = "// END GENERATED MATRIX"


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def case_supported(case, caps):
    if case.get("operation") not in caps.get("operations", {}):
        return False
    if not caps["operations"].get(case["operation"]):
        return False
    features = set(caps.get("features", []))
    return all(feature in features for feature in case.get("capabilities", []))


def build_matrix(manifest, bindings):
    rows = []
    for op in manifest["operations"]:
        op_id = op["id"]
        cases = [case for case in manifest["cases"] if case["operation"] == op_id]
        cells = []
        for name, _ in BINDINGS:
            caps = bindings.get(name)
            if not caps:
                cells.append("no")
                continue
            supported = sum(1 for case in cases if case_supported(case, caps))
            if supported == len(cases) and cases:
                cells.append("yes")
            elif supported:
                cells.append("partial (%d/%d)" % (supported, len(cases)))
            else:
                cells.append("no")
        rows.append((op_id, op.get("description", ""), cells))
    return rows


def render_matrix(manifest, bindings):
    rows = build_matrix(manifest, bindings)
    lines = [BEGIN]
    lines.append("|===")
    lines.append("| Operation | " + " | ".join(name for name, _ in BINDINGS))
    for op_id, _, cells in rows:
        lines.append("| `%s` | %s" % (op_id, " | ".join(cells)))
    lines.append("|===")
    lines.append("")
    lines.append("Binding capability snapshot:")
    lines.append("")
    for name, _ in BINDINGS:
        caps = bindings.get(name)
        if not caps:
            lines.append("* `%s`: not reported" % name)
            continue
        features = ", ".join("`%s`" % f for f in caps.get("features", [])) or "none"
        notes = (" — " + caps["notes"]) if caps.get("notes") else ""
        lines.append("* `%s` (`%s`): features %s%s" % (
            name, caps.get("runner", "unknown"), features, notes))
    lines.append(END)
    return "\n".join(lines)


def update_doc(doc_path, matrix):
    if os.path.exists(doc_path):
        with open(doc_path, encoding="utf-8") as f:
            text = f.read()
    else:
        text = "= Cross-binding conformance\n\n"
    if BEGIN in text and END in text:
        start = text.index(BEGIN)
        end = text.index(END) + len(END)
        text = text[:start] + matrix + text[end:]
    else:
        if not text.endswith("\n"):
            text += "\n"
        text += "\n" + matrix + "\n"
    with open(doc_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--bindings-root",
        help="directory containing binding repository checkouts "
             "(rnp-rs, rnp-wasm, ruby-rnp, py-rnp, php-rnp, swift-librnp)")
    parser.add_argument(
        "--bindings-dir",
        default=os.path.join(ROOT, "conformance", "bindings"),
        help="directory holding the checked-in capability snapshots",
    )
    args = parser.parse_args()

    manifest = load_json(os.path.join(ROOT, "conformance", "v1", "manifest.json"))
    bindings = {}
    if args.bindings_root:
        os.makedirs(args.bindings_dir, exist_ok=True)
        for name, dirname in BINDINGS:
            path = os.path.join(args.bindings_root, dirname, "conformance", "capabilities.json")
            if not os.path.isfile(path):
                print("warning: %s has no %s" % (dirname, path), file=sys.stderr)
                continue
            caps = load_json(path)
            if caps.get("corpus_version") != manifest["version"]:
                print("warning: %s reports corpus_version %r, expected %r" % (
                    name, caps.get("corpus_version"), manifest["version"]), file=sys.stderr)
            bindings[name] = caps
            with open(os.path.join(args.bindings_dir, name + ".json"), "w",
                      encoding="utf-8", newline="\n") as f:
                json.dump(caps, f, indent=2, sort_keys=True)
                f.write("\n")
    else:
        for name, _ in BINDINGS:
            path = os.path.join(args.bindings_dir, name + ".json")
            if os.path.isfile(path):
                bindings[name] = load_json(path)

    matrix = render_matrix(manifest, bindings)
    update_doc(os.path.join(ROOT, "docs", "cross-binding-conformance.adoc"), matrix)
    print("updated docs/cross-binding-conformance.adoc")
    return 0


if __name__ == "__main__":
    sys.exit(main())

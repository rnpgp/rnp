#!/usr/bin/env python3
"""Shared helpers for the capability-report consumers.

The single algorithm registry (src/lib/crypto/alg_registry.{h,cpp}) serialises
itself through `rnp --capabilities`. The documentation capability matrix
(tools/generate-capability-matrix.py, issue #2645) and the CycloneDX CBOM
generator (tools/generate-cbom.py, issue #2646) both consume that JSON report;
this module is the code they share: loading the report and the few registry
semantics that must agree between the two consumers.

Stdlib only: the generators must run in any release/CI environment without
extra dependencies.
"""

import json
import subprocess

# Registry rows with this (type, name) pair mark the *absence* of an AEAD
# algorithm in the OpenPGP feature list ("None"); they are a registry row but
# not a cryptographic asset, so the CBOM excludes them (the matrix keeps them,
# since the matrix documents every registry row). The generator test asserts
# both consumers agree on this rule.
AEAD_NONE_MARKER = ("aead", "None")

# Registry type order used by both consumers for deterministic, grouped rows.
TYPE_ORDER = ["cipher", "hash", "public-key", "kem", "aead"]


def type_rank(type_name):
    """Sort key: registry types in their canonical order, unknown last."""
    return TYPE_ORDER.index(type_name) if type_name in TYPE_ORDER else len(TYPE_ORDER)


def is_cryptographic_asset(row):
    """Whether a registry row corresponds to a real cryptographic asset.

    Everything except the AEAD "None" marker row does.
    """
    return (row["type"], row["name"]) != AEAD_NONE_MARKER


def load_report(rnp=None, report=None):
    """Load a capability report, either by running `rnp --capabilities`
    (rnp=<path to the rnp binary>) or from a previously captured JSON file
    (report=<path>). Returns the parsed document.
    """
    if bool(rnp) == bool(report):
        raise SystemExit("error: exactly one of --rnp or --capability-report is required")
    if rnp:
        proc = subprocess.run([rnp, "--capabilities"], capture_output=True, text=True)
        if proc.returncode != 0:
            raise SystemExit(
                "error: %s --capabilities failed (exit %d): %s"
                % (rnp, proc.returncode, proc.stderr.strip())
            )
        text = proc.stdout
    else:
        with open(report, "r", encoding="utf-8") as f:
            text = f.read()
    doc = json.loads(text)
    for key in ("rnpVersion", "backend", "backendVersion", "algorithms"):
        if key not in doc:
            raise SystemExit("error: capability report lacks %r" % key)
    if not isinstance(doc["algorithms"], list):
        raise SystemExit("error: capability report 'algorithms' is not a list")
    return doc


def backend_slug(doc):
    """File-name-safe backend identifier from the report ("Botan" -> "botan")."""
    return doc["backend"].strip().lower()


def version_slug(doc):
    """File-name-safe version identifier from the report."""
    return "".join(c if (c.isalnum() or c in ".-+~") else "_" for c in doc["rnpVersion"])


def sorted_rows(rows, skip_marker=False):
    """Registry rows in the canonical deterministic order: grouped by type,
    alphabetical by name within a type. With skip_marker, the AEAD "None"
    marker row is dropped (the CBOM's asset list).
    """
    result = sorted(rows, key=lambda r: (type_rank(r["type"]), r["name"]))
    if skip_marker:
        return [r for r in result if is_cryptographic_asset(r)]
    return result

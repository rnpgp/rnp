#!/usr/bin/env python3
"""Validate release CBOM and capability-matrix artifacts (issue #2985).

Checks the generated CycloneDX 1.7 CBOM and algorithm capability matrix for
structural and content integrity before they are attached to a release:

* CBOM: CycloneDX 1.7 envelope, librnp metadata component, non-empty
  cryptographic-asset components with algorithm properties, and a dependency
  graph whose `provides` list matches the asset set exactly;
* capability matrix: generated-file header, table header, and at least one
  algorithm row;
* optionally validates the CBOM against the official CycloneDX 1.7 JSON
  schema when the `jsonschema` module is importable (skipped with a notice
  otherwise or when the schema cannot be fetched offline).

Stdlib only apart from the optional jsonschema module.
"""

import argparse
import json
import os
import sys
import tempfile
import urllib.error
import urllib.request

SCHEMA_BASE = "https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema"
SCHEMA_FILES = ["bom-1.7.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"]
EXPECTED_SCHEMA_SUFFIX = "bom-1.7.schema.json"
EXPECTED_SPEC_VERSION = "1.7"

IMPLEMENTATIONS = []
PRIMITIVES = {
    "ae",
    "block-cipher",
    "hash",
    "kem",
    "key-agree",
    "pke",
    "signature",
    "stream-cipher",
    "unknown",
}


def check(cond, message):
    if cond:
        print("ok: %s" % message)
    else:
        print("FAIL: %s" % message)
        IMPLEMENTATIONS.append(message)


def fetch_schemas(cache_dir):
    bom_path = os.path.join(cache_dir, "bom-1.7.schema.json")
    if os.path.exists(bom_path):
        return bom_path
    try:
        os.makedirs(cache_dir, exist_ok=True)
        for name in SCHEMA_FILES:
            target = os.path.join(cache_dir, name)
            if os.path.exists(target):
                continue
            with urllib.request.urlopen(  # nosec - pinned schema repository
                "%s/%s" % (SCHEMA_BASE, name), timeout=20
            ) as response, open(target, "wb") as out:
                out.write(response.read())
    except (OSError, urllib.error.URLError) as err:
        print("SKIP: schema fetch failed (%s); schema validation skipped" % err)
        return None
    return bom_path


def validate_schema(cbom_path, cache_dir):
    import importlib.util

    if importlib.util.find_spec("jsonschema") is None:
        print("SKIP: jsonschema module not installed; structural validation only")
        return
    bom_schema_path = fetch_schemas(cache_dir)
    if not bom_schema_path:
        return

    import warnings

    import jsonschema

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        from jsonschema import RefResolver

        with open(bom_schema_path, "r", encoding="utf-8") as f:
            schema = json.load(f)
        store = {}
        for name in SCHEMA_FILES[1:]:
            path = os.path.join(cache_dir, name)
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as f:
                    store[name] = json.load(f)
        resolver = RefResolver(
            base_uri="https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/",
            referrer=schema,
            store=store,
        )
        validator = jsonschema.Draft7Validator(schema, resolver=resolver)
    with open(cbom_path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    for error in errors:
        print("schema error at %s: %s" % (list(error.path), error.message))
    check(not errors, "CBOM validates against the CycloneDX 1.7 schema")


def validate_cbom(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            bom = json.load(f)
    except (OSError, ValueError) as err:
        check(False, "CBOM is readable JSON (%s)" % err)
        return

    check(
        isinstance(bom, dict)
        and bom.get("bomFormat") == "CycloneDX"
        and bom.get("specVersion") == EXPECTED_SPEC_VERSION,
        "CBOM declares CycloneDX %s" % EXPECTED_SPEC_VERSION,
    )
    check(
        isinstance(bom.get("$schema"), str)
        and bom["$schema"].endswith(EXPECTED_SCHEMA_SUFFIX),
        "CBOM references the CycloneDX %s schema" % EXPECTED_SPEC_VERSION,
    )
    serial = bom.get("serialNumber", "")
    check(
        isinstance(serial, str)
        and serial.startswith("urn:uuid:")
        and len(serial) > len("urn:uuid:"),
        "CBOM has a deterministic UUID serial number",
    )
    check(bom.get("version") == 1, "CBOM document version is 1")

    component = bom.get("metadata", {}).get("component", {})
    check(
        component.get("type") == "library"
        and component.get("name") == "librnp"
        and bool(component.get("version"))
        and str(component.get("purl", "")).startswith("pkg:generic/rnpgp/librnp@"),
        "CBOM metadata component is librnp with a version and purl",
    )
    props = {p.get("name"): p.get("value") for p in component.get("properties", [])}
    check(
        bool(props.get("rnp:crypto-backend"))
        and bool(props.get("rnp:crypto-backend-version")),
        "CBOM metadata records the backend and backend version",
    )

    components = bom.get("components", [])
    cryptographic = [c for c in components if c.get("type") == "cryptographic-asset"]
    check(bool(cryptographic), "CBOM contains cryptographic-asset components")
    bom_refs = set()
    valid_assets = True
    for asset in cryptographic:
        ref = asset.get("bom-ref")
        if not ref or ref in bom_refs:
            valid_assets = False
            continue
        bom_refs.add(ref)
        crypto = asset.get("cryptoProperties", {})
        algorithm = crypto.get("algorithmProperties", {})
        if (
            crypto.get("assetType") != "algorithm"
            or algorithm.get("primitive") not in PRIMITIVES
            or not isinstance(algorithm.get("cryptoFunctions"), list)
            or not algorithm.get("cryptoFunctions")
            or not isinstance(algorithm.get("nistQuantumSecurityLevel"), int)
        ):
            valid_assets = False
    check(valid_assets, "every cryptographic asset carries algorithm properties")

    dependencies = bom.get("dependencies", [])
    lib_ref = component.get("bom-ref")
    dep = next((d for d in dependencies if d.get("ref") == lib_ref), None)
    provided = set(dep.get("provides", [])) if dep else set()
    check(
        dep is not None and provided == bom_refs,
        "librnp dependency provides exactly the listed cryptographic assets",
    )

    names = {a.get("name") for a in cryptographic}
    check(
        bool(names & {"AES256", "AES128", "SHA256", "SHA2-256"}),
        "CBOM includes baseline symmetric/hash algorithm assets",
    )


def validate_matrix(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            text = f.read()
    except OSError as err:
        check(False, "capability matrix is readable (%s)" % err)
        return
    check(
        "Generated by tools/generate-capability-matrix.py" in text,
        "capability matrix carries the generated-file header",
    )
    check("# Algorithm capability matrix" in text, "capability matrix title is present")
    check(
        "| Algorithm | Type | Capabilities |" in text
        and "| Policy | Quantum level |" in text,
        "capability matrix has the expected table columns",
    )
    rows = [line for line in text.splitlines() if line.startswith("| ") and line.endswith(" |")]
    check(len(rows) > 2, "capability matrix has algorithm rows")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cbom", help="path to the generated CBOM JSON")
    parser.add_argument("--matrix", required=True, help="path to the capability matrix markdown")
    parser.add_argument(
        "--schema-cache",
        default=os.environ.get(
            "RNP_CBOM_SCHEMA_CACHE", os.path.join(tempfile.gettempdir(), "rnp-cyclonedx-schema-1.7")
        ),
        help="cache directory for the CycloneDX 1.7 schema files",
    )
    args = parser.parse_args()

    validate_cbom(args.cbom)
    validate_matrix(args.matrix)
    validate_schema(args.cbom, args.schema_cache)

    if IMPLEMENTATIONS:
        print("\n%d validation check(s) failed" % len(IMPLEMENTATIONS), file=sys.stderr)
        return 1
    print("release metadata validation passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

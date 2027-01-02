#!/usr/bin/env python3
"""Generator tests for the capability matrix and CBOM (issues #2645, #2646).

Runs the built `rnp --capabilities` report through both generators under
tools/ and checks:

1. determinism   - identical runs produce byte-identical output (matrix and
                   CBOM), in binary mode and report-file mode;
2. purity        - the matrix does not encode build-specific availability
                   (flipping every `available` flag changes nothing), so one
                   committed matrix serves every backend;
3. coverage      - every registry row appears in the matrix, in the
                   canonical sorted order;
4. consistency   - exactly the algorithms compiled into this build (and not
                   the AEAD "None" marker) become cryptographic-asset
                   components in the CBOM, with the registry's quantum level
                   and OpenPGP code points;
5. schema        - the CBOM validates against the official CycloneDX 1.7
                   schema (fetched from the CycloneDX specification repo at
                   test time and cached; skipped with a notice when offline,
                   or when the jsonschema module is absent - the structural
                   checks always run).

Stdlib only except the optional jsonschema.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request

SCHEMA_BASE = "https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema"
SCHEMA_FILES = ["bom-1.7.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"]

TOOLS = ""
FAILURES = []


def check(cond, message):
    if cond:
        print("ok: %s" % message)
    else:
        print("FAIL: %s" % message)
        FAILURES.append(message)


def run_generator(script, cap_args, extra_args):
    cmd = [sys.executable, os.path.join(TOOLS, script)] + cap_args + extra_args
    proc = subprocess.run(cmd, capture_output=True, text=True)
    check(proc.returncode == 0, "%s exited 0 (%s)" % (script, " ".join(extra_args)))
    if proc.returncode != 0:
        print(proc.stderr)
        sys.exit(1)
    return proc.stdout


def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def fetch_schemas(cache_dir):
    """Fetch the CycloneDX 1.7 schema set into the cache; return the bom
    schema path or None when offline with an empty cache."""
    bom_path = os.path.join(cache_dir, "bom-1.7.schema.json")
    if os.path.exists(bom_path):
        return bom_path
    try:
        for name in SCHEMA_FILES:
            target = os.path.join(cache_dir, name)
            if os.path.exists(target):
                continue
            print("fetching %s..." % name)
            with urllib.request.urlopen(  # nosec - pinned URL, test-time fetch
                "%s/%s" % (SCHEMA_BASE, name), timeout=15
            ) as response, open(target, "wb") as out:
                out.write(response.read())
    except OSError as err:
        print("SKIP: schema fetch failed (%s); JSON Schema validation skipped" % err)
        return None
    return bom_path


def schema_validate(bom_path, cache_dir, cbom_text):
    """Validate the CBOM against the CycloneDX 1.7 schema. Returns True when
    validated (or skipped with a notice), False on validation errors."""
    import importlib.util

    if importlib.util.find_spec("jsonschema") is None:
        print(
            "SKIP: jsonschema module not installed; structural checks only "
            "(install python3-jsonschema for full validation)"
        )
        return True
    import warnings

    import jsonschema
    with warnings.catch_warnings():
        # RefResolver is the only API that works across the jsonschema 3.x
        # and 4.x lines the CI images ship; the deprecation notice is noise.
        warnings.simplefilter("ignore", DeprecationWarning)
        from jsonschema import RefResolver

        with open(bom_path, "r", encoding="utf-8") as f:
            schema = json.load(f)
        # sibling schemas (spdx, jsf) resolve from the cache; this document does
        # not use licenses/signature, so absence of those two is harmless
        store = {}
        for name in SCHEMA_FILES[1:]:
            path = os.path.join(cache_dir, name)
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as f:
                    store[name] = json.load(f)
        resolver = RefResolver(base_uri="", referrer=schema, store=store)
        validator = jsonschema.Draft7Validator(schema, resolver=resolver)
    errors = sorted(validator.iter_errors(json.loads(cbom_text)), key=lambda e: e.path)
    for error in errors:
        print("schema error at %s: %s" % (list(error.path), error.message))
    check(not errors, "CBOM validates against the CycloneDX 1.7 schema")
    return not errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rnp", required=True, metavar="PATH", help="built rnp binary")
    parser.add_argument("--tools", required=True, metavar="DIR", help="tools/ directory")
    parser.add_argument(
        "--schema-cache",
        metavar="DIR",
        help="cache directory for the fetched CycloneDX schemas",
    )
    args = parser.parse_args()
    global TOOLS
    TOOLS = os.path.abspath(args.tools)
    sys.path.insert(0, TOOLS)
    from capability_common import sorted_rows  # noqa: E402 - tools dir path

    work = tempfile.mkdtemp(prefix="rnp-generators-")
    try:
        report = os.path.join(work, "capabilities.json")
        proc = subprocess.run([args.rnp, "--capabilities"], capture_output=True, text=True)
        check(proc.returncode == 0, "rnp --capabilities exits 0")
        if proc.returncode != 0:
            print(proc.stderr)
            return 1
        with open(report, "w", encoding="utf-8", newline="\n") as f:
            f.write(proc.stdout)
        doc = json.loads(proc.stdout)
        version, backend = doc["rnpVersion"], doc["backend"]
        print(
            "report: rnp %s, backend %s %s, %d algorithms"
            % (version, backend, doc["backendVersion"], len(doc["algorithms"]))
        )

        # --- 0. registry projection fields --------------------------------
        valid_caps = {"sign", "encrypt", "wrap", "kdf", "hash", "aead"}
        for row in doc["algorithms"]:
            name = row["name"]
            check(bool(row.get("displayName")), "%s: report has a display name" % name)
            check(
                isinstance(row.get("parameters"), dict),
                "%s: report has a parameters object" % name,
            )
            caps = row.get("capabilities")
            check(isinstance(caps, list), "%s: report has a capabilities list" % name)
            if isinstance(caps, list):
                check(
                    set(caps) <= valid_caps,
                    "%s: capabilities use the registry names" % name,
                )
                if row["type"] == "aead" and name == "None":
                    check(caps == [], "AEAD 'None' marker has no capabilities")
                else:
                    check(bool(caps), "%s: capabilities are populated" % name)

        matrix_script = "generate-capability-matrix.py"
        cbom_script = "generate-cbom.py"

        # --- 1. determinism -------------------------------------------------
        m_report = os.path.join(work, "matrix-report.md")
        m_report2 = os.path.join(work, "matrix-report2.md")
        run_generator(matrix_script, ["--capability-report", report], ["--output", m_report])
        run_generator(matrix_script, ["--capability-report", report], ["--output", m_report2])
        m_bin = os.path.join(work, "matrix-binary.md")
        run_generator(matrix_script, ["--rnp", args.rnp], ["--output", m_bin])
        check(
            read_file(m_report) == read_file(m_report2),
            "capability matrix is byte-identical across runs",
        )
        check(
            read_file(m_report) == read_file(m_bin),
            "capability matrix identical in binary and report-file mode",
        )

        # --- 2. build-independence -----------------------------------------
        flipped = json.loads(proc.stdout)
        for row in flipped["algorithms"]:
            row["available"] = not row["available"]
        flipped_path = os.path.join(work, "flipped.json")
        with open(flipped_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(flipped, f, indent=2)
        m_flipped = os.path.join(work, "matrix-flipped.md")
        run_generator(
            matrix_script, ["--capability-report", flipped_path], ["--output", m_flipped]
        )
        check(
            read_file(m_report) == read_file(m_flipped),
            "capability matrix does not encode build availability",
        )

        # --- 3. coverage and order ------------------------------------------
        with open(m_report, "r", encoding="utf-8") as f:
            matrix_text = f.read()
        # first cell of every table row below the rule line
        matrix_rows = []
        in_table = False
        for line in matrix_text.splitlines():
            if line.startswith("|---"):
                in_table = True
                continue
            if in_table and line.startswith("| "):
                matrix_rows.append(line.split("|")[1].strip())
        expected_rows = [row["name"] for row in sorted_rows(doc["algorithms"])]
        check(
            matrix_rows == expected_rows,
            "matrix covers every registry row in canonical order (%d rows)" % len(expected_rows),
        )

        # --- 4. CBOM determinism and naming ---------------------------------
        cbom_dir = os.path.join(work, "cbom1")
        cbom_dir2 = os.path.join(work, "cbom2")
        cbom_dir3 = os.path.join(work, "cbom3")
        run_generator(cbom_script, ["--capability-report", report], ["--output-dir", cbom_dir])
        run_generator(cbom_script, ["--capability-report", report], ["--output-dir", cbom_dir2])
        run_generator(cbom_script, ["--rnp", args.rnp], ["--output-dir", cbom_dir3])
        cbom_files = os.listdir(cbom_dir)
        check(len(cbom_files) == 1, "CBOM generator writes exactly one file")
        cbom_path = os.path.join(cbom_dir, cbom_files[0])
        expected_name = "rnp-%s-%s-cbom.json" % (
            "".join(c if (c.isalnum() or c in ".-+~") else "_" for c in version),
            backend.strip().lower(),
        )
        check(
            cbom_files[0] == expected_name,
            "CBOM file name is rnp-<version>-<backend>-cbom.json (%s)" % cbom_files[0],
        )
        cbom2_file = os.path.join(cbom_dir2, cbom_files[0])
        cbom3_file = os.path.join(cbom_dir3, cbom_files[0])
        check(os.path.exists(cbom2_file) and os.path.exists(cbom3_file), "all CBOM runs wrote output")
        check(
            read_file(cbom_path) == read_file(cbom2_file),
            "CBOM is byte-identical across runs",
        )
        check(
            read_file(cbom_path) == read_file(cbom3_file),
            "CBOM identical in binary and report-file mode",
        )
        with open(cbom_path, "r", encoding="utf-8") as f:
            cbom_text = f.read()
        cbom = json.loads(cbom_text)

        # --- 5. registry consistency ----------------------------------------
        from capability_common import is_cryptographic_asset  # noqa: E402

        check(
            not is_cryptographic_asset({"type": "aead", "name": "None"}),
            "shared rule: the AEAD 'None' marker row is not a cryptographic asset",
        )

        expected_assets = [
            row
            for row in sorted_rows(doc["algorithms"], skip_marker=True)
            if row["available"]
        ]
        assets = cbom["components"]
        bom_refs = [asset["bom-ref"] for asset in assets]
        check(
            sorted(bom_refs) == sorted("rnp-alg:%s" % r["name"] for r in expected_assets),
            "CBOM assets are exactly the compiled-in algorithms (%d)" % len(expected_assets),
        )
        check(len(bom_refs) == len(set(bom_refs)), "CBOM bom-refs are unique")
        check(
            all(a["cryptoProperties"]["assetType"] == "algorithm" for a in assets),
            "every CBOM asset has cryptoProperties.assetType=algorithm",
        )
        check(
            "rnp-alg:None" not in bom_refs,
            "the AEAD 'None' marker row is not a cryptographic asset",
        )
        by_name = {asset["bom-ref"]: asset for asset in assets}
        for row in expected_assets:
            asset = by_name.get("rnp-alg:%s" % row["name"])
            if not asset:
                continue
            ap = asset["cryptoProperties"]["algorithmProperties"]
            check(
                ap["nistQuantumSecurityLevel"] == row["nistQuantumSecurityLevel"],
                "%s: nistQuantumSecurityLevel matches the registry" % row["name"],
            )
            ids = [
                p["value"]
                for p in asset["properties"]
                if p["name"] == "rnp:openpgp-identifier"
            ]
            expected_ids = ["%d (%s)" % (c["code"], c["spec"]) for c in row["openpgp"]]
            check(
                ids == expected_ids,
                "%s: OpenPGP identifiers and specifications match the registry" % row["name"],
            )
            caps = [
                p["value"]
                for p in asset["properties"]
                if p["name"] == "rnp:capability"
            ]
            check(
                caps == row["capabilities"],
                "%s: role capabilities match the registry" % row["name"],
            )

        # librnp component provides the assets
        libref = cbom["metadata"]["component"]["bom-ref"]
        deps = {d["ref"]: d for d in cbom["dependencies"]}
        check(
            libref in deps and sorted(deps[libref]["provides"]) == sorted(bom_refs),
            "the librnp component provides every cryptographic asset",
        )
        check(
            cbom["bomFormat"] == "CycloneDX" and cbom["specVersion"] == "1.7",
            "CBOM declares CycloneDX 1.7",
        )

        # --- 5b. release metadata validator ---------------------------------
        validator = os.path.join(TOOLS, "validate_release_metadata.py")
        validator_cmd = [sys.executable, validator, cbom_path, "--matrix", m_report]
        if args.schema_cache:
            validator_cmd += ["--schema-cache", args.schema_cache]
        proc = subprocess.run(validator_cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            print(proc.stdout)
            print(proc.stderr)
        check(
            proc.returncode == 0,
            "release metadata validator accepts the generated CBOM and matrix",
        )

        # --- 6. schema validation -------------------------------------------
        if args.schema_cache:
            os.makedirs(args.schema_cache, exist_ok=True)
            bom_schema = fetch_schemas(args.schema_cache)
            if bom_schema:
                schema_validate(bom_schema, args.schema_cache, cbom_text)
        else:
            print("SKIP: no --schema-cache given; JSON Schema validation skipped")

        print()
        if FAILURES:
            print("%d check(s) FAILED" % len(FAILURES))
            return 1
        print("all checks passed")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

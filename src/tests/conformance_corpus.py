#!/usr/bin/env python3
"""Validate the shared cross-binding conformance corpus (issue #2984).

Checks the manifest structure, referenced files, expected certificate
metadata, signature verification results, decryption results and the
generated coverage matrix against the checked-in capability snapshots.
"""

import argparse
import importlib.util
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CORPUS = os.path.join(ROOT, "conformance", "v1")
MATRIX_TOOL = os.path.join(ROOT, "tools", "generate_conformance_matrix.py")
DOC = os.path.join(ROOT, "docs", "cross-binding-conformance.adoc")


def fail(message):
    print("FAIL: " + message)
    return 1


def read_file(relpath):
    with open(os.path.join(CORPUS, relpath), "rb") as f:
        return f.read()


def run(argv, stdin=b""):
    return subprocess.run(
        argv,
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=ROOT,
        timeout=60,
    )


def detect_features(rnp):
    """Feature tags available in the librnp build under test.

    The corpus manifest tags cases with features such as ``crypto-refresh``
    and ``pqc``. Builds without those features (for example the no-G10
    configuration) cannot run those cases; the CTest wrapper asks the built
    ``rnp --capabilities`` report which ones are actually available.
    """
    features = {"security-rules"}
    if not rnp:
        return {"crypto-refresh", "pqc", "aead", "security-rules"}
    proc = run([rnp, "--capabilities"])
    if proc.returncode != 0:
        raise RuntimeError(
            "rnp --capabilities failed: " + proc.stderr.decode("utf-8", "replace").strip())
    doc = json.loads(proc.stdout.decode("utf-8"))
    available = {
        alg["name"]: alg for alg in doc.get("algorithms", []) if alg.get("available")
    }
    if "ED25519" in available:
        features.add("crypto-refresh")
    if "ML-DSA-65+ED25519" in available:
        features.add("pqc")
    if any(name in available for name in ("OCB", "GCM", "EAX")):
        features.add("aead")
    return features


def filter_cases(manifest, features):
    active = []
    skipped = []
    for case in manifest["cases"]:
        missing = [f for f in case.get("capabilities", []) if f not in features]
        if missing:
            skipped.append((case["id"], missing))
        else:
            active.append(case)
    return active, skipped


def check_manifest(manifest):
    errors = []
    if manifest.get("version") != 1:
        errors.append("manifest version is not 1")
    ids = set()
    op_ids = {op["id"] for op in manifest.get("operations", [])}
    for op in manifest.get("operations", []):
        if not op.get("description"):
            errors.append("operation %s has no description" % op.get("id"))
    for case in manifest.get("cases", []):
        cid = case.get("id")
        if not cid or cid in ids:
            errors.append("missing or duplicate case id: %r" % cid)
        ids.add(cid)
        if case.get("operation") not in op_ids:
            errors.append("%s: unknown operation %r" % (cid, case.get("operation")))
        for key in ("certificate", "secret_key", "data", "signature",
                    "ciphertext", "receipt"):
            if key in case and not os.path.isfile(os.path.join(CORPUS, case[key])):
                errors.append("%s: missing %s %s" % (cid, key, case[key]))
        expect = case.get("expect") or {}
        if "plaintext" in expect and not os.path.isfile(
                os.path.join(CORPUS, expect["plaintext"])):
            errors.append("%s: missing expected plaintext" % cid)
    plaintext = manifest.get("plaintext")
    if plaintext and not os.path.isfile(os.path.join(CORPUS, plaintext)):
        errors.append("missing manifest plaintext %s" % plaintext)
    return errors


def check_certificates(manifest, rnpkeys):
    errors = []
    for case in manifest["cases"]:
        if case["operation"] != "parse_certificate":
            continue
        cid = case["id"]
        cert = os.path.join(CORPUS, case["certificate"])
        proc = run([rnpkeys, "--keyfile", cert, "--list-keys=json"])
        if case.get("expect_error"):
            if proc.returncode == 0:
                errors.append("%s: invalid certificate was accepted" % cid)
            continue
        if proc.returncode != 0:
            errors.append("%s: rnpkeys failed: %s" % (
                cid, proc.stderr.decode("utf-8", "replace").strip()))
            continue
        try:
            doc = json.loads(proc.stdout.decode("utf-8"))
            key = doc["keys"][0]
        except (ValueError, KeyError, IndexError) as e:
            errors.append("%s: cannot parse listing: %s" % (cid, e))
            continue
        expect = case["expect"]
        if key["fingerprint"].upper() != expect["fingerprint"].upper():
            errors.append("%s: fingerprint mismatch" % cid)
        if key["version"] != expect["version"]:
            errors.append("%s: version mismatch" % cid)
        if key["algorithm"] != expect["algorithm"]:
            errors.append("%s: algorithm mismatch" % cid)
        userids = [u["userid"] for u in key.get("userids", [])]
        if expect["userid"] not in userids:
            errors.append("%s: userid %r not found" % (cid, expect["userid"]))
        subalgs = [s["algorithm"] for s in key.get("subkeys", [])]
        if subalgs != expect["subkey_algorithms"]:
            errors.append("%s: subkey algorithms %r != %r" % (
                cid, subalgs, expect["subkey_algorithms"]))
    return errors


def check_signatures(manifest, rnpsop):
    errors = []
    for case in manifest["cases"]:
        op = case["operation"]
        if op not in ("verify_detached", "verify_receipt", "policy_override"):
            continue
        cid = case["id"]
        if op == "verify_receipt":
            data = read_file(case["receipt"])
            receipt_text = data.decode("utf-8")
            for needle in case["expect"].get("contains", []):
                if needle not in receipt_text:
                    errors.append("%s: receipt lacks %r" % (cid, needle))
        else:
            data = read_file(case["data"])
        sig = os.path.join(CORPUS, case["signature"])
        cert = os.path.join(CORPUS, case["certificate"])
        proc = run([rnpsop, "verify", sig, cert], data)
        valid = proc.returncode == 0
        if op == "policy_override":
            # The fixture is rejected by the default profile; the runner
            # checks the override path.
            if valid:
                errors.append("%s: SHA-1 signature unexpectedly accepted by default" % cid)
            continue
        expect_valid = bool((case.get("expect") or {}).get("valid", False))
        if valid != expect_valid:
            errors.append("%s: valid=%s, expected %s (rc=%d %s)" % (
                cid, valid, expect_valid, proc.returncode,
                proc.stderr.decode("utf-8", "replace").strip()))
    return errors


def check_decrypt(manifest, rnpsop):
    errors = []
    for case in manifest["cases"]:
        if case["operation"] != "decrypt":
            continue
        cid = case["id"]
        proc = run(
            [rnpsop, "decrypt", os.path.join(CORPUS, case["secret_key"])],
            read_file(case["ciphertext"]),
        )
        if case.get("expect_error"):
            if proc.returncode == 0:
                errors.append("%s: tampered ciphertext decrypted successfully" % cid)
            continue
        if proc.returncode != 0:
            errors.append("%s: decrypt failed: %s" % (
                cid, proc.stderr.decode("utf-8", "replace").strip()))
            continue
        expected = read_file(case["expect"]["plaintext"])
        if proc.stdout != expected:
            errors.append("%s: decrypted plaintext mismatch" % cid)
    return errors


def check_matrix(manifest):
    spec = importlib.util.spec_from_file_location("matrix_tool", MATRIX_TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    bindings = {}
    bdir = os.path.join(ROOT, "conformance", "bindings")
    for name, _ in mod.BINDINGS:
        path = os.path.join(bdir, name + ".json")
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                bindings[name] = json.load(f)
    expected = mod.render_matrix(manifest, bindings)
    with open(DOC, encoding="utf-8") as f:
        text = f.read()
    if expected.strip() not in text:
        return ["docs/cross-binding-conformance.adoc matrix is out of date; "
                "run tools/generate_conformance_matrix.py"]
    return []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rnpkeys", required=True)
    parser.add_argument("--rnpsop", required=True)
    parser.add_argument("--rnp", default="",
                        help="built rnp binary used to probe available build features")
    args = parser.parse_args()
    with open(os.path.join(CORPUS, "manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    errors = []
    errors.extend(check_manifest(manifest))
    if not errors:
        features = detect_features(args.rnp)
        active_cases, skipped = filter_cases(manifest, features)
        for cid, missing in skipped:
            print("skip %s: unavailable feature(s) %s" % (cid, ", ".join(missing)))
        active_manifest = dict(manifest, cases=active_cases)
        errors.extend(check_certificates(active_manifest, args.rnpkeys))
        errors.extend(check_signatures(active_manifest, args.rnpsop))
        errors.extend(check_decrypt(active_manifest, args.rnpsop))
        errors.extend(check_matrix(manifest))
    if errors:
        for error in errors:
            print("FAIL: " + error)
        return 1
    print("ok: conformance corpus v%d (%d cases, %d skipped for build features)" % (
        manifest["version"], len(active_cases), len(skipped)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

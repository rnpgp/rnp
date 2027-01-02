#!/usr/bin/env python3
"""Generate a CycloneDX 1.6 Cryptography Bill of Materials (issue #2646).

Consumes the machine-readable capability report produced by the single
algorithm registry (`rnp --capabilities`, src/lib/crypto/alg_registry.cpp)
and emits `rnp-<version>-<backend>-cbom.json`:

- one `cryptographic-asset` component per algorithm compiled into *this*
  build (`available` in the report), symmetric ciphers and hashes included;
- `cryptoProperties` with the algorithm parameter set, primitive, classical
  security level and `nistQuantumSecurityLevel`;
- specification references (RFC 9580 / RFC 9980 / RFC 9881 / Internet-Draft
  code points) as component properties;
- the librnp component `provides` the assets through the CycloneDX
  dependency graph, so the CBOM composes with an SBOM.

Everything is derived from the capability report - the same source as
`rnp --capabilities` and the documentation matrix (issue #2645) - so the
inventory is accurate by construction and cannot drift from the library.

Determinism: the document is a pure function of the build's capability
report. The serial number is a UUIDv5 over the content (no clock), the
timestamp is deliberately omitted (the schema makes it optional; a clocked
timestamp would break byte-identical regeneration and the release-side
diffability the issue asks for). The same build always produces
byte-identical output; a changed algorithm set changes the serial number.

Note on the CycloneDX line: this generates specVersion 1.6 - the published
ECMA-424 specification with `cryptoProperties` and the `provides`
dependency relation, validated against the official bom-1.6.schema.json.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from capability_common import (  # noqa: E402
    backend_slug,
    load_report,
    sorted_rows,
    version_slug,
)

CYCLONEDX_SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"

# bom-ref namespace of the librnp component; also used as its purl.
LIBRNP_REF = "pkg:generic/rnpgp/librnp@%s"

# ---------------------------------------------------------------------------
# Registry-name derivations. The capability report carries the algorithm
# name, type and quantum level; the fields below are *derived from that name
# by rule* (documented here), never hand-listed per algorithm, so new
# registry rows flow through without edits. Fields a rule cannot derive are
# omitted (every field except cryptoProperties.assetType is optional in the
# CycloneDX 1.6 schema).

# Names where the trailing digits encode a strength parameter set
# (AES128 -> "128", SHA3-256 -> "256"); grouped as (family prefix regex).
STRENGTH_NAME = re.compile(r"^(AES|CAMELLIA|SHA|SHA3)(-?)(\d+)$")
# Named modern constructions where the algorithm name *is* the parameter set.
NAMED_PARAMETER_SETS = ("X25519", "X448", "ED25519", "ED448")

# Classical (non-quantum) security level in bits. For composites the level
# of the classical component is what counts; matched as substrings of the
# part after "+" ("25519" covers X25519 and ED25519).
CLASSICAL_PART_LEVELS = [
    ("25519", 128),  # +X25519, +ED25519
    ("X448", 224),
    ("ED448", 192),
    ("P256", 128),
    ("BP256", 128),
    ("P384", 192),
    ("BP384", 192),
    ("P521", 256),
    ("BP512", 256),
]
# Hash collision resistance: half the digest length for the hashes whose
# strength is encoded in their name (SHA224 -> 112, SHA256 -> 128, ...).
HASH_CLASSICAL = {"224": 112, "256": 128, "384": 192, "512": 256}
# Multi-part names whose digits are a version, not a strength (MD5, SHA1).
NON_STRENGTH_DIGITS = ("MD5", "SHA1", "RIPEMD160")


def algorithm_family(name):
    """Algorithm family from the registry name: the strength-less base for
    digit-suffixed names, the classical part for composites, the name
    itself otherwise."""
    m = STRENGTH_NAME.match(name)
    if m:
        return m.group(1)
    if "+" in name:
        return name.split("+", 1)[0]
    return name


def parameter_set(name):
    """CycloneDX parameterSetIdentifier, or None when the registry name
    does not encode one."""
    m = STRENGTH_NAME.match(name)
    if m:
        return m.group(3)
    if name in NAMED_PARAMETER_SETS or "+" in name:
        return name
    return None


def primitive(row):
    """CycloneDX primitive from the registry type and name."""
    rtype, name = row["type"], row["name"]
    if rtype == "cipher":
        return "block-cipher"
    if rtype == "hash":
        return "hash"
    if rtype == "public-key":
        return "signature"
    if rtype == "kem":
        if name.startswith("ML-KEM"):
            return "kem"
        if name == "ELGAMAL":
            return "pke"
        return "key-agree"  # ECDH, X25519, X448
    if rtype == "aead":
        return "ae"
    return "unknown"


def crypto_functions(row):
    """Cryptographic functions the build can invoke, from the registry type."""
    rtype, name = row["type"], row["name"]
    if rtype == "cipher":
        return ["encrypt", "decrypt"]
    if rtype == "hash":
        return ["digest"]
    if rtype == "public-key":
        return ["sign", "verify"]
    if rtype == "kem":
        if name.startswith("ML-KEM"):
            return ["encapsulate", "decapsulate"]
        return ["encrypt", "decrypt"]
    if rtype == "aead":
        return ["encrypt", "decrypt", "tag"]
    return ["unknown"]


def classical_security_level(name):
    """Classical security level in bits, or None when the registry name does
    not encode it (variable-key algorithms such as RSA, and legacy ciphers,
    are intentionally left out rather than guessed)."""
    m = STRENGTH_NAME.match(name)
    if m:
        digits = m.group(3)
        if m.group(1) in ("AES", "CAMELLIA"):
            return int(digits)
        return HASH_CLASSICAL.get(digits)  # SHA family: collision resistance
    if name in NON_STRENGTH_DIGITS:
        return None
    if name in ("X25519", "ED25519"):
        return 128
    if name == "X448":
        return 224
    if name == "ED448":
        return 192
    if "+" in name:
        tail = name.split("+", 1)[1]
        for needle, level in CLASSICAL_PART_LEVELS:
            if needle in tail:
                return level
    return None


def asset_component(row):
    """One CycloneDX cryptographic-asset component for a registry row that is
    compiled into this build."""
    name = row["name"]
    algorithm_properties = {}
    parameter_set_value = parameter_set(name)
    if parameter_set_value is not None:
        algorithm_properties["parameterSetIdentifier"] = parameter_set_value
    algorithm_properties["primitive"] = primitive(row)
    algorithm_properties["cryptoFunctions"] = crypto_functions(row)
    classical = classical_security_level(name)
    if classical is not None:
        algorithm_properties["classicalSecurityLevel"] = classical
    # Recorded per algorithm (acceptance criteria), 0 for classical ones.
    algorithm_properties["nistQuantumSecurityLevel"] = row[
        "nistQuantumSecurityLevel"
    ]

    properties = [{"name": "rnp:algorithm-family", "value": algorithm_family(name)}]
    for capability in row.get("capabilities", []):
        properties.append({"name": "rnp:capability", "value": capability})
    for code in row["openpgp"]:
        properties.append(
            {
                "name": "rnp:openpgp-identifier",
                "value": "%d (%s)" % (code["code"], code["spec"]),
            }
        )
    properties.append({"name": "rnp:policy", "value": row["policy"]})
    if row["fipsProhibited"]:
        properties.append({"name": "rnp:fips-prohibited", "value": "true"})
    for gate in row["gates"]:
        properties.append({"name": "rnp:build-gate", "value": "ENABLE_" + gate})

    return {
        "type": "cryptographic-asset",
        "bom-ref": "rnp-alg:%s" % name,
        "name": name,
        "properties": properties,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": algorithm_properties,
        },
    }


def build_cbom(doc):
    """Assemble the CycloneDX document from the capability report."""
    version = doc["rnpVersion"]
    backend = doc["backend"]
    rows = sorted_rows(doc["algorithms"], skip_marker=True)
    assets = [asset_component(row) for row in rows if row["available"]]

    librnp = {
        "type": "library",
        "bom-ref": LIBRNP_REF % version,
        "name": "librnp",
        "version": version,
        "purl": LIBRNP_REF % version,
        "description": (
            "librnp: the RNP OpenPGP library. Cryptographic assets listed "
            "below are the algorithms compiled into this build "
            "(backend: %s %s)." % (backend, doc["backendVersion"])
        ),
        "properties": [
            {"name": "rnp:crypto-backend", "value": backend},
            {"name": "rnp:crypto-backend-version", "value": doc["backendVersion"]},
        ],
    }
    for profile in doc.get("securityProfiles", []):
        librnp["properties"].append(
            {"name": "rnp:security-profile", "value": profile["name"]}
        )

    # Deterministic serial number: UUIDv5 over the asset inventory, so a
    # changed algorithm set changes the serial and identical builds repeat it.
    inventory = json.dumps(assets, sort_keys=True).encode("utf-8")
    serial_input = "https://rnp.io/cbom/%s/%s/%s" % (
        version,
        backend_slug(doc),
        hashlib.sha256(inventory).hexdigest(),
    )
    bom = {
        "$schema": CYCLONEDX_SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:%s" % uuid.uuid5(uuid.NAMESPACE_URL, serial_input),
        "version": 1,
        "metadata": {"component": librnp},
        "components": assets,
        "dependencies": [
            {
                "ref": LIBRNP_REF % version,
                "provides": [asset["bom-ref"] for asset in assets],
            }
        ],
    }
    return bom


def write_cbom(doc, output_dir=None, output=None):
    bom = build_cbom(doc)
    text = json.dumps(bom, indent=2) + "\n"
    if output is None:
        filename = "rnp-%s-%s-cbom.json" % (version_slug(doc), backend_slug(doc))
        output = os.path.join(output_dir or ".", filename)
    parent = os.path.dirname(os.path.abspath(output))
    os.makedirs(parent, exist_ok=True)
    with open(output, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return output, bom


def main():
    parser = argparse.ArgumentParser(
        description="Generate the CycloneDX 1.6 CBOM from the "
        "`rnp --capabilities` report (issue #2646)."
    )
    parser.add_argument("--rnp", metavar="PATH", help="path to the built rnp binary")
    parser.add_argument(
        "--capability-report",
        metavar="FILE",
        help="path to a previously captured capability report JSON",
    )
    parser.add_argument(
        "--output-dir",
        metavar="DIR",
        default=".",
        help="directory for rnp-<version>-<backend>-cbom.json "
        "(default: the working directory; the cmake target uses the build dir)",
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        help="exact output file, overriding the generated name",
    )
    args = parser.parse_args()

    doc = load_report(rnp=args.rnp, report=args.capability_report)
    path, bom = write_cbom(doc, output_dir=args.output_dir, output=args.output)
    assets = sum(1 for c in bom["components"] if c["type"] == "cryptographic-asset")
    print("wrote %s (%d cryptographic assets)" % (path, assets))
    return 0


if __name__ == "__main__":
    sys.exit(main())

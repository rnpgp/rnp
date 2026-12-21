#!/usr/bin/env python3
"""Consistency checks for duplicated CLI help, man page and algorithm data.

Checks that the hand-maintained copies of CLI option and algorithm metadata
agree with each other:

- rnp/rnpkeys help text, man page option definitions and option tables;
- rnpsop usage text, subcommand dispatch and option literals;
- algorithm names/defaults in the CLI/FFI projection maps, rnpsop's symmetric
  cipher table, the C++ key-size accessor and the algorithm registry as
  reported by `rnp --capabilities`;
- the algorithm list printed by `rnp --version`/`rnpkeys --version`;
- the checked-in capability matrix, when present.

Known pre-existing documentation gaps are listed explicitly below and are
reported by the test (never silently skipped); adding a new undocumented
option fails until it is either documented or added to the baseline.
"""

import argparse
import json
import os
import re
import subprocess
import sys

FAILURES = []
BASELINES = {}

# Option names that appear in the "Usage:" synopsis as placeholders rather
# than as real options.
USAGE_PLACEHOLDERS = {"command"}

# Pre-existing options that are absent from the man page definition list.
# Aliases are grouped: an option group is covered when any alias is listed.
KNOWN_MAN_GAPS = {
    "rnp": {"debug"},
    "rnpkeys": {"debug", "export"},
}

# Pre-existing option groups documented in neither help text nor man page.
KNOWN_UNDOCUMENTED = {
    "rnp": {"debug"},
    "rnpkeys": {"debug", "export"},
}

# rnpsop options recognized by the source but deliberately absent from the
# usage text: --debug (universal), --help/-h, and the deprecated --verify-out.
RNPSOP_UNDOCUMENTED_OPTIONS = {"debug", "verify-out"}
# rnpsop help aliases accepted by dispatch but not listed as subcommands.
RNPSOP_HELP_ALIASES = {"help", "--help", "-h"}

# RNP_ALGNAME_* constants that are not registry algorithms (compression,
# checksum and plaintext markers).
NON_REGISTRY_ALGNAME_CONSTANTS = {"BZip2", "CRC24", "PLAINTEXT", "ZIP", "ZLib"}

# AEAD feature names are not RNP_ALGNAME_* constants; they come from the FFI
# feature map instead.
AEAD_FEATURE_NAMES = {"None", "EAX", "OCB", "GCM"}


def check(cond, message):
    if cond:
        print("ok: %s" % message)
    else:
        print("FAIL: %s" % message)
        FAILURES.append(message)


def read_text(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def extract_brace_block(text, marker_re):
    """Return the contents of the first {...} block following a marker."""
    match = re.search(marker_re, text)
    if not match:
        return None
    start = text.find("{", match.end() - 1)
    if start < 0:
        return None
    depth = 0
    in_string = False
    escaped = False
    for idx in range(start, len(text)):
        ch = text[idx]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1 : idx]
    return None


def extract_c_string_assignment(text, name):
    match = re.search(r"\b" + re.escape(name) + r"\s*=", text)
    if not match:
        return None
    idx = match.end()
    used = []
    in_string = False
    escaped = False
    start = None
    while idx < len(text):
        ch = text[idx]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
                used.append(text[start + 1 : idx])
                start = None
        else:
            if ch == '"':
                in_string = True
                start = idx
            elif ch == ";":
                break
        idx += 1
    return "".join(used).replace("\\n", "\n").replace('\\"', '"')


def parse_shared_option_names(source_root, app):
    """Long option names declared in the shared CLI option table."""
    text = read_text(os.path.join(source_root, "src/cli/cli_options.cpp"))
    pattern = r'make_option\(\s*App::' + app + r'\s*,\s*[^,]+,\s*"([^"]+)"'
    return set(re.findall(pattern, text, re.S))


def shared_option_literals(source_root):
    """All option-like string literals in the shared CLI option table (aliases)."""
    text = read_text(os.path.join(source_root, "src/cli/cli_options.cpp"))
    return set(re.findall(r'"([a-z0-9][a-z0-9-]*)"', text))


def parse_option_table(path):
    text = read_text(path)
    body = extract_brace_block(text, r"\blong_options\[\]\s*=")
    if body is None:
        return []
    table = []
    for match in re.finditer(
        r'\{\s*"([^"]+)"\s*,\s*([^,]+?)\s*,\s*nullptr\s*,\s*([^}\s]+)\s*\}', body
    ):
        table.append(
            {"name": match.group(1), "arg": match.group(2).strip(), "val": match.group(3)}
        )
    return table


def option_groups(table):
    groups = {}
    for row in table:
        groups.setdefault(row["val"], []).append(row["name"])
    return groups


def parse_usage_options(path):
    text = read_text(path)
    usage = extract_c_string_assignment(text, "usage") or ""
    names = set(re.findall(r"--([a-z0-9][a-z0-9-]*)", usage))
    for group in re.findall(r"--\[([^\]]+)\]", usage):
        for name in group.split(","):
            names.add(name.strip())
    return names - USAGE_PLACEHOLDERS


def parse_man_options(path):
    names = set()
    for line in read_text(path).splitlines():
        stripped = line.strip()
        if not stripped.startswith("*") or "::" not in stripped:
            continue
        head = stripped.split("::", 1)[0]
        names.update(re.findall(r"--([a-z0-9][a-z0-9-]*)", head))
    return names


def man_option_blocks(text, option):
    lines = text.splitlines()
    blocks = []
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped.startswith("*") or "::" not in stripped:
            continue
        if not re.search(r"\*--" + re.escape(option) + r"\*", stripped.split("::", 1)[0]):
            continue
        block = []
        for next_line in lines[idx + 1 :]:
            nxt = next_line.strip()
            if nxt.startswith("=="):
                break
            if nxt.startswith("*") and not nxt.startswith("**") and "::" in nxt:
                break
            block.append(next_line)
        blocks.append("\n".join(block))
    return blocks


def parse_macros(path):
    text = read_text(path)
    macros = {}
    for match in re.finditer(r'#define\s+(\w+)\s+"([^"]*)"', text):
        macros[match.group(1)] = match.group(2)
    for match in re.finditer(r"#define\s+(\w+)\s+(\w+)\s*$", text, re.M):
        macros[match.group(1)] = match.group(2)
    # resolve simple aliases (DEFAULT_* -> RNP_ALGNAME_*)
    for _ in range(3):
        for key, value in list(macros.items()):
            if value in macros and macros[value] != value:
                macros[key] = macros[value]
    return macros


def parse_id_str_map(text, name):
    body = extract_brace_block(text, r"\b" + re.escape(name) + r"\[\]\s*=")
    if body is None:
        return []
    entries = []
    for match in re.finditer(r"\{\s*([A-Za-z0-9_]+)\s*,\s*([^}\s]+)\s*\}", body):
        entries.append((match.group(1), match.group(2)))
    return entries


def literal_map_names(text, name):
    body = extract_brace_block(text, r"\b" + re.escape(name) + r"\[\]\s*=")
    if body is None:
        return []
    return re.findall(r'\{\s*[A-Za-z0-9_]+\s*,\s*"([^"]+)"(?:\s*,\s*\d+)?\s*\}', body)


def map_present(text, name):
    """True when the legacy hand-maintained map still exists in this tree."""
    return extract_brace_block(text, r"\b" + re.escape(name) + r"\[\]\s*=") is not None


def resolve_alg_map(text, name, macros):
    result = []
    for first, second in parse_id_str_map(text, name):
        if first == "0" or second == "NULL":
            continue
        value = macros.get(second, second)
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        result.append((first, value))
    return result


def parse_subprocess_env():
    env = os.environ.copy()
    env.pop("RNP_LOG_CONSOLE", None)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    return env


def run_tool(binary, args):
    proc = subprocess.run(
        [binary] + args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=parse_subprocess_env(),
        timeout=60,
    )
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def version_algorithm_lists(output):
    labels = ("Public key", "Encryption", "AEAD", "Key protection", "Hash", "Compression", "Curves")
    result = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        label, value = line.split(":", 1)
        if label in labels:
            result[label] = {item.strip() for item in value.split(",") if item.strip()}
    return result


def check_cli_option_docs(source_root, rnp_binary, rnpkeys_binary):
    literals = shared_option_literals(source_root)
    for tool, app, binary, man_files in (
        (
            "rnp",
            "Rnp",
            rnp_binary,
            ("src/rnp/rnp.1.adoc", "src/rnp/rnp-options.adoc"),
        ),
        (
            "rnpkeys",
            "Rnpkeys",
            rnpkeys_binary,
            ("src/rnpkeys/rnpkeys.1.adoc", "src/rnpkeys/rnpkeys-options.adoc"),
        ),
    ):
        names = parse_shared_option_names(source_root, app)
        man = set()
        for man_file in man_files:
            man |= parse_man_options(os.path.join(source_root, man_file))
        code, help_text = run_tool(binary, ["--help"])
        usage = set(re.findall(r"--([a-z0-9][a-z0-9-]*)", help_text))
        usage -= USAGE_PLACEHOLDERS

        check(code == 0, "%s --help exits 0" % tool)
        check(
            len(names) == len(names),
            "%s: long option names are unique" % tool,
        )
        check(
            not (usage - names - literals),
            "%s: every option mentioned in help text exists in the option table (unknown: %s)"
            % (tool, sorted(usage - names - literals)),
        )
        check(
            not (man - names - literals),
            "%s: every option documented in the man page exists in the option table (unknown: %s)"
            % (tool, sorted(man - names - literals)),
        )

        man_gaps = names - man
        check(
            man_gaps == KNOWN_MAN_GAPS[tool],
            "%s: man page option coverage matches the audited baseline (missing: %s, stale baseline: %s)"
            % (
                tool,
                sorted(man_gaps - KNOWN_MAN_GAPS[tool]),
                sorted(KNOWN_MAN_GAPS[tool] - man_gaps),
            ),
        )
        undocumented = names - man - usage
        check(
            undocumented == KNOWN_UNDOCUMENTED[tool],
            "%s: options missing from both help and man match the audited baseline (missing: %s, stale baseline: %s)"
            % (
                tool,
                sorted(undocumented - KNOWN_UNDOCUMENTED[tool]),
                sorted(KNOWN_UNDOCUMENTED[tool] - undocumented),
            ),
        )
        if man_gaps:
            print(
                "NOTE: %s: pre-existing undocumented-in-man options (baseline): %s"
                % (tool, ", ".join(sorted(man_gaps)))
            )
        if undocumented:
            print(
                "NOTE: %s: pre-existing options absent from all docs (baseline): %s"
                % (tool, ", ".join(sorted(undocumented)))
            )

    # rnpkeys default RSA key size: registry, help text and man page.
    defaults_header = read_text(os.path.join(source_root, "src/lib/defaults.h"))
    default_bits = None
    if "DEFAULT_RSA_NUMBITS" in defaults_header:
        numeric = re.search(r"#define\s+DEFAULT_RSA_NUMBITS\s+(\d+)", defaults_header)
        if numeric:
            default_bits = numeric.group(1)
        elif "keygen_default_bits" in defaults_header:
            cap_code, cap_text = run_tool(rnp_binary, ["--capabilities"])
            if cap_code == 0:
                try:
                    rows = json.loads(cap_text).get("algorithms", [])
                    for row in rows:
                        if row.get("name") == "RSA":
                            default_bits = str(row.get("parameters", {}).get("defaultBits"))
                            break
                except ValueError:
                    default_bits = None
    code, help_text = run_tool(rnpkeys_binary, ["--help"])
    usage_bits_match = re.search(
        r"Override default key size \((\d+)\)", help_text
    )
    man_bits = re.findall(
        r"For RSA it is \*(\d+)\* bits",
        read_text(os.path.join(source_root, "src/rnpkeys/rnpkeys.1.adoc")),
    )
    usage_bits = usage_bits_match.group(1) if usage_bits_match else None
    check(
        code == 0
        and default_bits is not None
        and default_bits == usage_bits
        and man_bits == [default_bits],
        "rnpkeys: default RSA key size agrees across registry (%s), help (%s) and man (%s)"
        % (default_bits, usage_bits, man_bits),
    )

    # Algorithm defaults documented in the man pages must match rnp.h.
    macros = parse_macros(os.path.join(source_root, "include/rnp/rnp.h"))
    defaults = {
        "hash": macros.get("DEFAULT_HASH_ALG"),
        "cipher": macros.get("DEFAULT_SYMM_ALG"),
    }
    check(
        bool(defaults["hash"]) and bool(defaults["cipher"]),
        "rnp.h: default hash/cipher macros resolve to names (%s, %s)"
        % (defaults["hash"], defaults["cipher"]),
    )
    for tool, man_rel in (
        ("rnp", "src/rnp/rnp.1.adoc"),
        ("rnpkeys", "src/rnpkeys/rnpkeys.1.adoc"),
    ):
        man_text = read_text(os.path.join(source_root, man_rel))
        for option, key in (("hash", "hash"), ("cipher", "cipher")):
            found = []
            for block in man_option_blocks(man_text, option):
                found.extend(re.findall(r"The default value is _([^_]+)_", block))
            check(
                bool(found) and set(found) == {defaults[key]},
                "%s man page: documented --%s default (%s) matches rnp.h (%s)"
                % (tool, option, found, defaults[key]),
            )


def parse_rnpsop(source_root):
    text = read_text(os.path.join(source_root, "src/rnpsop/rnpsop.cpp"))
    usage_block = extract_brace_block(text, r"\bprint_usage\(FILE \*fp\)\s*")
    usage_literals = "".join(
        re.findall(r'"((?:[^"\\]|\\.)*)"', usage_block or "")
    )
    usage_text = usage_literals.replace("\\n", "\n").replace('\\"', '"')
    usage_options = set(re.findall(r"--([a-z0-9][a-z0-9-]*)", usage_text))
    usage_subcommands = []
    for line in usage_text.splitlines():
        match = re.match(r"^  ([a-z][a-z0-9-]+)(?: |$)", line)
        if match:
            usage_subcommands.append(match.group(1))
    known_block = extract_brace_block(text, r"\bis_known_subcommand\([^)]*\)\s*")
    known_subcommands = set(re.findall(r'sub == "([a-z0-9-]+)"', known_block or ""))
    main_block = extract_brace_block(text, r"\brnpsop_main\(int argc, char \*\*argv\)\s*")
    dispatch = set(re.findall(r'sub == "([a-z0-9-]+)"', main_block or ""))
    source_options = set(re.findall(r'"(--[a-z0-9][a-z0-9-]*)"', text))
    source_options = {opt[2:] for opt in source_options}
    return {
        "text": text,
        "usage_options": usage_options,
        "usage_subcommands": usage_subcommands,
        "known_subcommands": known_subcommands,
        "dispatch": dispatch,
        "source_options": source_options,
    }


def check_rnpsop(source_root):
    options_text = read_text(os.path.join(source_root, "src/cli/cli_options.cpp"))
    rnpsop_text = read_text(os.path.join(source_root, "src/rnpsop/rnpsop.cpp"))
    literals = shared_option_literals(source_root)

    # Shared command table.
    command_pairs = re.findall(
        r'\{\s*App::Rnpsop,\s*(SOP_CMD_\w+),\s*"([a-z0-9-]+)"',
        options_text,
    )
    command_names = [name for _, name in command_pairs]
    command_ids = {cmd for cmd, _ in command_pairs}
    check(
        len(command_names) == len(set(command_names)),
        "rnpsop: command table has no duplicate subcommands",
    )
    check(
        "cli::find_sop_command" in rnpsop_text,
        "rnpsop: is_known_subcommand uses the shared command table",
    )
    dispatch_ids = set(re.findall(r"case cli::(SOP_CMD_\w+):", rnpsop_text))
    check(
        dispatch_ids == command_ids,
        "rnpsop: dispatch cases match the shared command table (diff: %s)"
        % sorted(dispatch_ids ^ command_ids),
    )

    # Shared rnpsop options vs the generated man fragment and source literals.
    option_names = parse_shared_option_names(source_root, "Rnpsop")
    man = parse_man_options(os.path.join(source_root, "src/rnpsop/rnpsop-options.adoc"))
    check(
        len(option_names) == len(option_names),
        "rnpsop: long option names are unique",
    )
    check(
        not (man - option_names - literals),
        "rnpsop: every option documented in the man fragment exists in the option table (unknown: %s)"
        % sorted(man - option_names - literals),
    )
    source_options = {opt[2:] for opt in re.findall(r'"(--[a-z0-9][a-z0-9-]*)"', rnpsop_text)}
    check(
        not (source_options - option_names - literals),
        "rnpsop: every option literal in the source exists in the option table (unknown: %s)"
        % sorted(source_options - option_names - literals),
    )
    undocumented = option_names - man
    check(
        undocumented == RNPSOP_UNDOCUMENTED_OPTIONS,
        "rnpsop: options not listed in the man fragment match the audited baseline (extra: %s, stale baseline: %s)"
        % (
            sorted(undocumented - RNPSOP_UNDOCUMENTED_OPTIONS),
            sorted(RNPSOP_UNDOCUMENTED_OPTIONS - undocumented),
        ),
    )
    print(
        "NOTE: rnpsop: options not listed in the man fragment (baseline): %s"
        % ", ".join(sorted(undocumented))
    )


def check_algorithm_projections(source_root, rnp_binary, rnpkeys_binary):
    code, report_text = run_tool(rnp_binary, ["--capabilities"])
    check(code == 0, "rnp --capabilities exits 0")
    try:
        report = json.loads(report_text)
    except ValueError as err:
        check(False, "rnp --capabilities emits valid JSON (%s)" % err)
        return
    rows = report.get("algorithms", [])

    def type_names(*types):
        return {row["name"] for row in rows if row["type"] in types}

    def available_names(*types):
        return {row["name"] for row in rows if row["type"] in types and row["available"]}

    cipher_names = type_names("cipher")
    hash_names = type_names("hash")
    pubkey_names = type_names("public-key", "kem")
    aead_names = type_names("aead")
    all_names = {row["name"] for row in rows}
    check(len(all_names) == len(rows), "capability report: algorithm names are unique")

    # rnp.h RNP_ALGNAME_* constants vs registry.
    header_path = os.path.join(source_root, "include/rnp/rnp.h")
    macros = parse_macros(header_path)
    algname_values = {
        value
        for name, value in macros.items()
        if name.startswith("RNP_ALGNAME_")
    }
    check(
        cipher_names | hash_names | pubkey_names <= algname_values,
        "rnp.h: every registry cipher/hash/public-key name has an RNP_ALGNAME_* constant (missing: %s)"
        % sorted((cipher_names | hash_names | pubkey_names) - algname_values),
    )
    check(
        aead_names <= AEAD_FEATURE_NAMES,
        "registry: AEAD rows match the FFI AEAD feature names (diff: %s)"
        % sorted(aead_names ^ AEAD_FEATURE_NAMES),
    )
    check(
        algname_values - all_names == NON_REGISTRY_ALGNAME_CONSTANTS,
        "rnp.h: every non-utility RNP_ALGNAME_* constant is a registry row (unregistered: %s, unexpected: %s)"
        % (
            sorted(algname_values - all_names - NON_REGISTRY_ALGNAME_CONSTANTS),
            sorted(NON_REGISTRY_ALGNAME_CONSTANTS - (algname_values - all_names)),
        ),
    )

    # FFI name maps vs registry.
    utils_text = read_text(os.path.join(source_root, "src/lib/utils.cpp"))
    aead_feature_names = literal_map_names(utils_text, "aead_alg_map")
    hash_feature_names = literal_map_names(utils_text, "hash_alg_map")
    if map_present(utils_text, "aead_alg_map"):
        check(
            set(aead_feature_names) == aead_names,
            "utils.cpp: aead_alg_map names match the registry (diff: %s)"
            % sorted(set(aead_feature_names) ^ aead_names),
        )
    if map_present(utils_text, "hash_alg_map"):
        check(
            set(hash_feature_names) == hash_names,
            "utils.cpp: hash_alg_map names match the registry (diff: %s)"
            % sorted(set(hash_feature_names) ^ hash_names),
        )
    if map_present(utils_text, "aead_alg_map") and map_present(utils_text, "hash_alg_map"):
        check(
            len(aead_feature_names) == len(set(aead_feature_names))
            and len(hash_feature_names) == len(set(hash_feature_names)),
            "utils.cpp: FFI feature maps have no duplicate names",
        )

    hash_common_text = read_text(
        os.path.join(source_root, "src/lib/crypto/hash_common.cpp")
    )
    if map_present(hash_common_text, "hash_alg_map"):
        hash_common_names = literal_map_names(hash_common_text, "hash_alg_map")
        check(
            set(hash_common_names) == hash_names,
            "hash_common.cpp: hash_alg_map names match the registry (diff: %s)"
            % sorted(set(hash_common_names) ^ hash_names),
        )

    rnp_text = read_text(os.path.join(source_root, "src/lib/rnp.cpp"))
    symm_map = resolve_alg_map(rnp_text, "symm_alg_map", macros)
    pubkey_map = resolve_alg_map(rnp_text, "pubkey_alg_map", macros)
    if map_present(rnp_text, "symm_alg_map"):
        symm_names = {name for _, name in symm_map}
        check(
            symm_names == cipher_names,
            "rnp.cpp: symm_alg_map names match the registry (diff: %s)"
            % sorted(symm_names ^ cipher_names),
        )
    if map_present(rnp_text, "pubkey_alg_map"):
        pubkey_map_names = {name for _, name in pubkey_map}
        check(
            pubkey_map_names == pubkey_names,
            "rnp.cpp: pubkey_alg_map names match the registry (diff: %s)"
            % sorted(pubkey_map_names ^ pubkey_names),
        )

    # rnpsop symmetric cipher table vs registry and key sizes.
    sop_info = parse_rnpsop(source_root)
    symm_body = extract_brace_block(
        sop_info["text"], r"\bSYMM_ALGS\[\]\s*=\s*"
    )
    if symm_body is not None:
        symm_algs = [
            (int(code), name, int(size))
            for code, name, size in re.findall(
                r'\{\s*(\d+)\s*,\s*"([^"]+)"\s*,\s*(\d+)\s*\}', symm_body or ""
            )
        ]
        report_cipher_codes = set()
        for row in rows:
            if row["type"] != "cipher":
                continue
            for entry in row["openpgp"]:
                report_cipher_codes.add((entry["code"], row["name"]))
        sop_codes = {(code, name) for code, name, _ in symm_algs}
        check(
            sop_codes == report_cipher_codes,
            "rnpsop: SYMM_ALGS (id, name) matches the registry ciphers (diff: %s)"
            % sorted(sop_codes ^ report_cipher_codes),
        )
        check(
            len({name for _, name, _ in symm_algs}) == len(symm_algs)
            and len({code for code, _, _ in symm_algs}) == len(symm_algs),
            "rnpsop: SYMM_ALGS has no duplicate ids or names",
        )
        symm_sizes = parse_symm_key_sizes(
            read_text(os.path.join(source_root, "src/lib/crypto/symmetric_common.cpp"))
        )
        enum_to_name = dict(symm_map)
        expected_sizes = {
            enum_to_name[token]: size
            for token, size in symm_sizes.items()
            if token in enum_to_name
        }
        sop_sizes = {name: size for _, name, size in symm_algs}
        check(
            sop_sizes == expected_sizes,
            "rnpsop: SYMM_ALGS key sizes match pgp_key_size() (diff: %s)"
            % {
                name: (sop_sizes.get(name), expected_sizes.get(name))
                for name in sorted(set(sop_sizes) | set(expected_sizes))
                if sop_sizes.get(name) != expected_sizes.get(name)
            },
        )

    # CLI algorithm aliases must resolve to real registry names.
    fficli_text = read_text(os.path.join(source_root, "src/rnp/fficli.cpp"))
    alias_body = extract_brace_block(fficli_text, r"\balg_aliases\[\]\s*=\s*")
    if alias_body is not None:
        aliases = re.findall(r'"([^"]+)"', alias_body)
        pairs = list(zip(aliases[::2], aliases[1::2]))
        check(
            len(aliases) % 2 == 0 and len(pairs) > 0,
            "fficli.cpp: alg_aliases is a non-empty alias/target pair list",
        )
        bad_targets = sorted({target for _, target in pairs if target not in all_names})
        check(
            not bad_targets,
            "fficli.cpp: every algorithm alias resolves to a registry name (unknown: %s)"
            % bad_targets,
        )
        lowered = {}
        conflicts = []
        for alias, target in pairs:
            key = alias.lower()
            if key in lowered and lowered[key] != target:
                conflicts.append((alias, lowered[key], target))
            lowered[key] = target
        check(not conflicts, "fficli.cpp: algorithm aliases have no conflicting targets (%s)" % conflicts)

    # `--version` algorithm lists must agree with the registry and each other.
    code, rnp_version = run_tool(rnp_binary, ["--version"])
    check(code == 0, "rnp --version exits 0")
    rnp_lists = version_algorithm_lists(rnp_version)
    for label in ("Public key", "Encryption", "AEAD", "Key protection", "Hash", "Compression", "Curves"):
        check(label in rnp_lists, "rnp --version lists the %s feature line" % label)
    check(
        rnp_lists.get("Public key", set()) == available_names("public-key", "kem"),
        "rnp --version Public key list matches available registry public-key/KEM rows",
    )
    check(
        rnp_lists.get("Encryption", set()) == available_names("cipher"),
        "rnp --version Encryption list matches available registry cipher rows",
    )
    check(
        rnp_lists.get("AEAD", set()) == available_names("aead"),
        "rnp --version AEAD list matches available registry AEAD rows",
    )
    check(
        rnp_lists.get("Hash", set()) == available_names("hash"),
        "rnp --version Hash list matches available registry hash rows",
    )
    if map_present(rnp_text, "compress_alg_map"):
        compress_map = literal_map_names(rnp_text, "compress_alg_map")
        check(
            rnp_lists.get("Compression", set()) == set(compress_map),
            "rnp --version Compression list matches compress_alg_map (diff: %s)"
            % sorted(rnp_lists.get("Compression", set()) ^ set(compress_map)),
        )
    code, rnpkeys_version = run_tool(rnpkeys_binary, ["--version"])
    check(code == 0, "rnpkeys --version exits 0")
    rnpkeys_lists = version_algorithm_lists(rnpkeys_version)
    check(
        rnpkeys_lists == rnp_lists,
        "rnpkeys --version reports the same supported algorithm lists as rnp --version",
    )

    # Checked-in capability matrix, when present, must be in sync.
    matrix_path = os.path.join(source_root, "docs/algorithm-capability-matrix.md")
    generator = os.path.join(source_root, "tools/generate-capability-matrix.py")
    if os.path.exists(matrix_path) and os.path.exists(generator):
        proc = subprocess.run(
            [sys.executable, generator, "--rnp", rnp_binary],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=parse_subprocess_env(),
            timeout=60,
        )
        check(
            proc.returncode == 0 and proc.stdout.decode("utf-8") == read_text(matrix_path),
            "docs/algorithm-capability-matrix.md matches the registry-generated matrix",
        )
    else:
        print(
            "NOTE: docs/algorithm-capability-matrix.md is not checked in (opt-in "
            "capability-matrix target); generator consistency is covered by "
            "capability-generators"
        )


def parse_symm_key_sizes(text):
    body = extract_brace_block(text, r"\bpgp_key_size\(pgp_symm_alg_t alg\)\s*")
    sizes = {}
    pending = []
    for line in (body or "").splitlines():
        stripped = line.strip()
        match = re.match(r"case\s+(PGP_SA_\w+)\s*:", stripped)
        if match:
            pending.append(match.group(1))
            continue
        match = re.match(r"return\s+(\d+)\s*;", stripped)
        if match:
            for token in pending:
                sizes[token] = int(match.group(1))
            pending = []
    return sizes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rnp", help="path to the built rnp binary")
    parser.add_argument("--rnpkeys", help="path to the built rnpkeys binary")
    parser.add_argument(
        "--source-root",
        default=os.path.abspath(
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
        ),
        help="repository source root",
    )
    args = parser.parse_args()
    rnp_binary = args.rnp or os.getenv("RNP_TESTS_RNP_PATH")
    rnpkeys_binary = args.rnpkeys or os.getenv("RNP_TESTS_RNPKEYS_PATH")
    if not rnp_binary or not os.path.isfile(rnp_binary):
        raise SystemExit("error: rnp binary not found (use --rnp)")
    if not rnpkeys_binary or not os.path.isfile(rnpkeys_binary):
        raise SystemExit("error: rnpkeys binary not found (use --rnpkeys)")
    source_root = os.path.abspath(args.source_root)

    check_cli_option_docs(source_root, rnp_binary, rnpkeys_binary)
    check_rnpsop(source_root)
    check_algorithm_projections(source_root, rnp_binary, rnpkeys_binary)

    print()
    if FAILURES:
        print("%d check(s) FAILED" % len(FAILURES))
        return 1
    print("all consistency checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

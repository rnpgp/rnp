#!/usr/bin/env python3
"""Golden CLI snapshot tests for rnp, rnpkeys and rnpsop.

Each tool has a manifest under golden_cli/manifests/<tool>.json listing the
argv cases (description, argv, and optionally stdin, env and fixture files).
The expected stdout, stderr and exit status are checked in under
golden_cli/expected/<tool>/<case>.json; regenerate them with --update after
an intentional behaviour change.

Each case runs the built binary in a fresh process and a fresh temporary
directory, so cases do not share parser state (getopt's optind and friends)
or filesystem state and may be executed in any order.

Adding a case: add one entry to the tool manifest and run:

    python3 src/tests/cli_golden_tests.py --rnp build/src/rnp/rnp \\
        --rnpkeys build/src/rnpkeys/rnpkeys \\
        --rnpsop build/src/rnpsop/rnpsop --update

Normalization applied to captured output so the checked-in expectations are
stable across build configurations and platforms:

- CRLF/CR line endings become LF; paths under the per-case work/home
  directories become <WORKDIR>/<HOME> (with forward slashes).
- Version, backend and supported-algorithm details that depend on the build
  are replaced with <VERSION>, <BACKEND>, <BACKEND_VERSION>, <ALGORITHMS>
  and <AVAILABLE> placeholders.
- The optional librnp commit timestamp line (printed only when the build
  knows the commit time) is omitted.
- Lines gated by optional build features (rnp help entries for
  --v3-pkesk-only, --no-pqc-sign-subkey, --enable-v6-skesk; rnpsop
  list-profiles rfc9580/rfc9980 lines) are omitted.
- Platform-specific getopt_long diagnostics are canonicalized.
- Debug-build RNP_LOG diagnostics (with source location) are omitted.

stdout and stderr are stored as lists of lines (split on LF), preserving a
missing trailing newline as the absence of a final empty line.
"""

import argparse
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

TOOLS = ("rnp", "rnpkeys", "rnpsop")
DEFAULT_INPUT = "golden test input\n"
CASE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")

# Optional build features change these lines in the help/profile output.
FEATURE_GATED_HELP_RE = re.compile(
    r"^\s+--(?:v3-pkesk-only|no-pqc-sign-subkey|enable-v6-skesk)(?:\s|$)"
)
PROFILE_LINE_RE = re.compile(
    r"^(?:rfc(?:9580|9980)|draft-dkg-openpgp-compat-2026-02): "
)

# RNP_LOG output (debug builds): "[func() file:line] message".
DEBUG_LOG_RE = re.compile(r"^\[[^\]\n]*\(\) [^\]\n]*:\d+\] ")

# Printed only when the build knows the commit time (git builds).
COMMIT_TIMESTAMP_RE = re.compile(r"^librnp commit timestamp: \d+$")

GETOPT_PROG_RE = re.compile(
    r"^(?:[A-Za-z]:)?(?:[^\s:]*[/\\])?(rnp|rnpkeys)(?:\.exe)?:\s*(.*)$"
)


def text_to_lines(text):
    """Store output as lines without the LF separators ("a\\n" -> ["a", ""])."""
    return [] if text == "" else text.split("\n")


def lines_to_text(lines):
    return "\n".join(lines)


def path_variants(path):
    """All spellings of a temporary path that may appear in CLI output."""
    candidates = {path}
    try:
        candidates.add(os.path.realpath(path))
        candidates.add(os.path.abspath(path))
    except OSError:
        pass
    variants = set()
    for candidate in candidates:
        if not candidate:
            continue
        variants.add(candidate)
        variants.add(candidate.replace("\\", "/"))
        variants.add(candidate.replace("/", "\\"))
    return sorted(variants, key=len, reverse=True)


def replace_paths(text, paths):
    for placeholder, path in paths:
        for variant in path_variants(path):
            text = text.replace(variant, placeholder)
    # Paths that were printed with native Windows separators.
    for placeholder in ("<HOME>", "<WORKDIR>", "<TMP>"):
        text = text.replace(placeholder + "\\", placeholder + "/")
    return text


def extract_getopt_token(body):
    """Find the option token in a getopt diagnostic, independent of wording."""
    long_match = re.search(r"--[A-Za-z0-9][A-Za-z0-9-]*", body)
    if long_match:
        return long_match.group(0)
    spaced = re.search(r"--\s+['`\"]?([A-Za-z0-9][A-Za-z0-9-]*)", body)
    if spaced:
        token = spaced.group(1)
        return token if len(token) > 1 else "-" + token
    short = re.search(r"['`\"]?(-[A-Za-z0-9])", body)
    if short:
        return short.group(1)
    return ""


def normalize_getopt_line(line):
    """Canonicalize glibc/BSD getopt_long diagnostics to one stable form."""
    match = GETOPT_PROG_RE.match(line)
    if not match:
        return line
    prog, body = match.group(1), match.group(2)
    low = body.lower()
    if "option" in low and any(
        word in low for word in ("unrecognized", "unknown", "illegal", "invalid")
    ):
        token = extract_getopt_token(body)
        return "%s: unrecognized option %s" % (
            prog,
            ("'" + token + "'") if token else "",
        )
    if "requires an argument" in low or "missing argument" in low:
        token = extract_getopt_token(body)
        return "%s: option requires an argument %s" % (
            prog,
            ("'" + token + "'") if token else "",
        )
    return line


def normalize_output(text, paths):
    text = re.sub(r"\r+\n", "\n", text).replace("\r", "\n")
    text = replace_paths(text, paths)

    lines = []
    for line in text.split("\n"):
        if DEBUG_LOG_RE.match(line) or line.startswith("[LOG] "):
            continue
        if FEATURE_GATED_HELP_RE.match(line) or PROFILE_LINE_RE.match(line):
            continue
        if COMMIT_TIMESTAMP_RE.match(line):
            continue
        lines.append(normalize_getopt_line(line))
    text = "\n".join(lines)

    # Build-dependent version/backend/algorithm details.
    text = re.sub(r"(?m)^rnp \S+$", "rnp <VERSION>", text)
    text = re.sub(r"(?m)^RNP \S+$", "RNP <VERSION>", text)
    text = re.sub(r"(?m)^librnp \S+$", "librnp <VERSION>", text)
    text = re.sub(r"(?m)^Backend: .*$", "Backend: <BACKEND>", text)
    text = re.sub(r"(?m)^Backend version: .*$", "Backend version: <BACKEND_VERSION>", text)
    text = re.sub(
        r"(?m)^(Botan|OpenSSL|LibreSSL) \S+$", "<BACKEND> <BACKEND_VERSION>", text
    )
    text = re.sub(
        r"(?m)^(Public key|Encryption|AEAD|Key protection|Hash|Compression|Curves):.*$",
        r"\1: <ALGORITHMS>",
        text,
    )
    # `rnp --capabilities` document: keep the registry rows, mask the fields
    # that vary with the selected backend and feature switches.
    for key, placeholder in (
        ("rnpVersion", "<VERSION>"),
        ("backend", "<BACKEND>"),
        ("backendVersion", "<BACKEND_VERSION>"),
    ):
        text = re.sub(
            r'(?m)^(\s*)"%s": "[^"]*"(,?)$' % re.escape(key),
            r'\1"%s": "%s"\2' % (key, placeholder),
            text,
        )
    text = re.sub(
        r'(?m)^(\s*)"available": (?:true|false)(,?)$',
        r'\1"available": "<AVAILABLE>"\2',
        text,
    )
    return text


def expand_placeholders(value, work, home):
    return value.replace("{WORKDIR}", work).replace("{HOME}", home)


def build_env(home, work, extra):
    env = {}
    for key, value in os.environ.items():
        if key.startswith("RNP_"):
            continue
        if key in ("HOME", "USERPROFILE", "LC_ALL", "LANG", "TZ", "COLUMNS"):
            continue
        env[key] = value
    env.update(
        {
            "LC_ALL": "C",
            "LANG": "C",
            "TZ": "UTC",
            "HOME": home,
            "USERPROFILE": home,
        }
    )
    for key, value in (extra or {}).items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = expand_placeholders(str(value), work, home)
    return env


def write_fixture_files(work, files):
    for relpath, content in (files or {}).items():
        if os.path.isabs(relpath) or ".." in relpath.replace("\\", "/").split("/"):
            raise SystemExit("error: invalid fixture path: %r" % relpath)
        target = os.path.join(work, *relpath.replace("\\", "/").split("/"))
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8", newline="") as f:
            f.write(content)


def run_case(tool, binary, case):
    root = tempfile.mkdtemp(prefix="rnp-golden-")
    try:
        work = os.path.join(root, "work")
        home = os.path.join(root, "home")
        os.makedirs(work)
        os.makedirs(home)
        write_fixture_files(work, {"input.txt": DEFAULT_INPUT})
        write_fixture_files(work, case.get("files"))
        paths = [("<HOME>", home), ("<WORKDIR>", work), ("<TMP>", root)]
        argv = [expand_placeholders(arg, work, home) for arg in case.get("argv", [])]
        stdin = case.get("stdin", "")
        if isinstance(stdin, str):
            stdin = stdin.encode("utf-8")
        env = build_env(home, work, case.get("env"))
        timeout = case.get("timeout", 30)
        try:
            proc = subprocess.run(
                [tool] + argv,
                executable=os.path.abspath(binary),
                cwd=work,
                input=stdin,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise SystemExit(
                "error: %s case %r timed out after %ss"
                % (tool, case.get("name"), timeout)
            )
        stdout = normalize_output(proc.stdout.decode("utf-8", "replace"), paths)
        stderr = normalize_output(proc.stderr.decode("utf-8", "replace"), paths)
        return {
            "exit": proc.returncode,
            "stdout": text_to_lines(stdout),
            "stderr": text_to_lines(stderr),
        }
    finally:
        shutil.rmtree(root, ignore_errors=True)


def load_manifest(corpus, tool):
    path = os.path.join(corpus, "manifests", tool + ".json")
    if not os.path.exists(path):
        raise SystemExit("error: missing manifest %s" % path)
    with open(path, "r", encoding="utf-8") as f:
        cases = json.load(f)
    if not isinstance(cases, list):
        raise SystemExit("error: %s must be a JSON array" % path)
    seen = set()
    for case in cases:
        name = case.get("name")
        if not isinstance(name, str) or not CASE_NAME_RE.match(name):
            raise SystemExit("error: invalid case name %r in %s" % (name, path))
        if name in seen:
            raise SystemExit("error: duplicate case name %r in %s" % (name, path))
        seen.add(name)
        if not isinstance(case.get("argv"), list) or not all(
            isinstance(arg, str) for arg in case["argv"]
        ):
            raise SystemExit("error: invalid argv in %s case %r" % (path, name))
        if "stdin" in case and not isinstance(case["stdin"], str):
            raise SystemExit("error: stdin must be text in %s case %r" % (path, name))
    return cases


def expected_path(corpus, tool, name):
    return os.path.join(corpus, "expected", tool, name + ".json")


def load_expected(corpus, tool, name):
    path = expected_path(corpus, tool, name)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        expected = json.load(f)
    for key in ("exit", "stdout", "stderr"):
        if key not in expected:
            raise SystemExit("error: %s lacks %r; run --update" % (path, key))
    return expected


def write_expected(corpus, tool, name, expected):
    path = expected_path(corpus, tool, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    data = {
        "exit": expected["exit"],
        "stdout": expected["stdout"],
        "stderr": expected["stderr"],
    }
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    old = None
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            old = f.read()
    if old == text:
        return False
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return True


def json_subset_equal(expected, actual):
    """Compare JSON values allowing additive fields in actual."""
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return False
        return all(
            key in actual and json_subset_equal(value, actual[key])
            for key, value in expected.items()
        )
    if isinstance(expected, list):
        if not isinstance(actual, list) or len(expected) != len(actual):
            return False
        return all(json_subset_equal(e, a) for e, a in zip(expected, actual))
    return expected == actual


def capabilities_equal(expected_lines, actual_lines):
    """Allow additive JSON fields in the capability report while checking all
    existing fields and ordering."""
    try:
        expected = json.loads("\n".join(expected_lines))
        actual = json.loads("\n".join(actual_lines))
    except (TypeError, ValueError):
        return False
    return json_subset_equal(expected, actual)


def output_equal(tool, name, stream, expected_lines, actual_lines):
    if expected_lines == actual_lines:
        return True
    if tool == "rnp" and name == "capabilities" and stream == "stdout":
        return capabilities_equal(expected_lines, actual_lines)
    return False


def print_diff(label, expected_lines, actual_lines):
    diff = difflib.unified_diff(
        expected_lines,
        actual_lines,
        fromfile=label + " (expected)",
        tofile=label + " (actual)",
        lineterm="",
    )
    for line in diff:
        print(line)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rnp", help="path to the built rnp binary")
    parser.add_argument("--rnpkeys", help="path to the built rnpkeys binary")
    parser.add_argument("--rnpsop", help="path to the built rnpsop binary")
    parser.add_argument(
        "--corpus",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "golden_cli"),
        help="directory containing manifests/ and expected/",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="rewrite the checked-in expectations from the built binaries",
    )
    args = parser.parse_args()

    binaries = {
        "rnp": args.rnp or os.getenv("RNP_TESTS_RNP_PATH"),
        "rnpkeys": args.rnpkeys or os.getenv("RNP_TESTS_RNPKEYS_PATH"),
        "rnpsop": args.rnpsop or os.getenv("RNP_TESTS_RNPSOP_PATH"),
    }
    for tool in TOOLS:
        if not binaries[tool]:
            raise SystemExit("error: no binary given for %s (use --%s)" % (tool, tool))
        if not os.path.isfile(binaries[tool]):
            raise SystemExit("error: %s binary not found: %s" % (tool, binaries[tool]))

    failures = 0
    updated = 0
    checked = 0
    for tool in TOOLS:
        cases = load_manifest(args.corpus, tool)
        if not cases:
            raise SystemExit("error: manifest for %s has no cases" % tool)
        listed = {case["name"] + ".json" for case in cases}
        expected_dir = os.path.join(args.corpus, "expected", tool)
        if os.path.isdir(expected_dir) and not args.update:
            orphans = sorted(set(os.listdir(expected_dir)) - listed)
            for orphan in orphans:
                print(
                    "FAIL: %s/%s has no manifest entry (stale expectation)"
                    % (tool, orphan)
                )
                failures += 1
        for case in cases:
            name = case["name"]
            actual = run_case(tool, binaries[tool], case)
            if args.update:
                if write_expected(args.corpus, tool, name, actual):
                    print("updated %s/%s" % (tool, name))
                    updated += 1
                else:
                    print("unchanged %s/%s" % (tool, name))
                continue
            checked += 1
            expected = load_expected(args.corpus, tool, name)
            if expected is None:
                print("FAIL: %s/%s: missing expectation (run --update)" % (tool, name))
                failures += 1
                continue
            mismatch = False
            if expected["exit"] != actual["exit"]:
                print(
                    "FAIL: %s/%s: exit %r != expected %r"
                    % (tool, name, actual["exit"], expected["exit"])
                )
                mismatch = True
            for stream in ("stdout", "stderr"):
                if not output_equal(tool, name, stream, expected[stream], actual[stream]):
                    print("FAIL: %s/%s: %s differs" % (tool, name, stream))
                    print_diff("%s/%s %s" % (tool, name, stream), expected[stream], actual[stream])
                    mismatch = True
            if mismatch:
                if case.get("description"):
                    print("  case: %s" % case["description"])
                failures += 1

    if args.update:
        print("%d expectation file(s) updated" % updated)
        return 0
    if failures:
        print("%d of %d golden case(s) FAILED" % (failures, checked))
        return 1
    print("all %d golden CLI case(s) passed" % checked)
    return 0


if __name__ == "__main__":
    sys.exit(main())

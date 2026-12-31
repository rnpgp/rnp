#!/usr/bin/env python3
"""Static-analysis baseline and change gate for cppcheck and clang-tidy.

Both analyzers have a large legacy inventory on this code base. The gate must
not hide new high-severity findings behind that inventory, so every
tool/configuration pair has a checked-in baseline under ci/static-analysis/
and this script compares a fresh log against it:

* Findings are fingerprinted as ``<file>|<severity>|<check>|<message>`` and
  matched as a multiset. Line numbers are deliberately excluded so unrelated
  edits do not invalidate the baseline; the report still prints the current
  line of every new finding.
* High-severity categories (correctness, undefined behaviour, security) are
  gated: a finding beyond the baseline count fails the check, as does a
  high-severity finding located on a line changed relative to
  ``--diff-base`` (the burn-down rule: new code must not add the class of
  finding, and touching a legacy finding's line is a prompt to resolve it).
* Advisory categories are reported as new or fixed but never fail the job.
* The remaining baselined high-severity inventory is summarised so it can be
  burned down and the baseline regenerated.
* A baseline recorded with a different tool version family or a different
  analyzer configuration is rejected instead of being compared silently.

Subcommands:

  run-cppcheck     run cppcheck with the canonical configuration, write a log
  run-clang-tidy   run clang-tidy over the production translation units of a
                   CMake compile database (one backend), write a log
  record           write a baseline from a log
  check            compare a log against a baseline and gate new findings

Reproduction and policy are documented in docs/develop.adoc.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
BASELINE_DIR = Path("ci/static-analysis")

# First-party production sources analysed by both tools. Vendored code
# (src/libsexpp), tests, benchmarks and fuzzing harnesses are out of scope:
# they are covered by compiler warnings, sanitizer runs and the test suites.
SOURCE_DIRS = (
    "src/lib",
    "src/librepgp",
    "src/librekey",
    "src/common",
    "src/cli",
    "src/rnp",
    "src/rnpkeys",
    "src/rnpsop",
    "src/sopv",
)

# Paths whose changed lines are considered by --diff-base (source trees plus
# the public headers).
DIFF_PATHS = ("include",) + SOURCE_DIRS

# Canonical cppcheck invocation. run-cppcheck, the baseline configuration
# fingerprint and docs/develop.adoc all derive from this list.
# cppcheck analyses the OpenSSL backend configuration; the backend macros
# must be fixed explicitly or backend-conditional headers hit their
# "unsupported backend" #error and Botan version checks fail to evaluate.
CPPCHECK_ARGS = (
    "--enable=warning,performance,portability",
    "--language=c++",
    "--std=c++20",
    "--inline-suppr",
    "--suppress=missingIncludeSystem",
    "--platform=unix64",
    "-DCRYPTO_BACKEND_OPENSSL=1",
    "-UCRYPTO_BACKEND_BOTAN",
    "-DBOTAN_VERSION_CODE_FOR(a,b,c)=((a<<16)|(b<<8)|c)",
    "-Iinclude",
    "-Isrc",
    "-Isrc/lib",
    "-Isrc/common",
    "--quiet",
    "--template={file}:{line}: {severity}: {message} [{id}]",
) + SOURCE_DIRS

CPPCHECK_CONFIGURATION = " ".join(CPPCHECK_ARGS)

# High-severity policy.
#
# cppcheck: error (includes undefined behaviour, null pointer dereference,
# out-of-bounds ...) and warning (correctness) severities. performance and
# portability stay advisory.
CPPCHECK_HIGH_SEVERITIES = ("error", "warning")

# clang-tidy: correctness/UB/security checks enabled in .clang-tidy.
# modernize-*, performance-* and readability-* stay advisory, as does
# cppcoreguidelines-pro-type-cstyle-cast: its legacy inventory is large and is
# tracked as a type-safety burn-down item rather than a correctness gate.
CLANG_TIDY_HIGH_CHECKS = (
    "bugprone-",
    "cert-",
    "cppcoreguidelines-slicing",
    "cppcoreguidelines-pro-type-static-cast-downcast",
    "misc-assert-conflict",
    "misc-uniqueptr-reset-release",
)

LOG_HEADER = "static-analysis-log v1"
BASELINE_HEADER = "static-analysis-baseline v1"

CPPCHECK_FINDING_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+): "
    r"(?P<severity>error|warning|performance|portability|style|information): "
    r"(?P<message>.*) \[(?P<check>[A-Za-z0-9_-]+)\]$"
)

CLANG_TIDY_FINDING_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):(?P<column>\d+): "
    r"(?P<severity>warning|error): "
    r"(?P<message>.*?) \[(?P<check>[A-Za-z0-9_.-]+)\]$"
)

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclass(frozen=True)
class Finding:
    """One analyzer diagnostic, normalized to a repository-relative path."""

    file: str
    line: int
    column: int
    severity: str
    check: str
    message: str

    @property
    def key(self) -> Tuple[str, str, str, str]:
        return (self.file, self.severity, self.check, self.message)

    def baseline_line(self) -> str:
        return "|".join(self.key)

    def render(self) -> str:
        location = f"{self.file}:{self.line}" if self.column == 0 else (
            f"{self.file}:{self.line}:{self.column}"
        )
        return f"{location}: {self.severity}: {self.message} [{self.check}]"


@dataclass
class Log:
    """Parsed analyzer log: metadata header plus findings and run errors."""

    metadata: Dict[str, str]
    findings: List[Finding]
    errors: List[str]


@dataclass
class Baseline:
    """Checked-in baseline: metadata header plus finding-key multiset."""

    metadata: Dict[str, str]
    counts: collections.Counter
    path: Path

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def normalize_path(path: str, repo_root: Path = REPO_ROOT) -> str:
    """Return a repository-relative POSIX path when the file is in the repo."""
    path = path.strip().replace("\\", "/")
    if not path:
        return path
    candidate = Path(path)
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(repo_root.resolve()).as_posix()
        except ValueError:
            return candidate.as_posix()
    while path.startswith("./"):
        path = path[2:]
    return path


def normalize_message(message: str) -> str:
    return " ".join(message.split())


def version_family(version: str) -> str:
    """Major.minor of a tool version string, used for compatibility checks."""
    match = re.search(r"(\d+)\.(\d+)", version)
    if match:
        return f"{match.group(1)}.{match.group(2)}"
    return version.strip()


def read_log_file(path: Path) -> Tuple[Dict[str, str], str]:
    """Split a log into its metadata header and the remaining analyzer text."""
    metadata: Dict[str, str] = {}
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    body_start = 0
    for index, line in enumerate(lines):
        if not line.startswith("#"):
            break
        body_start = index + 1
        content = line[1:].strip()
        if content == LOG_HEADER:
            continue
        if ":" in content:
            key, value = content.split(":", 1)
            metadata[key.strip()] = value.strip()
    return metadata, "\n".join(lines[body_start:]) + "\n"


def parse_cppcheck(text: str) -> Tuple[List[Finding], List[str]]:
    findings: List[Finding] = []
    errors: List[str] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.startswith("#"):
            continue
        match = CPPCHECK_FINDING_RE.match(line)
        if match:
            findings.append(
                Finding(
                    file=normalize_path(match.group("file")),
                    line=int(match.group("line")),
                    column=0,
                    severity=match.group("severity"),
                    check=match.group("check"),
                    message=normalize_message(match.group("message")),
                )
            )
        elif line.startswith("cppcheck:") or "internal error" in line.lower():
            errors.append(line)
    return findings, errors


def parse_clang_tidy(text: str) -> Tuple[List[Finding], List[str]]:
    findings: List[Finding] = []
    errors: List[str] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.startswith("#"):
            continue
        match = CLANG_TIDY_FINDING_RE.match(line)
        if match:
            check = match.group("check")
            message = normalize_message(match.group("message"))
            if check == "clang-diagnostic-error":
                # A translation unit failed to parse; the analysis is not
                # trustworthy and must fail loudly instead of entering the
                # baseline as a "finding".
                errors.append(
                    f"{normalize_path(match.group('file'))}:{match.group('line')}: "
                    f"{message}"
                )
                continue
            findings.append(
                Finding(
                    file=normalize_path(match.group("file")),
                    line=int(match.group("line")),
                    column=int(match.group("column")),
                    severity=match.group("severity"),
                    check=check,
                    message=message,
                )
            )
        elif line.startswith("Error while processing"):
            errors.append(line)
        elif line.startswith("error:"):
            errors.append(line)
    return findings, errors


def parse_log(path: Path, tool: str) -> Log:
    metadata, body = read_log_file(path)
    if tool == "cppcheck":
        findings, errors = parse_cppcheck(body)
    elif tool == "clang-tidy":
        findings, errors = parse_clang_tidy(body)
    else:
        raise ValueError(f"unsupported tool: {tool}")
    return Log(metadata=metadata, findings=findings, errors=errors)


def is_high_severity_key(tool: str, key: Tuple[str, str, str, str]) -> bool:
    _file, severity, check, _message = key
    if tool == "cppcheck":
        return severity in CPPCHECK_HIGH_SEVERITIES
    return any(check.startswith(prefix) for prefix in CLANG_TIDY_HIGH_CHECKS)


def is_high_severity(tool: str, finding: Finding) -> bool:
    return is_high_severity_key(tool, finding.key)


def config_fingerprint(tool: str, repo_root: Path = REPO_ROOT) -> str:
    """Hash of the analyzer configuration a baseline was recorded against."""
    if tool == "cppcheck":
        payload = CPPCHECK_CONFIGURATION.encode()
    elif tool == "clang-tidy":
        payload = (repo_root / ".clang-tidy").read_bytes()
    else:
        raise ValueError(f"unsupported tool: {tool}")
    return hashlib.sha256(payload).hexdigest()


def load_baseline(path: Path) -> Baseline:
    metadata: Dict[str, str] = {}
    counts: collections.Counter = collections.Counter()
    header_seen = False
    text = path.read_text(encoding="utf-8")
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not line:
            continue
        if line.startswith("#"):
            content = line[1:].strip()
            if content == BASELINE_HEADER:
                header_seen = True
            elif ":" in content:
                key, value = content.split(":", 1)
                metadata[key.strip()] = value.strip()
            continue
        if not header_seen:
            raise ValueError(f"{path}:{lineno}: finding before baseline header")
        parts = line.split("|", 3)
        if len(parts) != 4:
            raise ValueError(f"{path}:{lineno}: malformed baseline line: {line!r}")
        counts[tuple(parts)] += 1
    if not header_seen:
        raise ValueError(f"{path}: missing {BASELINE_HEADER!r} header")
    return Baseline(metadata=metadata, counts=counts, path=path)


def format_baseline(
    tool: str,
    tool_version: str,
    configuration: str,
    findings: Iterable[Finding],
    repo_root: Path = REPO_ROOT,
) -> str:
    counts = collections.Counter(finding.key for finding in findings)
    lines = [
        "# " + BASELINE_HEADER,
        f"# tool: {tool}",
        f"# tool-version: {tool_version}",
        f"# configuration: {configuration}",
        f"# config-sha256: {config_fingerprint(tool, repo_root)}",
        "# Format: <file>|<severity>|<check>|<message>; duplicates are significant.",
        "# Line numbers are deliberately omitted: findings are matched as a multiset.",
        "# Regenerate with ci/static_analysis.py record (see docs/develop.adoc).",
    ]
    for key in sorted(counts):
        line = "|".join(key)
        lines.extend([line] * counts[key])
    return "\n".join(lines) + "\n"


def changed_lines_from_git(base: str, repo_root: Path = REPO_ROOT) -> Dict[str, List[Tuple[int, int]]]:
    """New-side line ranges changed between ``base`` and HEAD, per file."""
    verify = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}"],
        capture_output=True,
        text=True,
    )
    if verify.returncode != 0:
        raise RuntimeError(f"diff base {base!r} is not a known commit")
    diff = subprocess.run(
        [
            "git",
            "-C",
            str(repo_root),
            "-c",
            "core.quotePath=false",
            "diff",
            "--unified=0",
            "--no-color",
            "--no-ext-diff",
            base,
            "HEAD",
            "--",
            *DIFF_PATHS,
        ],
        capture_output=True,
        text=True,
    )
    if diff.returncode != 0:
        raise RuntimeError(f"git diff against {base!r} failed: {diff.stderr.strip()}")
    return parse_diff_ranges(diff.stdout)


def parse_diff_ranges(diff_text: str) -> Dict[str, List[Tuple[int, int]]]:
    ranges: Dict[str, List[Tuple[int, int]]] = collections.defaultdict(list)
    current: Optional[str] = None
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            path = line[4:].strip()
            if path == "/dev/null":
                current = None
            else:
                if path.startswith("b/"):
                    path = path[2:]
                current = normalize_path(path)
        elif line.startswith("@@ ") and current is not None:
            match = HUNK_RE.match(line)
            if not match:
                continue
            start = int(match.group(1))
            count = int(match.group(2)) if match.group(2) is not None else 1
            if count > 0:
                ranges[current].append((start, start + count - 1))
    return dict(ranges)


def in_changed_lines(finding: Finding, ranges: Dict[str, List[Tuple[int, int]]]) -> bool:
    return any(
        low <= finding.line <= high for low, high in ranges.get(finding.file, ())
    )


@dataclass
class Comparison:
    new: List[Finding]
    new_high: List[Finding]
    new_advisory: List[Finding]
    fixed: collections.Counter
    remaining_high_by_check: collections.Counter
    changed_high: List[Finding]
    changed_advisory: List[Finding]
    changed_new_keys: set


def compare(
    tool: str,
    findings: Sequence[Finding],
    baseline: Baseline,
    changed_ranges: Optional[Dict[str, List[Tuple[int, int]]]],
) -> Comparison:
    by_key: Dict[Tuple[str, str, str, str], List[Finding]] = collections.defaultdict(list)
    for finding in findings:
        by_key[finding.key].append(finding)

    new: List[Finding] = []
    fixed: collections.Counter = collections.Counter()
    remaining_high: collections.Counter = collections.Counter()
    for key, items in by_key.items():
        items.sort(key=lambda f: (f.line, f.column))
        base_count = baseline.counts.get(key, 0)
        if len(items) > base_count:
            # Line numbers are not part of the fingerprint, so when the
            # count grows pick the instances on changed lines first, then
            # the last instances in file order.
            extra_count = len(items) - base_count
            if changed_ranges is not None:
                flagged = [f for f in items if in_changed_lines(f, changed_ranges)]
                rest = [f for f in items if not in_changed_lines(f, changed_ranges)]
                extra = flagged[:extra_count]
                if len(extra) < extra_count:
                    extra += rest[-(extra_count - len(extra)):]
            else:
                extra = items[base_count:]
            new.extend(extra)
        if is_high_severity_key(tool, key):
            present = min(base_count, len(items))
            if present:
                remaining_high[key[2]] += present
        if base_count > len(items):
            fixed[key] += base_count - len(items)

    for key, count in baseline.counts.items():
        if key not in by_key:
            fixed[key] += count

    new.sort(key=lambda f: (f.file, f.line, f.column, f.check))
    new_high = [f for f in new if is_high_severity(tool, f)]
    new_advisory = [f for f in new if not is_high_severity(tool, f)]

    changed_high: List[Finding] = []
    changed_advisory: List[Finding] = []
    if changed_ranges is not None:
        for finding in findings:
            if in_changed_lines(finding, changed_ranges):
                if is_high_severity(tool, finding):
                    changed_high.append(finding)
                else:
                    changed_advisory.append(finding)
        changed_high.sort(key=lambda f: (f.file, f.line, f.column, f.check))
        changed_advisory.sort(key=lambda f: (f.file, f.line, f.column, f.check))

    return Comparison(
        new=new,
        new_high=new_high,
        new_advisory=new_advisory,
        fixed=fixed,
        remaining_high_by_check=remaining_high,
        changed_high=changed_high,
        changed_advisory=changed_advisory,
        changed_new_keys={f.key for f in new},
    )


def policy_description(tool: str) -> str:
    if tool == "cppcheck":
        return "high severity: " + ", ".join(CPPCHECK_HIGH_SEVERITIES)
    return "high checks: " + ", ".join(CLANG_TIDY_HIGH_CHECKS)


def render_report(
    tool: str,
    baseline: Baseline,
    log: Log,
    comparison: Comparison,
    version_mismatch: Optional[str],
    config_problem: Optional[str],
    diff_base: Optional[str],
    diff_error: Optional[str],
    gated: bool,
) -> Tuple[str, List[str]]:
    """Return (markdown report, gate failure descriptions)."""
    failures: List[str] = []
    lines: List[str] = [f"## Static analysis: {tool}", ""]
    recorded_version = baseline.metadata.get("tool-version", "")
    current_version = log.metadata.get("tool-version", "")
    if current_version:
        lines.append(f"- Tool version: `{current_version}` (baseline `{recorded_version}`)")
    lines.append(
        f"- Findings: **{len(log.findings)}** total, "
        f"baseline **{baseline.total}**, new **{len(comparison.new)}**, "
        f"fixed **{sum(comparison.fixed.values())}**"
    )
    lines.append(f"- Policy: {policy_description(tool)}")
    lines.append("")

    changed_new = comparison.changed_new_keys

    if log.errors:
        failures.append(f"{len(log.errors)} analyzer/configuration error(s)")
        lines += ["### Analyzer errors", ""]
        lines += [f"- `{error}`" for error in log.errors[:50]]
        if len(log.errors) > 50:
            lines.append(f"- ... and {len(log.errors) - 50} more")
        lines.append("")
    if config_problem:
        failures.append("baseline configuration mismatch")
        lines += ["### Baseline configuration mismatch", "", config_problem, ""]
    if version_mismatch:
        failures.append("tool version family mismatch")
        lines += ["### Tool version mismatch", "", version_mismatch, ""]
    if baseline.total > 0 and not log.findings:
        failures.append(
            "no findings parsed although the baseline is non-empty; the analysis "
            "probably did not run correctly"
        )
    if diff_error:
        failures.append(f"change filter could not be applied: {diff_error}")
        lines += ["### Change filter error", "", diff_error, ""]

    if comparison.new_high:
        failures.append(f"{len(comparison.new_high)} new high-severity finding(s)")
        lines += [f"### New high-severity findings ({len(comparison.new_high)})", ""]
        lines += [f"- `{finding.render()}`" for finding in comparison.new_high]
        lines.append("")

    legacy_changed_high = [
        f for f in comparison.changed_high if f.key not in changed_new
    ]
    if legacy_changed_high:
        failures.append(
            f"{len(legacy_changed_high)} baselined high-severity finding(s) on changed lines"
        )
        lines += [
            f"### Baselined high-severity findings on changed lines "
            f"({len(legacy_changed_high)})",
            "",
        ]
        lines += [f"- `{finding.render()}`" for finding in legacy_changed_high]
        lines.append("")

    if comparison.new_advisory:
        lines += [
            f"### New advisory findings ({len(comparison.new_advisory)})",
            "",
        ]
        for finding in comparison.new_advisory[:50]:
            lines.append(f"- `{finding.render()}`")
        if len(comparison.new_advisory) > 50:
            lines.append(f"- ... and {len(comparison.new_advisory) - 50} more")
        lines.append("")

    legacy_changed_advisory = [
        f for f in comparison.changed_advisory if f.key not in changed_new
    ]
    if legacy_changed_advisory:
        lines += [
            f"### Baselined advisory findings on changed lines "
            f"({len(legacy_changed_advisory)})",
            "",
        ]
        for finding in legacy_changed_advisory[:50]:
            lines.append(f"- `{finding.render()}`")
        if len(legacy_changed_advisory) > 50:
            lines.append(f"- ... and {len(legacy_changed_advisory) - 50} more")
        lines.append("")

    if comparison.remaining_high_by_check:
        lines += [
            "### Legacy high-severity inventory still baselined",
            "",
            "| Check | Count |",
            "| --- | ---: |",
        ]
        for check, count in sorted(
            comparison.remaining_high_by_check.items(), key=lambda item: (-item[1], item[0])
        ):
            lines.append(f"| `{check}` | {count} |")
        lines.append("")

    if comparison.fixed:
        lines += [
            f"### Resolved since baseline: {sum(comparison.fixed.values())} finding(s)",
            "",
            "Regenerate the baseline to burn these down:",
            "",
            "```console",
            "python3 ci/static_analysis.py record --log <log> --baseline "
            f"{baseline.path.as_posix()}",
            "```",
            "",
        ]

    if diff_base:
        lines.append(f"- Change filter: findings on lines changed vs `{diff_base}`")
        lines.append("")

    if failures:
        lines += ["### Gate failures", ""]
        lines += [f"- {failure}" for failure in failures]
        if not gated:
            lines.append("- (advisory run: exit status forced to 0)")
        lines.append("")
    else:
        lines += ["**Static analysis gate passed.**", ""]

    return "\n".join(lines), failures


def github_annotations(tool: str, comparison: Comparison) -> List[str]:
    """Workflow-command annotations for the findings that fail the gate."""
    annotations: List[str] = []
    for finding in comparison.new_high:
        annotations.append(_annotation("error", tool, finding, "new high-severity"))
    changed_new = comparison.changed_new_keys
    for finding in comparison.changed_high:
        if finding.key not in changed_new:
            annotations.append(
                _annotation(
                    "error", tool, finding, "high-severity finding on changed line"
                )
            )
    return annotations[:50]


def _annotation(level: str, tool: str, finding: Finding, note: str) -> str:
    message = (
        f"{tool}: {note}: {finding.severity}: {finding.message} [{finding.check}]"
    )
    message = (
        message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    )
    return f"::{level} file={finding.file},line={finding.line}::{message}"


def build_tool_version(binary: str) -> str:
    proc = subprocess.run(
        [binary, "--version"], capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"failed to query {binary} version: {proc.stderr.strip()}"
        )
    output = (proc.stdout or proc.stderr).strip().splitlines()
    return output[0].strip() if output else ""


def write_log(path: Path, tool: str, version: str, configuration: str, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    header = "\n".join(
        [
            "# " + LOG_HEADER,
            f"# tool: {tool}",
            f"# tool-version: {version}",
            f"# configuration: {configuration}",
        ]
    )
    path.write_text(header + "\n" + body, encoding="utf-8")


def cmd_run_cppcheck(args: argparse.Namespace) -> int:
    binary = args.cppcheck
    version = build_tool_version(binary)
    command = [binary, *CPPCHECK_ARGS]
    if args.jobs:
        command[1:1] = ["-j", str(args.jobs)]
    proc = subprocess.run(
        command,
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
    )
    body = proc.stdout + proc.stderr
    if proc.returncode != 0:
        body += f"\ncppcheck: error: exited with status {proc.returncode}\n"
    write_log(Path(args.output), "cppcheck", version, CPPCHECK_CONFIGURATION, body)
    print(
        f"cppcheck {version}: wrote {len(body.splitlines())} log line(s) to {args.output}"
    )
    return 0 if proc.returncode == 0 else 1


def select_clang_tidy_files(build_dir: Path, repo_root: Path = REPO_ROOT) -> List[str]:
    db_path = build_dir / "compile_commands.json"
    if not db_path.is_file():
        raise FileNotFoundError(
            f"{db_path} not found; configure with -DCMAKE_EXPORT_COMPILE_COMMANDS=ON"
        )
    entries = json.loads(db_path.read_text(encoding="utf-8"))
    files = set()
    for entry in entries:
        file_path = Path(entry["file"])
        if not file_path.is_absolute():
            directory = Path(entry.get("directory", str(build_dir)))
            file_path = (directory / file_path).resolve()
        else:
            file_path = file_path.resolve()
        try:
            relative = file_path.relative_to(repo_root.resolve())
        except ValueError:
            continue
        relative_posix = relative.as_posix()
        if any(
            relative_posix == source_dir
            or relative_posix.startswith(source_dir + "/")
            for source_dir in SOURCE_DIRS
        ):
            files.add(relative_posix)
    return sorted(files)


def cmd_run_clang_tidy(args: argparse.Namespace) -> int:
    binary = args.clang_tidy
    build_dir = Path(args.build_dir).resolve()
    version = build_tool_version(binary)
    files = select_clang_tidy_files(build_dir)
    if not files:
        raise RuntimeError(
            f"no translation units under {', '.join(SOURCE_DIRS)} in {build_dir}"
        )

    def run_one(relative: str) -> Tuple[str, int, str]:
        proc = subprocess.run(
            [binary, "-p", str(build_dir), "--quiet", str(REPO_ROOT / relative)],
            capture_output=True,
            text=True,
            cwd=REPO_ROOT,
        )
        output = (proc.stdout or "") + (proc.stderr or "")
        return relative, proc.returncode, output

    jobs = args.jobs or os.cpu_count() or 1
    results: List[Tuple[str, int, str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as executor:
        futures = [executor.submit(run_one, relative) for relative in files]
        for index, future in enumerate(futures, 1):
            relative, status, output = future.result()
            results.append((relative, status, output))
            if args.progress:
                print(
                    f"[{index}/{len(files)}] {relative} (exit {status})",
                    file=sys.stderr,
                    flush=True,
                )

    chunks: List[str] = []
    for relative, status, output in results:
        if output:
            chunks.append(output.rstrip("\n"))
        if status != 0:
            chunks.append(
                f"Error while processing {relative}.\n"
                f"# clang-tidy exited with status {status}"
            )
    write_log(
        Path(args.output),
        "clang-tidy",
        version,
        args.configuration,
        "\n".join(chunks) + ("\n" if chunks else ""),
    )
    print(
        f"clang-tidy {version}: analysed {len(files)} translation units, "
        f"log written to {args.output}"
    )
    return 0


def resolve_log_metadata(
    metadata: Dict[str, str],
    tool: Optional[str],
    tool_version: Optional[str],
    configuration: Optional[str],
) -> Tuple[str, str, str]:
    resolved_tool = tool or metadata.get("tool", "")
    resolved_version = tool_version or metadata.get("tool-version", "")
    resolved_config = configuration or metadata.get("configuration", "")
    if resolved_tool not in ("cppcheck", "clang-tidy"):
        raise ValueError(
            "cannot determine tool: use run-cppcheck / run-clang-tidy or pass --tool"
        )
    if not resolved_config:
        raise ValueError(
            "cannot determine configuration: use run-cppcheck / run-clang-tidy or pass --configuration"
        )
    return resolved_tool, resolved_version, resolved_config


def cmd_record(args: argparse.Namespace) -> int:
    log_path = Path(args.log)
    if not log_path.is_file():
        raise FileNotFoundError(f"{log_path} not found")
    metadata, _ = read_log_file(log_path)
    tool, version, configuration = resolve_log_metadata(
        metadata, args.tool, args.tool_version, args.configuration
    )
    log = parse_log(log_path, tool)
    if log.errors:
        print(
            f"refusing to record a baseline from a log with {len(log.errors)} "
            "analyzer error(s):",
            file=sys.stderr,
        )
        for error in log.errors[:20]:
            print(f"  {error}", file=sys.stderr)
        return 1
    baseline_path = Path(args.baseline)
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(
        format_baseline(tool, version, configuration, log.findings),
        encoding="utf-8",
    )
    high = sum(1 for f in log.findings if is_high_severity(tool, f))
    print(
        f"recorded {len(log.findings)} finding(s) ({high} high-severity) for "
        f"{tool} ({configuration}) in {baseline_path}"
    )
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    log_path = Path(args.log)
    if not log_path.is_file():
        raise FileNotFoundError(f"{log_path} not found")
    metadata, _ = read_log_file(log_path)
    tool, version, configuration = resolve_log_metadata(
        metadata, args.tool, args.tool_version, args.configuration
    )
    log = parse_log(log_path, tool)
    log.metadata["tool-version"] = version
    baseline = load_baseline(Path(args.baseline))

    config_problem: Optional[str] = None
    recorded_config = baseline.metadata.get("configuration", "")
    if recorded_config != configuration:
        config_problem = (
            f"Log configuration `{configuration}` does not match the baseline's "
            f"`{recorded_config}`; use the baseline for this configuration."
        )
    else:
        expected_fp = config_fingerprint(tool)
        recorded_fp = baseline.metadata.get("config-sha256", "")
        if recorded_fp != expected_fp:
            config_problem = (
                "The analyzer configuration changed since the baseline was recorded "
                f"(baseline sha256 `{recorded_fp}`, current `{expected_fp}`). "
                "Regenerate the baseline in the same change."
            )

    version_mismatch: Optional[str] = None
    recorded_version = baseline.metadata.get("tool-version", "")
    if recorded_version and version:
        if version_family(recorded_version) != version_family(version):
            version_mismatch = (
                f"Baseline recorded with `{recorded_version}` but the log was "
                f"produced with `{version}`; regenerate the baseline with "
                "the current tool version."
            )

    changed_ranges = None
    diff_base = args.diff_base or None
    diff_error: Optional[str] = None
    if diff_base:
        try:
            changed_ranges = changed_lines_from_git(diff_base)
        except RuntimeError as error:
            diff_error = str(error)

    comparison = compare(tool, log.findings, baseline, changed_ranges)

    report, failures = render_report(
        tool,
        baseline,
        log,
        comparison,
        version_mismatch,
        config_problem,
        diff_base,
        diff_error,
        gated=not args.advisory,
    )

    if os.environ.get("GITHUB_ACTIONS") == "true":
        for line in github_annotations(tool, comparison):
            print(line)
        if log.errors:
            print(f"::error::{tool}: {len(log.errors)} analyzer error(s)")
        if diff_error:
            print(f"::error::{tool}: change filter failed: {diff_error}")

    print(report)
    if args.summary:
        Path(args.summary).parent.mkdir(parents=True, exist_ok=True)
        with open(args.summary, "a", encoding="utf-8") as handle:
            handle.write(report + "\n")

    if failures and not args.advisory:
        print(
            f"static-analysis gate failed for {tool}: " + "; ".join(failures),
            file=sys.stderr,
        )
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_cppcheck = subparsers.add_parser(
        "run-cppcheck", help="run cppcheck with the canonical configuration"
    )
    run_cppcheck.add_argument("--output", required=True, help="log file to write")
    run_cppcheck.add_argument("--cppcheck", default="cppcheck", help="cppcheck binary")
    run_cppcheck.add_argument(
        "--jobs",
        type=int,
        default=0,
        help="parallel cppcheck jobs (performance only; does not change results)",
    )
    run_cppcheck.set_defaults(func=cmd_run_cppcheck)

    run_clang_tidy = subparsers.add_parser(
        "run-clang-tidy",
        help="run clang-tidy over production TUs in a compile database",
    )
    run_clang_tidy.add_argument(
        "--build-dir",
        required=True,
        help="build directory containing compile_commands.json",
    )
    run_clang_tidy.add_argument(
        "--configuration",
        required=True,
        help="configuration label, e.g. backend=botan",
    )
    run_clang_tidy.add_argument("--output", required=True, help="log file to write")
    run_clang_tidy.add_argument(
        "--clang-tidy", default="clang-tidy", help="clang-tidy binary"
    )
    run_clang_tidy.add_argument("--jobs", type=int, default=0, help="parallel jobs")
    run_clang_tidy.add_argument(
        "--progress", action="store_true", help="print per-file progress to stderr"
    )
    run_clang_tidy.set_defaults(func=cmd_run_clang_tidy)

    record = subparsers.add_parser(
        "record", help="write a baseline from an analyzer log"
    )
    record.add_argument("--log", required=True, help="analyzer log")
    record.add_argument("--baseline", required=True, help="baseline file to write")
    record.add_argument("--tool", choices=("cppcheck", "clang-tidy"))
    record.add_argument("--tool-version")
    record.add_argument("--configuration")
    record.set_defaults(func=cmd_record)

    check = subparsers.add_parser(
        "check", help="compare a log against a baseline and gate new findings"
    )
    check.add_argument("--log", required=True, help="analyzer log")
    check.add_argument("--baseline", required=True, help="recorded baseline")
    check.add_argument("--tool", choices=("cppcheck", "clang-tidy"))
    check.add_argument("--tool-version")
    check.add_argument("--configuration")
    check.add_argument(
        "--diff-base",
        default="",
        help="git ref to diff against for the changed-line filter",
    )
    check.add_argument(
        "--summary",
        default="",
        help="file to append the markdown report to (e.g. GITHUB_STEP_SUMMARY)",
    )
    check.add_argument(
        "--advisory",
        action="store_true",
        help="report findings but exit 0",
    )
    check.set_defaults(func=cmd_check)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (FileNotFoundError, RuntimeError, ValueError) as error:
        print(f"static_analysis: error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

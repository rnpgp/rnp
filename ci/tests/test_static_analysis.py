#!/usr/bin/env python3
"""Unit tests for ci/static_analysis.py.

Run with: python3 -m unittest ci/tests/test_static_analysis.py
"""

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import static_analysis as sa


def make_finding(
    file="src/lib/foo.cpp",
    line=10,
    column=1,
    severity="warning",
    check="bugprone-infinite-loop",
    message="example message",
):
    return sa.Finding(file, line, column, severity, check, message)


class ParsingTest(unittest.TestCase):
    def test_parse_cppcheck(self):
        text = (
            "src/lib/foo.cpp:42: warning: Uninitialized variable: x [uninitvar]\n"
            "src/lib/foo.cpp:50: performance: Function parameter 'a' should be passed "
            "by const reference. [constParameter]\n"
            "src/lib/foo.cpp:60: portability: %s [invalidPrintfArgType_s]\n"
            "cppcheck: error: something went wrong\n"
            "some unrelated noise\n"
        )
        findings, errors = sa.parse_cppcheck(text)
        self.assertEqual(
            [f.check for f in findings],
            ["uninitvar", "constParameter", "invalidPrintfArgType_s"],
        )
        self.assertEqual(findings[0].severity, "warning")
        self.assertEqual(findings[0].line, 42)
        self.assertEqual(findings[0].column, 0)
        self.assertEqual(errors, ["cppcheck: error: something went wrong"])

    def test_parse_clang_tidy(self):
        root = str(sa.REPO_ROOT)
        text = (
            f"{root}/src/lib/foo.cpp:12:9: warning: use nullptr [modernize-use-nullptr]\n"
            "   12 |     int *p = NULL;\n"
            "      |               ^~~~\n"
            "      |               nullptr\n"
            f"{root}/src/lib/foo.cpp:20:1: note: expanded here\n"
            f"{root}/include/rnp/rnp.h:30:5: warning: bad compare "
            "[bugprone-suspicious-string-compare]\n"
            f"{root}/src/lib/foo.cpp:40:3: error: no such file "
            "[clang-diagnostic-error]\n"
            f"Error while processing {root}/src/lib/foo.cpp.\n"
            f"[1/3][1.2s] /usr/bin/clang-tidy -p=build {root}/src/lib/foo.cpp\n"
        )
        findings, errors = sa.parse_clang_tidy(text)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].check, "modernize-use-nullptr")
        self.assertEqual(findings[0].column, 9)
        self.assertEqual(findings[1].file, "include/rnp/rnp.h")
        self.assertEqual(len(errors), 2)
        self.assertIn("no such file", errors[0])
        self.assertIn("Error while processing", errors[1])


class NormalizationTest(unittest.TestCase):
    def test_normalize_path(self):
        root = Path("/repo")
        self.assertEqual(
            sa.normalize_path("/repo/src/lib/foo.cpp", root), "src/lib/foo.cpp"
        )
        self.assertEqual(sa.normalize_path("./src/lib/foo.cpp", root), "src/lib/foo.cpp")
        self.assertEqual(sa.normalize_path("src\\lib\\foo.cpp", root), "src/lib/foo.cpp")
        self.assertEqual(sa.normalize_path("/usr/include/stdio.h", root), "/usr/include/stdio.h")

    def test_version_family(self):
        self.assertEqual(sa.version_family("Cppcheck 2.23.0"), "2.23")
        self.assertEqual(sa.version_family("Debian clang-tidy-22 version 22.1.8"), "22.1")
        self.assertEqual(sa.version_family("22.1.1"), "22.1")
        self.assertEqual(sa.version_family("unknown"), "unknown")


class PolicyTest(unittest.TestCase):
    def test_cppcheck_high_severity(self):
        self.assertTrue(
            sa.is_high_severity("cppcheck", make_finding(severity="error", check="nullPointer"))
        )
        self.assertTrue(
            sa.is_high_severity("cppcheck", make_finding(severity="warning", check="uninitvar"))
        )
        self.assertFalse(
            sa.is_high_severity(
                "cppcheck", make_finding(severity="performance", check="constParameter")
            )
        )
        self.assertFalse(
            sa.is_high_severity(
                "cppcheck", make_finding(severity="portability", check="invalidPrintfArgType_s")
            )
        )

    def test_clang_tidy_high_severity(self):
        for check in (
            "bugprone-suspicious-string-compare",
            "cert-err34-c",
            "cppcoreguidelines-slicing",
            "cppcoreguidelines-pro-type-static-cast-downcast",
            "misc-assert-conflict",
            "misc-uniqueptr-reset-release",
        ):
            self.assertTrue(
                sa.is_high_severity("clang-tidy", make_finding(check=check)),
                check,
            )
        for check in (
            "modernize-use-nullptr",
            "readability-qualified-auto",
            "performance-inefficient-string-concatenation",
            "cppcoreguidelines-pro-type-cstyle-cast",
        ):
            self.assertFalse(
                sa.is_high_severity("clang-tidy", make_finding(check=check)),
                check,
            )


class BaselineTest(unittest.TestCase):
    def test_format_and_load_roundtrip_preserves_duplicates(self):
        findings = [
            make_finding(line=10),
            make_finding(line=20),
            make_finding(check="modernize-use-nullptr", message="use nullptr"),
        ]
        text = sa.format_baseline("clang-tidy", "22.1.1", "backend=openssl", findings)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.baseline"
            path.write_text(text)
            baseline = sa.load_baseline(path)
        self.assertEqual(baseline.total, 3)
        self.assertEqual(len(baseline.counts), 2)
        self.assertEqual(baseline.metadata["tool"], "clang-tidy")
        self.assertEqual(baseline.metadata["tool-version"], "22.1.1")
        self.assertEqual(baseline.metadata["configuration"], "backend=openssl")
        self.assertEqual(
            baseline.metadata["config-sha256"], sa.config_fingerprint("clang-tidy")
        )

    def test_load_baseline_rejects_bad_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.baseline"
            path.write_text("# static-analysis-baseline v1\nnot a valid line\n")
            with self.assertRaises(ValueError):
                sa.load_baseline(path)
            path.write_text("src/foo.cpp|warning|x|msg\n")
            with self.assertRaises(ValueError):
                sa.load_baseline(path)


class CompareTest(unittest.TestCase):
    def setUp(self):
        self.baseline = sa.Baseline(
            metadata={},
            counts={
                ("src/lib/foo.cpp", "warning", "uninitvar", "old message"): 1,
                ("src/lib/foo.cpp", "warning", "modernize-use-nullptr", "use nullptr"): 2,
            },
            path=Path("baseline"),
        )

    def test_new_high_and_advisory_findings(self):
        findings = [
            make_finding(line=5, severity="warning", check="uninitvar", message="old message"),
            make_finding(line=8, severity="warning", check="uninitvar", message="old message"),
            make_finding(
                line=30, severity="performance", check="constParameter", message="advisory new"
            ),
        ]
        comparison = sa.compare("cppcheck", findings, self.baseline, None)
        self.assertEqual(len(comparison.new_high), 1)
        self.assertEqual(comparison.new_high[0].line, 8)
        self.assertEqual(len(comparison.new_advisory), 1)
        self.assertEqual(comparison.new_advisory[0].line, 30)
        self.assertEqual(sum(comparison.fixed.values()), 2)
        self.assertEqual(comparison.remaining_high_by_check["uninitvar"], 1)

    def test_changed_lines_classification(self):
        findings = [
            make_finding(file="src/lib/foo.cpp", line=15, severity="warning", check="uninitvar", message="old message"),
        ]
        ranges = {"src/lib/foo.cpp": [(10, 16)]}
        comparison = sa.compare("cppcheck", findings, self.baseline, ranges)
        self.assertEqual(comparison.new, [])
        self.assertEqual(len(comparison.changed_high), 1)

    def test_new_instances_prefer_changed_lines(self):
        findings = [
            make_finding(file="src/lib/foo.cpp", line=5, severity="warning", check="uninitvar", message="old message"),
            make_finding(file="src/lib/foo.cpp", line=50, severity="warning", check="uninitvar", message="old message"),
        ]
        ranges = {"src/lib/foo.cpp": [(45, 55)]}
        comparison = sa.compare("cppcheck", findings, self.baseline, ranges)
        self.assertEqual([f.line for f in comparison.new_high], [50])


class DiffTest(unittest.TestCase):
    def test_parse_diff_ranges(self):
        diff = (
            "diff --git a/src/lib/foo.cpp b/src/lib/foo.cpp\n"
            "--- a/src/lib/foo.cpp\n"
            "+++ b/src/lib/foo.cpp\n"
            "@@ -10,2 +10,3 @@\n"
            "@@ -30 +32 @@\n"
            "@@ -40,2 +40,0 @@\n"
            "diff --git a/include/rnp/rnp.h b/include/rnp/rnp.h\n"
            "--- a/include/rnp/rnp.h\n"
            "+++ b/include/rnp/rnp.h\n"
            "@@ -0,0 +1,2 @@\n"
        )
        ranges = sa.parse_diff_ranges(diff)
        self.assertEqual(ranges["src/lib/foo.cpp"], [(10, 12), (32, 32)])
        self.assertEqual(ranges["include/rnp/rnp.h"], [(1, 2)])
        self.assertTrue(
            sa.in_changed_lines(make_finding(file="src/lib/foo.cpp", line=12), ranges)
        )
        self.assertFalse(
            sa.in_changed_lines(make_finding(file="src/lib/foo.cpp", line=33), ranges)
        )


class CheckCommandTest(unittest.TestCase):
    def _write(self, directory, name, text):
        path = Path(directory) / name
        path.write_text(text)
        return path

    def test_check_passes_against_matching_baseline(self):
        log_text = (
            "# static-analysis-log v1\n"
            "# tool: cppcheck\n"
            "# tool-version: 2.23.0\n"
            "# configuration: " + sa.CPPCHECK_CONFIGURATION + "\n"
            "src/lib/foo.cpp:10: warning: old message [uninitvar]\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            log = self._write(tmp, "cppcheck.log", log_text)
            baseline = self._write(
                tmp,
                "cppcheck.baseline",
                sa.format_baseline(
                    "cppcheck",
                    "2.23.0",
                    sa.CPPCHECK_CONFIGURATION,
                    [make_finding(line=10, severity="warning", check="uninitvar", message="old message")],
                ),
            )
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = sa.main(["check", "--log", str(log), "--baseline", str(baseline)])
            self.assertEqual(code, 0)
            self.assertIn("Static analysis gate passed", out.getvalue())

    def test_check_fails_on_new_high_severity_finding(self):
        log_text = (
            "# static-analysis-log v1\n"
            "# tool: cppcheck\n"
            "# tool-version: 2.23.0\n"
            "# configuration: " + sa.CPPCHECK_CONFIGURATION + "\n"
            "src/lib/foo.cpp:10: warning: old message [uninitvar]\n"
            "src/lib/foo.cpp:20: error: Null pointer dereference: p [nullPointer]\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            log = self._write(tmp, "cppcheck.log", log_text)
            baseline = self._write(
                tmp,
                "cppcheck.baseline",
                sa.format_baseline(
                    "cppcheck",
                    "2.23.0",
                    sa.CPPCHECK_CONFIGURATION,
                    [make_finding(line=10, severity="warning", check="uninitvar", message="old message")],
                ),
            )
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = sa.main(["check", "--log", str(log), "--baseline", str(baseline)])
            self.assertEqual(code, 1)
            self.assertIn("Null pointer dereference", out.getvalue())
            self.assertIn("New high-severity findings (1)", out.getvalue())

    def test_check_rejects_version_family_mismatch(self):
        log_text = (
            "# static-analysis-log v1\n"
            "# tool: cppcheck\n"
            "# tool-version: 2.24.0\n"
            "# configuration: " + sa.CPPCHECK_CONFIGURATION + "\n"
            "src/lib/foo.cpp:10: warning: old message [uninitvar]\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            log = self._write(tmp, "cppcheck.log", log_text)
            baseline = self._write(
                tmp,
                "cppcheck.baseline",
                sa.format_baseline(
                    "cppcheck",
                    "2.23.0",
                    sa.CPPCHECK_CONFIGURATION,
                    [make_finding(line=10, severity="warning", check="uninitvar", message="old message")],
                ),
            )
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = sa.main(["check", "--log", str(log), "--baseline", str(baseline)])
            self.assertEqual(code, 1)
            self.assertIn("Tool version mismatch", out.getvalue())

    def test_record_refuses_log_with_analyzer_errors(self):
        log_text = (
            "# static-analysis-log v1\n"
            "# tool: clang-tidy\n"
            "# tool-version: 22.1.1\n"
            "# configuration: backend=openssl\n"
            "src/lib/foo.cpp:1:1: error: broken [clang-diagnostic-error]\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            log = self._write(tmp, "clang-tidy.log", log_text)
            baseline = Path(tmp) / "clang-tidy.baseline"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                code = sa.main(
                    [
                        "record",
                        "--log",
                        str(log),
                        "--baseline",
                        str(baseline),
                    ]
                )
            self.assertEqual(code, 1)
            self.assertFalse(baseline.exists())


class SelectFilesTest(unittest.TestCase):
    def test_select_clang_tidy_files_filters_production_sources(self):
        import json

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build = root / "build"
            build.mkdir()
            entries = [
                {"file": str(root / "src/lib/a.cpp"), "directory": str(build)},
                {"file": str(root / "src/tests/t.cpp"), "directory": str(build)},
                {"file": str(root / "src/libsexpp/sexpp.cpp"), "directory": str(build)},
                {"file": "src/common/b.cpp", "directory": str(root)},
                {"file": "/outside/c.cpp", "directory": str(build)},
            ]
            (build / "compile_commands.json").write_text(json.dumps(entries))
            selected = sa.select_clang_tidy_files(build, repo_root=root)
            self.assertEqual(selected, ["src/common/b.cpp", "src/lib/a.cpp"])


if __name__ == "__main__":
    unittest.main()

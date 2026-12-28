#!/usr/bin/env python3
"""Tests of tests/go_parity.py, the script that writes the Go port's parity table.  Runs no scanner and no server.

  python3 tests/test_go_parity.py -v
"""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("go_parity", HERE / "go_parity.py")
go_parity = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(go_parity)


class ShellCases(unittest.TestCase):
    """The cases of a shell test file, as run_shell finds them."""

    def run_script(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "t.sh"
            path.write_text(body)
            env = dict(os.environ, GOPARITY_BASH=shutil.which("bash"))
            return go_parity.run_shell(path, env, 60, None).cases

    def test_finished_script(self):
        cases = self.run_script('set -u\nfailures=0\nNAME=one\ntrue\nNAME=two\necho "FAILED two"; failures=1\n'
                                'exit $((failures != 0))\n')
        self.assertEqual(cases["one"][0], go_parity.PASS)
        self.assertEqual(cases["two"][0], go_parity.FAIL)
        self.assertNotIn("the script stopped during this case", str(cases))

    def test_script_without_exit(self):
        cases = self.run_script("NAME=one\ntrue\nNAME=two\ntrue\n")
        self.assertEqual([s for s, _ in cases.values()], [go_parity.PASS, go_parity.PASS])

    def test_script_stopped_in_a_case(self):
        # set -u stops the script in the middle of "two", with no FAILED line for it.
        cases = self.run_script('set -u\nNAME=one\ntrue\nNAME=two\necho "$undefined"\nNAME=three\nexit 0\n')
        self.assertEqual(cases["one"][0], go_parity.PASS)
        self.assertEqual(cases["two"], (go_parity.FAIL, "the script stopped during this case"))
        self.assertNotIn("three", cases)
        self.assertTrue(any(n.startswith("(exit status") for n in cases))

    def test_script_stopped_after_failures(self):
        # Earlier failures don't hide that the script stopped.
        cases = self.run_script('set -u\nNAME=one\necho "FAILED one"\nNAME=two\nexit 1\nNAME=three\nexit 0\n')
        self.assertEqual(cases["one"][0], go_parity.FAIL)
        self.assertEqual(cases["two"], (go_parity.FAIL, "the script stopped during this case"))


class Versions(unittest.TestCase):
    def fake_binary(self, tmp, version):
        path = Path(tmp) / "sslscan"
        path.write_text(f"#!/bin/sh\necho '{version}'\n")
        path.chmod(0o755)
        return path

    def test_static_build(self):
        describe = go_parity.git("describe", "--tags", "--always", "--dirty=-wip")
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(go_parity.expected_c_version(self.fake_binary(tmp, describe + "-static")), describe + "-static")
            self.assertEqual(go_parity.expected_c_version(self.fake_binary(tmp, describe)), describe)
            # A build of another commit must still fail the version check.
            self.assertEqual(go_parity.expected_c_version(self.fake_binary(tmp, "1.0.0-static")), describe)
        self.assertEqual(go_parity.expected_c_version(None), describe)


class Options(unittest.TestCase):
    def test_every_option(self):
        options, go, problems = go_parity.option_list()
        self.assertEqual(problems, [])
        self.assertIn("--ipv4, -4", options)
        self.assertEqual(options["--ipv4, -4"], ["--ipv4", "-4"])
        self.assertIn("--json", options)
        self.assertIn("--json=<file>", options)
        self.assertIn("--no-color", options)  # Parsed by sslscan.c, not in its --help.
        help_entries = [line for line in go_parity.HELP.read_text().splitlines() if line.startswith("  -")]
        self.assertGreaterEqual(len(options), len(help_entries))
        self.assertEqual(go_parity.option_state(["--version"], go), "ported")
        self.assertEqual(go_parity.option_state(["--pqc"], go), "parsed only")
        self.assertEqual(go_parity.option_state(["--no-such-option"], go), "not yet ported")

    def test_uses_option(self):
        self.assertTrue(go_parity.uses_option('["--json", host]', "--json"))
        self.assertFalse(go_parity.uses_option('"--json=out.json"', "--json"))
        self.assertTrue(go_parity.uses_option('"--json=out.json"', "--json="))
        self.assertFalse(go_parity.uses_option('"--show-certificates"', "--show-certificate"))
        self.assertFalse(go_parity.uses_option("P-384 sha-4", "-4"))
        self.assertTrue(go_parity.uses_option('"$SSLSCAN" -4 host', "-4"))

    def test_table_has_options(self):
        files = ["tests/test_json_scan.py", "tests/test_pqc_scan.sh"]
        lines = go_parity.options_table(files, {})
        self.assertTrue(any(line.startswith("| `--pqc` | parsed only | ") and "test_json_scan.py" in line for line in lines))
        self.assertTrue(any(line.startswith("| `--version` | ported | ") for line in lines))
        self.assertIn("| `--ipv4, -4` | parsed only | none |", lines)  # Not the -4 of openssl s_server.
        self.assertTrue(any(line.startswith("| `--no-color` (not in --help) | ported | ") for line in lines))


class LocalPaths(unittest.TestCase):
    """The table must not show where the person who made it keeps files (their home, a temporary directory)."""

    def test_shown_path(self):
        self.assertEqual(go_parity.shown_path("/opt/local/bin/openssl"), "/opt/local/bin/openssl")
        self.assertEqual(go_parity.shown_path("/usr/sbin/sshd"), "/usr/sbin/sshd")
        self.assertEqual(go_parity.shown_path("/private/tmp/someone-501/s/1/venv/bin/python3"), "…/python3")
        self.assertEqual(go_parity.shown_path("/Users/someone/venv/bin/python3"), "…/python3")
        self.assertEqual(go_parity.shown_path("/home/runner/work/_temp/venv/bin/python3"), "…/python3")
        self.assertEqual(go_parity.shown_path("not found"), "not found")

    def test_environment(self):
        text = "\n".join(f"{what}: {value}" for what, value in go_parity.environment())
        self.assertNotIn(str(Path.home()), text)
        self.assertNotIn(tempfile.gettempdir(), text)
        if not sys.executable.startswith(go_parity.SYSTEM_PREFIXES):
            self.assertNotIn(sys.executable, text)

    def test_scrub(self):
        text = go_parity.scrub("a /private/tmp/x-501/s/1/venv b /Users/someone/src c /var/folders/ab/T/x d /tmp/y "
                               f"{go_parity.ROOT}/tests")
        for private in ("/private", "/tmp/", "/Users/", "someone", "x-501", "/var/folders", str(go_parity.ROOT)):
            self.assertNotIn(private, text)
        self.assertIn("./tests", text)

    def test_windows_paths(self):
        text = go_parity.scrub(r"a C:\Users\someone\AppData\Local\Temp\go-parity-1 b d:/users/someone/src "
                               r"c C:\Documents and Settings\someone\x")
        self.assertNotIn("someone", text)
        self.assertEqual(go_parity.shown_path(r"C:\Users\someone\venv\Scripts\python.exe"), "…/python.exe")
        self.assertEqual(go_parity.shown_path("C:/Users/someone/venv/Scripts/python.exe"), "…/python.exe")

    def test_this_systems_places(self):
        home, tmp = str(Path.home()), tempfile.gettempdir()
        text = go_parity.scrub(f"a {home}/x b {tmp}/y c {home.replace(chr(92), '/')}/z")
        self.assertNotIn(home, text)
        self.assertNotIn(tmp, text)

    def test_logs_are_scrubbed(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "parity.log"
            go_parity.execute([sys.executable, "-c", f"print({str(Path.home())!r}, {d!r})"], dict(os.environ), 60, log)
            text = log.read_text(encoding="utf-8")
        self.assertNotIn(str(Path.home()), text)
        self.assertNotIn(d, text)
        if not sys.executable.startswith(go_parity.SYSTEM_PREFIXES):
            self.assertNotIn(sys.executable, text)

    def test_openssl_configuration_recorded(self):
        self.assertIn("Its configuration", dict(go_parity.environment()))

    def test_committed_table(self):
        table = (go_parity.ROOT / "docs" / "go-parity.md").read_text(encoding="utf-8")
        for private in ("claude", "/private/", "/tmp/", "/Users/", "/home/", "/var/folders/"):
            self.assertFalse(private in (table.lower() if private == "claude" else table), f"{private} in the table")


class SmokeReleaseGo(unittest.TestCase):
    """tests/smoke_release_go.py, which go_parity.py runs for the Go binary."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location("smoke_release_go", HERE / "smoke_release_go.py")
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def test_toolchain(self):
        self.assertEqual(self.module.toolchain("module x\n\ngo 1.27\n\ntoolchain go1.27.5\n"), (1, 27, 5))
        self.assertEqual(self.module.toolchain("module x\n\ngo 1.27\n"), (1, 27))
        self.assertGreaterEqual(self.module.toolchain(), (1, 27))

    def test_no_release_in_go_mod(self):
        # A failed check, not an AttributeError traceback.
        with self.assertRaises(SystemExit) as raised, contextlib.redirect_stdout(io.StringIO()) as out:
            self.module.toolchain("module x\n")
        self.assertIn("FAILED  go.mod names a Go release", out.getvalue())
        self.assertIn("no toolchain or go line", str(raised.exception.code))


if __name__ == "__main__":
    unittest.main()

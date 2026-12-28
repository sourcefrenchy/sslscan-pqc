#!/usr/bin/env python3
"""Runs the black-box tests against the C scanner and the Go port, and writes the parity table (docs/go-parity.md).

  python3 tests/go_parity.py --c ./sslscan --go ./sslscan-go [--out docs/go-parity.md] [--gate M2]

The C binary is the release build (make static).  It must print git describe's version, with the -static that make
static adds if it has one; --c-version gives another.

Each test file runs once per binary, with SSLSCAN set to it (tests/smoke_release.py gets the binary as its argument;
for the Go binary, tests/smoke_release_go.py runs instead: the same checks, but the second line of --version must name
the Go release, not OpenSSL, and both are the row "built with <library>").
The tests are never changed: the shell script's cases are the values its NAME takes while it runs, recorded by a DEBUG
trap set before the script is sourced, and a case fails if the script prints "FAILED <name>"; the Python tests are
loaded with unittest and each test method is a case.  A skipped case, or one that did not run, counts as failing.

Cases that never run the binary under test (NOT_TESTING_GO) are shown as "C only" for Go and count as failing.
The shell tests need bash 4.4 or later (--bash); an older one is refused unless --allow-old-bash is given.
bash, openssl ($OPENSSL) and the servers the tests start are taken from PATH, and the table records which ones ran.
On a Mac, use MacPorts' tools, never Homebrew's:

  PATH=/opt/local/bin:$PATH OPENSSL=/opt/local/bin/openssl python3 tests/go_parity.py ...

The table also lists every option of the C scanner (its --help, internal/options/testdata/help.txt, and the options
that sslscan.c parses without listing them), with its state in the Go port and the test cases that use it.
Python's cryptography must be installed from tests/requirements-parity.txt.  The table names the tools it used, but
shows paths in a home or temporary directory only by their file name.

Only local servers are used, as the tests themselves do.  The exit code is 0 however many cases fail, unless --gate is
given: then it is 1 if any case that tests/go_parity_gates.json lists for that milestone fails for the Go binary ("*"
in a milestone's list stands for every case).
"""
import argparse
import datetime
import importlib.util
import json
import os
import platform
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent.parent
GATES = ROOT / "tests" / "go_parity_gates.json"
HELP = ROOT / "internal" / "options" / "testdata" / "help.txt"  # The C scanner's --help, which the Go port prints too.
GO_OPTIONS = ROOT / "internal" / "options" / "options.go"
# Options whose effect the Go port has, not only parses; move an option here when its behaviour is ported.
PORTED = {"--help", "-h", "--version", "--no-colour", "--no-color"}
DEFAULT_FILES = ["tests/test_pqc_scan.sh", "tests/test_json_scan.py", "tests/test_fleet.py", "tests/test_parallel.py",
                 "tests/test_fixes_config.py", "tests/smoke_release.py"]
PASS, FAIL, SKIP, NOT_RUN = "pass", "FAIL", "skipped", "not run"
C_ONLY = "C only"  # The case never runs the binary under test, so it can't show that the Go port works.
# Cases that pass without running $SSLSCAN; for Go they count as failing until a Go equivalent exists.
NOT_TESTING_GO = {
    "tests/test_fleet.py": {"FleetTest.test_server_that_never_finishes": "runs tests/sslscan_short, a C build with short deadlines"},
    "tests/smoke_release.py": {"openssl req": "only runs the openssl tool, to make the test certificates"},
}
# smoke_release.py checks "built with OpenSSL <pinned>", smoke_release_go.py "built with Go go<toolchain> or later".
LIBRARY_ROW, LIBRARY_CHECK = "built with <library>", re.compile(r"^built with (OpenSSL \S+|Go go\S+ or later)$")
NOTES_BEGIN, NOTES_END = "<!-- notes: kept when the table is generated again -->", "<!-- end of notes -->"
DEFAULT_NOTES = """## Accepted differences

None yet.  Each one the lead accepts is listed here with its reason.

## Dependencies outside the allowed list

None.
"""


class Run:
    """The cases of one test file for one binary, in the order they ran."""

    def __init__(self):
        self.cases = {}  # name -> (status, detail)

    def add(self, name, status, detail=""):
        old = self.cases.get(name)
        # A name that occurs more than once (a loop, say) fails if any of its runs fails.
        if old is None or old[0] == PASS:
            self.cases[name] = (status, detail)


def run_shell(path, env, timeout, logs):
    """tests/test_pqc_scan.sh: its cases are the names it gives NAME, its failures the lines starting with FAILED."""
    result = Run()
    with tempfile.TemporaryDirectory(prefix="go-parity-") as tmp:
        names = Path(tmp) / "names"
        names.touch()
        ended = Path(tmp) / "ended"
        trap = ('if [ "${NAME-}" != "$__goparity_last" ]; then __goparity_last=${NAME-}; '
                'printf "%s\\n" "$__goparity_last" >> "$GOPARITY_NAMES"; fi')
        # Where the script ended: the line of its exit command, or "end" if it ran to its last line.  Neither is
        # written if it stopped otherwise (set -u, a signal, the timeout).
        record_exit = ('exit() { [ "${BASH_SOURCE[1]-}" = "$__goparity_script" ] && '
                       'printf "%s\\n" "${BASH_LINENO[0]}" > "$GOPARITY_ENDED"; builtin exit "$@"; }')
        command = [env.get("GOPARITY_BASH", "bash"), "-c",
                   f"__goparity_script=$0; {record_exit}; set -T; __goparity_last=; trap '{trap}' DEBUG; . \"$0\"; "
                   'status=$?; trap - DEBUG; echo end > "$GOPARITY_ENDED"; builtin exit $status', str(path)]
        out, status = execute(command, dict(env, GOPARITY_NAMES=str(names), GOPARITY_ENDED=str(ended)), timeout, logs)
        order = [n for n in dict.fromkeys(names.read_text(errors="replace").splitlines()) if n]
        end = ended.read_text().strip() if ended.exists() else ""
    for name in order:
        result.add(name, PASS)
    by_length = sorted(order, key=len, reverse=True)
    failed = False
    for line in out.splitlines():
        if line.startswith("FAILED "):
            failed = True
            rest = line[len("FAILED "):]
            name = next((n for n in by_length if rest == n or rest.startswith(n + ":") or rest.startswith(n + " ")), None)
            result.add(name or rest.split(":")[0].strip(), FAIL, rest)
        elif re.match(r"^\S+: .*\bskipping\b", line) or re.match(r"^note: .*\bnot tested\b", line):
            result.add(line, SKIP)
    # A script that stopped before its last line (its last command is exit) stopped in the case that was running.
    lines = path.read_text(errors="replace").rstrip().splitlines()
    if order and end not in ("end", str(len(lines))):
        result.add(order[-1], FAIL, "the script stopped during this case")
    finish(result, status, failed, timeout)
    return result


def smoke_checks(path):
    """The checks that tests/smoke_release.py makes when it gets only a binary and --openssl, in order.  It stops at
    the first that fails, so the ones after it are listed as not run, and both binaries have the same rows."""
    text = path.read_text(encoding="utf-8")
    group = re.search(r'^GROUP = "([^"]+)"', text, re.M).group(1)
    scan = lambda what: [f"{what}: exit status 0", f"{what}: version in the JSON", f"{what}: {group} proven"]
    parallel = "" if os.name == "nt" else "--parallel=3"
    missing = [] if os.name == "nt" else ["says that SSL_CERT_FILE has no CA certificates"]
    return (["openssl req", "--version is <version>", LIBRARY_ROW, "--help"]
            + scan("system's CA certificates") + ["finds the system's CA certificates", "does not trust an unknown CA"]
            + scan("--targets") + [f"summary of 3 hosts {parallel}", "--html and --baseline"]
            + scan("SSL_CERT_FILE") + ["SSL_CERT_FILE is used, and OPENSSL_CONF is not"]
            + scan("missing SSL_CERT_FILE") + missing + scan("IPv6"))


def run_smoke(path, env, version, timeout, logs, go):
    """tests/smoke_release.py prints "ok" or "FAILED" before each check, and stops at the first that fails.  It is
    given the version the binary must print, not the one it prints, so that the version checks can fail.  For the Go
    binary, tests/smoke_release_go.py runs instead."""
    result = Run()
    openssl = env.get("OPENSSL") or shutil.which("openssl", path=env.get("PATH")) or "openssl"
    script = path.with_name("smoke_release_go.py") if go else path
    command = [sys.executable, str(script), "--openssl", openssl, "--version", version, env["SSLSCAN"]]
    out, status = execute(command, env, timeout, logs)
    seen = Run()
    for line in out.splitlines():
        if m := re.match(r"^(ok|FAILED) +(.*)$", line):
            # The version is in a check's name; the same check must have the same name for both binaries.
            name = LIBRARY_CHECK.sub(LIBRARY_ROW, m.group(2).replace(version, "<version>"))
            seen.add(name, PASS if m.group(1) == "ok" else FAIL)
    for name in smoke_checks(path):
        result.add(name, *seen.cases.get(name, (NOT_RUN, "")))
    for name, (status_, detail) in seen.cases.items():
        result.add(name, status_, detail)
    finish(result, status, any(s == FAIL for s, _ in seen.cases.values()), timeout)
    return result


def run_unittest(path, env, timeout, logs):
    """A Python test file, in a process of its own so that it reads SSLSCAN when it is imported."""
    result = Run()
    with tempfile.TemporaryDirectory(prefix="go-parity-") as tmp:
        report = Path(tmp) / "report.json"
        command = [sys.executable, str(Path(__file__).resolve()), "--unittest", str(path), "--report", str(report)]
        _, status = execute(command, env, timeout, logs)
        cases = json.loads(report.read_text()) if report.exists() else []
    for name, status_, detail in cases:
        result.add(name, status_, detail)
    finish(result, status, any(s != PASS for _, s, _ in cases), timeout)
    return result


def finish(result, status, failed, timeout):
    if status == "timeout":
        result.add(f"(the file did not finish within {timeout} s)", FAIL)
    elif status != 0 and not failed:
        result.add(f"(exit status {status})", FAIL)
    elif not result.cases:
        result.add("(no case ran)", FAIL)


def execute(command, env, timeout, logs):
    """Runs a test file from the top directory, as make check does; returns its standard output and exit status.

    The file runs in a session of its own.  If it takes too long, the whole session is stopped, so that the servers
    it started don't keep their ports and change the results of the files that run after it."""
    proc = subprocess.Popen(command, cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            start_new_session=True)
    try:
        out, _ = proc.communicate(timeout=timeout)
        status = proc.returncode
    except subprocess.TimeoutExpired:
        stop_session(proc)
        out, _ = proc.communicate()
        status = "timeout"
    text = out.decode("utf-8", errors="replace")
    if logs:
        with open(logs, "a", encoding="utf-8") as f:
            # Scrubbed as the table is: the log may be shared too, and must not name the person who made it.
            f.write(scrub(f"$ {' '.join(map(str, command))}\n{text}\n[exit status {status}]\n\n"))
    return text, status


def stop_session(proc):
    """Stops every process of proc's session: SIGTERM, then SIGKILL to what is left after a few seconds."""
    for sig, wait in ((signal.SIGTERM, 5), (signal.SIGKILL, 0)):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            return
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            try:
                os.killpg(proc.pid, 0)
            except (ProcessLookupError, PermissionError):
                return
            proc.poll()  # Reaps the leader, which would otherwise stay as a zombie in the group.
            time.sleep(0.1)


def version_of(binary):
    try:
        done = subprocess.run([str(binary), "--version"], capture_output=True, text=True, timeout=30)
        return (done.stdout.split() or ["unknown"])[0]
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def unittest_main(path, report):
    """Runs one unittest file and writes [name, status, detail] for each of its tests, including those that never ran."""
    sys.dont_write_bytecode = True  # No __pycache__ in tests/.
    sys.path.insert(0, str(Path(path).resolve().parent))
    spec = importlib.util.spec_from_file_location(Path(path).stem, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    cases = {}

    def name(test):
        return test.id().removeprefix(spec.name + ".")

    try:
        spec.loader.exec_module(module)
        suite = unittest.defaultTestLoader.loadTestsFromModule(module)
    except Exception as e:  # noqa: BLE001 - an import error is a result too
        Path(report).write_text(json.dumps([["(import)", FAIL, repr(e)]]))
        return 1

    def walk(s):
        for t in s:
            if isinstance(t, unittest.TestSuite):
                yield from walk(t)
            else:
                yield t

    for test in walk(suite):
        cases[name(test)] = [name(test), NOT_RUN, ""]
    setup_problems = []

    class Result(unittest.TextTestResult):
        def record(self, test, status, detail=""):
            if isinstance(test, unittest.case._SubTest):
                test = test.test_case
            if name(test) in cases:
                if cases[name(test)][1] in (NOT_RUN, PASS):
                    cases[name(test)][1:] = [status, detail]
            else:  # setUpClass or setUpModule
                setup_problems.append((test.id(), status, detail))

        def addSuccess(self, test):
            super().addSuccess(test)
            self.record(test, PASS)

        def addFailure(self, test, err):
            super().addFailure(test, err)
            self.record(test, FAIL, self._exc_info_to_string(err, test)[-2000:])

        def addError(self, test, err):
            super().addError(test, err)
            self.record(test, FAIL, self._exc_info_to_string(err, test)[-2000:])

        def addSkip(self, test, reason):
            super().addSkip(test, reason)
            self.record(test, SKIP, reason)

        def addExpectedFailure(self, test, err):
            super().addExpectedFailure(test, err)
            self.record(test, PASS)

        def addUnexpectedSuccess(self, test):
            super().addUnexpectedSuccess(test)
            self.record(test, FAIL, "unexpected success")

        def addSubTest(self, test, subtest, err):
            super().addSubTest(test, subtest, err)
            if err is not None:
                self.record(subtest, FAIL, self._exc_info_to_string(err, test)[-2000:])

    runner = unittest.TextTestRunner(verbosity=2, resultclass=Result, stream=sys.stdout)
    runner.run(suite)
    for case in cases.values():
        if case[1] == NOT_RUN and setup_problems:
            # The setup of its class or module failed or skipped; the setup's id names the class, if any.
            mine = [p for p in setup_problems if "." + case[0].split(".")[0] + ")" in p[0] or "Module" in p[0]] or setup_problems
            case[1:] = [SKIP if all(p[1] == SKIP for p in mine) else FAIL, mine[0][0] + ": " + mine[0][2]]
    Path(report).write_text(json.dumps(list(cases.values())))
    return 0


def run_file(path, binary, version, timeout, logs, go):
    env = dict(os.environ, SSLSCAN=str(binary))
    if path.suffix == ".sh":
        return run_shell(path, env, timeout, logs)
    if path.name == "smoke_release.py":
        return run_smoke(path, env, version, timeout, logs, go)
    return run_unittest(path, env, timeout, logs)


def not_testing_go(f, result):
    """Marks the cases of file f that never run the Go binary, whatever their result was."""
    for name, why in NOT_TESTING_GO.get(f, {}).items():
        if name in result.cases:
            result.cases[name] = (C_ONLY, why)


def expected_go_version():
    """The version the Go binary must print, from cmd/sslscan/main.go."""
    go = re.search(r'^var version = "([^"]+)"', (ROOT / "cmd" / "sslscan" / "main.go").read_text(), re.M)
    return go.group(1) if go else "unknown"


def expected_c_version(binary):
    """The version the C binary must print: git describe's, as in the Makefile, with the -static that make static
    adds if the binary has it."""
    describe = git("describe", "--tags", "--always", "--dirty=-wip")
    if binary and version_of(binary) == describe + "-static":
        return describe + "-static"
    return describe


HELP_ENTRY = re.compile(r"^  ((-[^\s,]+)((?:, -[^\s,]+)*))")  # A line of --help that lists an option, and its aliases.


def option_list():
    """The C scanner's options, in the order of its --help: (label, the string the tests use, alias); then those that
    sslscan.c parses without listing them.  Also returns the mismatches between sslscan.c and internal/options."""
    rows = []
    for line in HELP.read_text(encoding="utf-8").splitlines():
        if m := re.match(HELP_ENTRY, line):
            label = m.group(1)
            for o in [m.group(2)] + re.findall(r"-[^\s,]+", m.group(3)):
                rows.append((label, o))
    literal = lambda path: set(re.findall(r'"(--?[a-zA-Z0-9][-a-zA-Z0-9]*=?)"', path.read_text(encoding="utf-8")))
    c, go = literal(ROOT / "sslscan.c"), literal(GO_OPTIONS)
    listed = {re.sub(r"=.*", "=", o) for _, o in rows}
    hidden = [(o, o) for o in sorted(c - listed)]
    problems = [f"`{o}` is parsed by sslscan.c, not by internal/options" for o in sorted(c - go)]
    problems += [f"`{o}` is parsed by internal/options, not by sslscan.c" for o in sorted(go - c)]
    problems += [f"`{o}` is in --help, not parsed by sslscan.c" for o in sorted(listed - c)]
    options = {}
    for label, o in rows + hidden:
        options.setdefault(label, []).append(re.sub(r"=.*", "=", o))
    return options, go, problems


def option_state(strings, go):
    if all(o in PORTED for o in strings):
        return "ported"
    return "parsed only" if all(o in go for o in strings) else "not yet ported"


def uses_option(text, o):
    return re.search(r"(?<![-\w])" + re.escape(o) + ("" if o.endswith("=") else r"(?![-\w=])"), text) is not None


OTHER_PROGRAMS = re.compile(r"\$OPENSSL|\$SSHD|\bssh-keygen\b|\bopenssl\b|\bpython3\b")


def option_users(files):
    """For each test file: the text of each of its cases, if the cases can be told apart in the source (the test
    methods of a Python test file), else the whole file as one."""
    import ast
    users = {}
    for f in files:
        text = (ROOT / f).read_text(encoding="utf-8", errors="replace")
        cases = {}
        if f.endswith(".py") and Path(f).name != "smoke_release.py":
            for node in ast.walk(ast.parse(text)):
                if isinstance(node, ast.ClassDef):
                    for item in node.body:
                        if isinstance(item, ast.FunctionDef) and item.name.startswith("test"):
                            cases[f"{node.name}.{item.name}"] = ast.get_source_segment(text, item) or ""
        if not cases:
            # The lines that run other programs (the test servers, ssh-keygen) have options of their own.
            text = "\n".join(line for line in text.splitlines() if "SSLSCAN" in line or not OTHER_PROGRAMS.search(line))
        users[f] = cases or {None: text}
    return users


def options_table(files, runs):
    options, go, problems = option_list()
    in_help = {m.group(1) for line in HELP.read_text(encoding="utf-8").splitlines()
               if (m := re.match(HELP_ENTRY, line))}
    users = option_users(files)
    lines = ["## Options", "",
             "Every option of the C scanner and its state in the Go port: ported (it has its effect), parsed only (the",
             "command line is read as in C, but the option has no effect yet), or not yet ported.  The tests that use an",
             "option are the test methods whose source names it, or the whole file where cases can't be told apart",
             "there (without its lines that run other programs, such as the test servers).", ""]
    lines += [f"- **Mismatch:** {p}" for p in problems] + ([""] if problems else [])
    lines += ["| Option | Go | Tests that use it (Go passing) |", "|---|---|---|"]
    for label, strings in options.items():
        used = []
        for f in files:
            names = [n for n, text in users[f].items() if any(uses_option(text, o) for o in strings)]
            if not names:
                continue
            if names == [None]:
                used.append(f"`{Path(f).name}` (whole file)")
                continue
            go_run = runs.get("Go", {}).get(f)
            passing = sum(go_run.cases.get(n, (NOT_RUN,))[0] == PASS for n in names) if go_run else "n/a"
            used.append(f"`{Path(f).name}`: {len(names)} ({passing})")
        listed = "" if label in in_help else " (not in --help)"
        lines.append(f"| `{label}`{listed} | {option_state(strings, go)} | {', '.join(used) or 'none'} |")
    return lines


def table(files, runs, binaries, notes):
    lines = ["# Go port parity", "",
             "Generated by `tests/go_parity.py`; do not edit the table by hand (the notes at the end are kept).", "",
             f"- Generated: {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
             f"- Commit: `{git('describe', '--always', '--dirty', '--abbrev=7', '--match=NONE')}`"]  # -dirty: with changes not committed
    for label, binary in binaries.items():
        lines.append(f"- {label}: `{binary.relative_to(ROOT) if binary.is_relative_to(ROOT) else shown_path(binary)}`, version `{version_of(binary)}`"
                     if binary else f"- {label}: not run")
    lines += [f"- {what}: {text}" for what, text in environment()]
    lines += ["", "A skipped case, or one that did not run, counts as failing.  So does a case shown as \"C only\" for Go: it",
              "passes without running the binary under test.", "", "## Summary", "",
              "| Test file | Cases | C passing | Go passing |", "|---|---|---|---|"]
    totals = [0, 0, 0]
    count = lambda label, n: n if runs.get(label) else "n/a"
    for f in files:
        names = case_names(runs, f)
        passing = [sum(runs[label][f].cases.get(n, (NOT_RUN,))[0] == PASS for n in names) if runs.get(label) else 0 for label in ("C", "Go")]
        lines.append(f"| `{f}` | {len(names)} | {count('C', passing[0])} | {count('Go', passing[1])} |")
        totals = [totals[0] + len(names), totals[1] + passing[0], totals[2] + passing[1]]
    lines += [f"| **all** | {totals[0]} | {count('C', totals[1])} | {count('Go', totals[2])} |", "", "## Cases", "",
              "| Test file | Case | C | Go |", "|---|---|---|---|"]
    for f in files:
        for n in case_names(runs, f):
            cells = [runs[label][f].cases.get(n, (NOT_RUN,))[0] if runs.get(label) else "n/a" for label in ("C", "Go")]
            lines.append(f"| `{Path(f).name}` | {cell(n)} | {cells[0]} | {cells[1]} |")
    lines += [""] + options_table(files, runs)
    lines += ["", NOTES_BEGIN, notes.strip(), NOTES_END, ""]
    return scrub("\n".join(lines))


# Paths shown in full in the table; any other path is shown by its file name only, since it may name the person or
# the session that made the table (a home directory, a temporary directory).
SYSTEM_PREFIXES = ("/usr/", "/bin/", "/sbin/", "/opt/", "/System/")
PRIVATE = re.compile(r"(/private)?/tmp/\S*|(/private)?/var/folders/\S*|/Users/[^/\s`]+|/home/[^/\s`]+"
                     r"|(?i:[a-z]:[\\/](?:Users|Documents and Settings)[\\/][^\\/\s`]+)")


def shown_path(path):
    path = str(path)
    if path.startswith(SYSTEM_PREFIXES) or not ("/" in path or "\\" in path):
        return path
    return "…/" + re.split(r"[\\/]", path)[-1]


def scrub(text):
    """The table with what is left of local paths (in a case's name, say) replaced: a home by ~, a temporary
    directory by <tmp>."""
    # The checkout, then the temporary directory (on Windows it is in the home directory), then the home directory, as
    # they are on this system and in both slash forms; then what is left of the usual places on any system.
    for path, shown in ((ROOT, "."), (tempfile.gettempdir(), "<tmp>"), (Path.home(), "~")):
        path = str(path)
        if len(path) > 3:  # Never a root directory, such as / or C:\.
            for form in (path, path.replace("\\", "/"), path.replace("/", "\\")):
                # Only where a path starts, so that /tmp is not found inside /private/tmp.
                text = re.sub(r"(?<![\w/\\.<>~-])" + re.escape(form), lambda m: shown, text)
    return PRIVATE.sub(lambda m: "<tmp>" if m.group(0).startswith(("/tmp", "/var", "/private")) else "~", text)


def environment():
    """What the tests ran with, since a missing or old tool makes the tests skip or fail cases for both binaries."""
    def first_line(*command):
        try:
            done = subprocess.run(command, capture_output=True, text=True, timeout=30)
            return (done.stdout or done.stderr).strip().splitlines()[0]
        except (OSError, subprocess.SubprocessError, IndexError):
            return "not found"
    probe = "import cryptography; print(cryptography.__version__)"
    echo_version = 'echo "$BASH_VERSION"'
    bash, openssl = tool(os.environ.get("GOPARITY_BASH", "bash")), tool(os.environ.get("OPENSSL", "openssl"))
    return [("System", f"{platform.system()} {platform.release()} {platform.machine()}"),
            ("bash", f"{first_line(bash, '-c', echo_version)} (`{shown_path(bash)}`)"),
            ("OpenSSL for the test servers", f"{first_line(openssl, 'version')} (`{shown_path(openssl)}`)"),
            # Without a usable openssl.cnf, openssl req makes roots that are not CAs, and CNSA cases fail for C too.
            ("Its configuration", f"{first_line(openssl, 'version', '-d')}, OPENSSL_CONF "
                                  + (f"`{shown_path(os.environ['OPENSSL_CONF'])}`" if os.environ.get("OPENSSL_CONF") else "not set")),
            ("Python", f"{platform.python_version()}, cryptography {first_line(sys.executable, '-c', probe)} (`{shown_path(sys.executable)}`)"),
            ("Servers", ", ".join(f"{name} `{shown_path(tool(name, missing='not found'))}`" for name in SERVERS))]


# Servers that some cases start, and skip without.
SERVERS = ["nginx", "haproxy", "apache2", "httpd", "sshd"]


def tool(name, missing=None):
    """The full path of a program, as PATH finds it; a warning if it is Homebrew's, which this project doesn't use."""
    found = shutil.which(name) or shutil.which(name, path="/usr/sbin:/sbin")
    if found and "/opt/homebrew/" in found:
        print(f"go_parity: warning: {found} is Homebrew's; put /opt/local/bin first in PATH", file=sys.stderr)
    return found or (name if missing is None else missing)


def case_names(runs, f):
    names = {}
    for label in ("C", "Go"):
        if runs.get(label):
            names.update(dict.fromkeys(runs[label][f].cases))
    return list(names)


def cell(text):
    text = text.replace("|", "\\|").replace("`", "'").replace("\n", " ")
    return text.replace("<", "&lt;").replace(">", "&gt;")


def git(*args):
    done = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)
    return done.stdout.strip() or "unknown"


def kept_notes(out):
    if out.exists():
        text = out.read_text(encoding="utf-8")
        if NOTES_BEGIN in text and NOTES_END in text:
            return text.split(NOTES_BEGIN, 1)[1].split(NOTES_END, 1)[0]
    return DEFAULT_NOTES


def gate(milestone, files, go_runs):
    gates = json.loads(GATES.read_text())
    if milestone not in gates:
        sys.exit(f"go_parity: no milestone {milestone} in {GATES.relative_to(ROOT)}")
    wanted = gates[milestone]
    failing = []
    for f in files:
        key = Path(f).name
        for n, (status, _) in go_runs[f].cases.items():
            if status != PASS and ("*" in wanted or f"{key}::{n}" in wanted):
                failing.append(f"{key}::{n} ({status})")
        for w in wanted:
            if w.startswith(key + "::") and w.split("::", 1)[1] not in go_runs[f].cases:
                failing.append(f"{w} (not run)")
    for w in wanted:
        if w != "*" and w.split("::", 1)[0] not in {Path(f).name for f in files}:
            failing.append(f"{w} (its file was not run)")
    for line in failing:
        print(f"gate {milestone}: FAILED {line}")
    print(f"gate {milestone}: {'failed' if failing else 'passed'} ({len(wanted)} entries)")
    return 1 if failing else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--c", type=Path, help="the C binary")
    parser.add_argument("--go", type=Path, help="the Go binary")
    parser.add_argument("--out", type=Path, help="where to write the table (Markdown); by default it is printed")
    parser.add_argument("--gate", metavar="MILESTONE", help="exit 1 if a case listed for MILESTONE in tests/go_parity_gates.json fails for Go")
    parser.add_argument("--files", nargs="+", default=DEFAULT_FILES, help="test files to run (default: all black-box tests)")
    parser.add_argument("--timeout", type=int, default=3600, help="seconds each test file may take (default 3600)")
    parser.add_argument("--logs", type=Path, help="append the output of every test run to this file")
    parser.add_argument("--bash", default=os.environ.get("GOPARITY_BASH", "bash"), help="the bash that runs the shell tests (default: bash)")
    parser.add_argument("--allow-old-bash", action="store_true", help="run even if --bash is older than 4.4 (many shell cases then fail)")
    go_version = expected_go_version()
    parser.add_argument("--c-version", help="the version the C binary must print (default: git describe's, with -static if the binary has it)")
    parser.add_argument("--go-version", default=go_version, help=f"the version the Go binary must print (default: {go_version})")
    parser.add_argument("--unittest", help=argparse.SUPPRESS)
    parser.add_argument("--report", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.unittest:
        return unittest_main(args.unittest, args.report)
    if not args.c and not args.go:
        parser.error("give --c, --go, or both")
    if args.gate and not args.go:
        parser.error("--gate needs --go")
    binaries = {"C": args.c and args.c.resolve(), "Go": args.go and args.go.resolve()}
    for label, binary in binaries.items():
        if binary and not os.access(binary, os.X_OK):
            parser.error(f"{label} binary {binary} is not an executable file")
    os.environ["GOPARITY_BASH"] = args.bash
    bash = subprocess.run([args.bash, "-c", 'echo "${BASH_VERSINFO[0]} ${BASH_VERSINFO[1]}"'], capture_output=True, text=True).stdout.split()
    if [int(n) for n in bash or [0, 0]] < [4, 4]:
        problem = (f"{args.bash} is older than bash 4.4; tests/test_pqc_scan.sh needs a newer one "
                   "(with set -u, an empty array stops it), so many of its cases would fail for both binaries")
        if not args.allow_old_bash:
            parser.error(problem + "; give --bash, or --allow-old-bash")
        print(f"go_parity: warning: {problem}", file=sys.stderr)
    if args.c_version is None:
        args.c_version = expected_c_version(binaries["C"])
    for problem in option_list()[2]:
        print(f"go_parity: warning: {problem}", file=sys.stderr)
    if args.logs:
        args.logs.write_text("")
    runs = {}
    versions = {"C": args.c_version, "Go": args.go_version}
    for label, binary in binaries.items():
        if not binary:
            continue
        runs[label] = {}
        for f in args.files:
            print(f"go_parity: {label}: {f}", file=sys.stderr, flush=True)
            r = runs[label][f] = run_file(ROOT / f, binary, versions[label], args.timeout, args.logs, label == "Go")
            if label == "Go":
                not_testing_go(f, r)
            passing = sum(s == PASS for s, _ in r.cases.values())
            print(f"go_parity: {label}: {f}: {passing} of {len(r.cases)} passing", file=sys.stderr, flush=True)
    text = table(args.files, runs, binaries, kept_notes(args.out) if args.out else DEFAULT_NOTES)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text)
    return gate(args.gate, args.files, runs["Go"]) if args.gate else 0


if __name__ == "__main__":
    sys.exit(main())

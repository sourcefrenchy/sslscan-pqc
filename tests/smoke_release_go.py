#!/usr/bin/env python3
"""tests/smoke_release.py for the Go port: the same checks, in the same order, with the same options, except the
second line of --version.  The C scanner prints the OpenSSL it was built with there; the Go port has no OpenSSL and
prints the Go release instead ("Go go1.27.5"), an accepted difference (docs/go-parity.md).  That line must name the
toolchain of go.mod or a later release of it, so that a release is never built with an older, vulnerable Go.

  smoke_release_go.py --openssl openssl/apps/openssl --version 3.0.0-dev ./sslscan-go
"""
import importlib.util
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.dont_write_bytecode = True  # No __pycache__ in tests/.
_spec = importlib.util.spec_from_file_location("smoke_release", HERE / "smoke_release.py")
smoke_release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(smoke_release)


def toolchain(text=None):
    """The Go release of go.mod's toolchain line (or its go line), as a tuple of numbers."""
    if text is None:
        text = (smoke_release.ROOT / "go.mod").read_text()
    m = re.search(r"^toolchain go(\d+(?:\.\d+)*)", text, re.M) or re.search(r"^go (\d+(?:\.\d+)*)", text, re.M)
    smoke_release.check(m is not None, "go.mod names a Go release", "no toolchain or go line in go.mod")
    return tuple(int(n) for n in m.group(1).split("."))


class GoSmoke(smoke_release.Smoke):
    def check_program(self):
        done = self.run("--version")
        lines = done.stdout.splitlines()
        check = smoke_release.check
        check(done.returncode == 0 and lines and lines[0].split()[0] == self.args.version, f"--version is {self.args.version}", done)
        least = toolchain()
        m = re.fullmatch(r"Go go(\d+(?:\.\d+)*)", lines[1] if len(lines) > 1 else "")
        check(m is not None and tuple(int(n) for n in m.group(1).split(".")) >= least,
              f"built with Go go{'.'.join(map(str, least))} or later", done)
        done = self.run("--help")
        check(done.returncode == 0 and "--pqc" in done.stdout, "--help", done)


if __name__ == "__main__":
    smoke_release.Smoke = GoSmoke  # main() makes its Smoke from the module's global.
    smoke_release.main()

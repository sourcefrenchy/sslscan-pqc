#!/usr/bin/env bash
# Checks the Go port's binaries for one system: sslscan-goport-<system> runs, and sslscan-<system> (built without
# -tags goport) refuses to run.  Run on the system the binaries are for.
# Usage: go_smoke.sh <dist directory> <goos-goarch> <exe suffix> [<version>]
# The version that --version must print is, by default, the one in cmd/sslscan/main.go; give the one passed to
# -ldflags "-X main.version=..." for a release build.
set -euo pipefail

dist=$1 n=$2 ext=${3-}
want=${4-$(sed -n 's/^var version = "\(.*\)"$/\1/p' "$(dirname "$0")/../cmd/sslscan/main.go")}
port=$dist/sslscan-goport-$n$ext unfinished=$dist/sslscan-$n$ext
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "go_smoke: $n: $*" >&2; exit 1; }

[ -x "$port" ] && [ -x "$unfinished" ] || fail "no binaries in $dist"
"$port" --version > "$tmp/version.txt"
[ -n "$want" ] || fail "no version in cmd/sslscan/main.go; give it as the fourth argument"
[ "$(head -1 "$tmp/version.txt")" = "$want" ] || fail "--version: $(cat "$tmp/version.txt") (expected $want)"
"$port" --help --no-colour > "$tmp/help.txt"
grep -q -- '--pqc' "$tmp/help.txt" || fail "--help has no --pqc"
if grep -q $'\x1b' "$tmp/help.txt"; then fail "colours after --no-colour"; fi
# LF on every system, also on Windows, where the C scanner's text-mode stdio wrote CRLF (docs/go-parity.md).
if grep -q $'\r' "$tmp/help.txt" "$tmp/version.txt"; then fail "CR in the output"; fi
# Without --no-colour, so that the console set-up for colours runs (on Windows, SetConsoleMode).
"$port" --help > /dev/null || fail "--help without --no-colour"

# Without -tags goport, the scanner refuses to run, with this message and exit code 1.
set +e
"$unfinished" --version > "$tmp/out.txt" 2> "$tmp/err.txt"
rc=$?
set -e
[ "$rc" = 1 ] || fail "the unfinished build exited with $rc, not 1"
printf 'This Go port of sslscan-pqc is unfinished; use the C release.\n' | cmp -s - "$tmp/err.txt" || fail "the unfinished build said: $(cat "$tmp/err.txt")"
[ ! -s "$tmp/out.txt" ] || fail "the unfinished build wrote to STDOUT"

if [ "${n%-*}" = linux ] && command -v file > /dev/null; then
  file "$port" | grep -q 'statically linked' || fail "not statically linked: $(file "$port")"
fi
echo "go_smoke: $n: ok"

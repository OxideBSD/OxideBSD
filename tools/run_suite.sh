#!/bin/sh
# Run every QEMU boot test except the POSIX pilot, one at a time, and summarise.
#
#   tools/run_suite.sh [logdir] [test ...]
#
# With no tests named, runs every [[test]] in Cargo.toml but posix_conformance_smoke
# (that one has its own supervisor: scripts/run_posix_pilot_supervised.sh).
# Each test's output goes to <logdir>/<name>.log; the summary to <logdir>/SUMMARY.
# A test gets OXIDEBSD_SUITE_TIMEOUT seconds (default 1800) on top of the runner's
# own stall guard. Exits 0 only if every test passed.

set -u
# Stable Rust + -Z flags (CLAUDE.md, Toolchain): cargo ignores [unstable] without this.
export RUSTC_BOOTSTRAP=1
cd "$(dirname "$0")/.." || exit 2

logdir=${1:-target/suite-logs}
[ $# -gt 0 ] && shift
timeout_secs=${OXIDEBSD_SUITE_TIMEOUT:-1800}
mkdir -p "$logdir"

if [ $# -gt 0 ]; then
	tests="$*"
else
	tests=$(awk '/^\[\[test\]\]/{t=1; next} t && /^name *=/{gsub(/[" ]/,""); sub(/^name=/,""); print; t=0}' Cargo.toml |
		grep -vx posix_conformance_smoke)
fi

# Build exactly these tests up front: a bare `cargo test --no-run` would also build the lib's
# unit tests (no `test` crate on this target) and auto-discovered feature-gated files
# (tests/multiboot2_boot_smoke.rs needs `multiboot2`).
echo "building tests..."
if ! cargo test --no-run $(for t in $tests; do printf -- '--test %s ' "$t"; done) >"$logdir/build.log" 2>&1; then
	echo "BUILD FAILED (see $logdir/build.log)"
	exit 2
fi

: >"$logdir/SUMMARY"
pass=0 fail=0
for t in $tests; do
	start=$(date +%s)
	timeout --foreground "$timeout_secs" cargo test --test "$t" >"$logdir/$t.log" 2>&1
	rc=$?
	secs=$(($(date +%s) - start))
	if [ $rc -eq 0 ]; then
		pass=$((pass + 1)); r=PASS
	elif [ $rc -eq 124 ]; then
		fail=$((fail + 1)); r=TIMEOUT
	else
		fail=$((fail + 1)); r="FAIL($rc)"
	fi
	printf '%-8s %5ss %s\n' "$r" "$secs" "$t" | tee -a "$logdir/SUMMARY"
done

echo "pass $pass fail $fail" | tee -a "$logdir/SUMMARY"
[ $fail -eq 0 ]

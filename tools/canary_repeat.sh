#!/bin/bash
# Runs the POSIX canary N times, watching QEMU's exit after each run says it is done, and says which
# runs stalled. For hunting an intermittent failure (the supervisor's "no new result for 120 s" after
# the pilot had already printed "driver reported PASS").
#
#   tools/canary_repeat.sh N LOGDIR
#
# Per run, LOGDIR gets canary-<i>.log (the supervisor's output) and watch-<i>.log (tools/
# watch_qemu_exit.sh's samples of QEMU after the pass). Ends with one line per run.
set -u
# Stable Rust + -Z flags (CLAUDE.md, Toolchain): cargo ignores [unstable] without this.
export RUSTC_BOOTSTRAP=1
cd "$(dirname "$0")/.." || exit 2
n=${1:?usage: canary_repeat.sh N LOGDIR}
dir=${2:?usage: canary_repeat.sh N LOGDIR}
mkdir -p "$dir"

for i in $(seq 1 "$n"); do
	POSIX_PILOT_CANARY_ONLY=1 timeout 3600 scripts/run_posix_pilot_supervised.sh --reset >"$dir/canary-$i.log" 2>&1 &
	sup=$!
	# The supervisor names the pilot log it is writing; follow that one.
	pilot=""
	for _ in $(seq 1 600); do
		pilot=$(grep -ao 'log at [^ ]*\.log' "$dir/canary-$i.log" 2>/dev/null | head -1 | cut -d' ' -f3)
		[ -n "$pilot" ] && break
		sleep 1
	done
	[ -n "$pilot" ] && tools/watch_qemu_exit.sh "$pilot" >"$dir/watch-$i.log" 2>&1 &
	wait "$sup"
	rc=$?
	wait 2>/dev/null
	if grep -aq 'wedge' "$dir/canary-$i.log"; then verdict=STALLED; else verdict=clean; fi
	echo "run $i: exit $rc, $verdict, $(grep -a '^pass:' "$dir/canary-$i.log" | head -1)" | tee -a "$dir/SUMMARY"
done

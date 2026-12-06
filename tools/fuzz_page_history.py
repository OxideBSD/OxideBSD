#!/usr/bin/env python3
"""History of one window page in a syscall-fuzz-smoke trace.

    tools/fuzz_page_history.py TRACE.txt PAGE [WIN]

TRACE.txt is `tools/serial_text.py` output of a run whose child replayed with a trace (lines
`  op N: <what> <addr> <len> <arg>`). Prints every operation whose range covers page PAGE of the
window (default base 0x200000000000), plus the ones that change the scratch file (`pwrite file`,
`pread file`), in order, ending at the last op of the trace. Only the second (replay) trace is read.
"""
import re, sys

path, page = sys.argv[1], int(sys.argv[2])
win = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x2000_0000_0000
target = win + page * 4096
ops = []
for line in open(path, errors="replace"):
    m = re.match(r"\s+op (\d+): (.+?) (0x[0-9a-f]+) (0x[0-9a-f]+) (0x[0-9a-f]+)\s*$", line)
    if m:
        n, what = int(m.group(1)), m.group(2)
        ops.append((n, what, int(m.group(3), 16), int(m.group(4), 16), int(m.group(5), 16)))
# the replay is the last run of increasing op numbers (untraced ops leave gaps, so op 1 may be missing)
start = 0
for i in range(1, len(ops)):
    if ops[i][0] < ops[i - 1][0]:
        start = i
for n, what, a, b, c in ops[start:]:
    covers = a <= target < a + max(b, 1) and what not in ("pwrite file", "brk")
    if covers or what in ("pwrite file",):
        print(f"op {n}: {what} addr={a:#x} len={b:#x} arg={c:#x}")

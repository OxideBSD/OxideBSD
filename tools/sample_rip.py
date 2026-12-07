#!/usr/bin/env python3
"""Samples a hung guest's instruction pointer through the QEMU monitor and names the function.

    OXIDEBSD_QEMU_MONITOR=4444 cargo test --test NAME &      # the run to watch
    tools/sample_rip.py PORT ELF [COUNT] [INTERVAL_SECONDS]  # once it has hung

ELF is the test binary (target/.../out/NAME-<hash>). Prints `info registers`' RIP and RFLAGS (IF
clear = interrupts masked) COUNT times, with the function addr2line finds for it. A guest spinning in
one place shows the same function every time; the CLAUDE.md rule is to sample several times before
calling a run stuck.
"""
import re, socket, subprocess, sys, time

port, elf = int(sys.argv[1]), sys.argv[2]
count = int(sys.argv[3]) if len(sys.argv) > 3 else 5
interval = float(sys.argv[4]) if len(sys.argv) > 4 else 1.0

def regs():
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    time.sleep(0.3)
    s.recv(65536)
    s.sendall(b"info registers\n")
    time.sleep(0.5)
    data = s.recv(65536).decode(errors="replace")
    s.close()
    return data

for _ in range(count):
    data = regs()
    rip = re.search(r"RIP=([0-9a-f]+)", data)
    fl = re.search(r"RFL=([0-9a-f]+)", data)
    if not rip:
        print("no RIP in reply:", data[:200]); break
    addr = rip.group(1)
    fn = subprocess.run(["addr2line", "-f", "-C", "-e", elf, "0x" + addr], capture_output=True, text=True).stdout.split("\n")[:2]
    iflag = "IF set" if fl and int(fl.group(1), 16) & 0x200 else "IF CLEAR"
    print(f"RIP={addr} {iflag}  {fn[0]}  {fn[1] if len(fn) > 1 else ''}")
    time.sleep(interval)

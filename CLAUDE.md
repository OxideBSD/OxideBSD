# CLAUDE.md

Guidance for Claude Code in this repository.

## Policy for this file

**NO COVERAGE OF EVERY SINGLE BUG AND HOW IT WAS FIXED.** This file loads every session; every
line costs tokens forever. It holds only:

- invariants and rules that still constrain new code,
- gotchas that will bite again (one or two lines each: the rule, not the war story),
- commands, layout, and pointers to where the real detail lives.

Bug narratives belong in the commit message. Design detail belongs in the code's doc comments or
in `OxideBSD-doc` (separate repo, `~/Documents/Code/OxideBSD-doc`). The pre-2026-09-29 long-form
version of this file, with the full per-subsystem bug history, is archived at
`OxideBSD-doc/HISTORY.md`. When adding an entry here, ask "would a future session break something
without this?" If not, leave it out.

## Project

OxideBSD: a Rust BSD-like OS, x86_64 only, single core. Roadmap: `OxideBSD-doc/ROADMAP.md`.

**Minimum requirements, permanent (never increase):** a 64-bit, little-endian x64, ARM64, PPC64,
MIPS64 or RISCV64 machine with 64 MB of RAM. The ISA baseline is the first generation (x86-64-v1:
SSE2 and NX, nothing newer): a newer CPU feature may be used when present (PCID, SMEP, SMAP), never
required -- probe it and keep a fallback.

- Boots via Limine (hybrid BIOS+UEFI ISO, `sys/boot/mod.rs`), or via Multiboot2 (`multiboot2`
  feature, `sys/boot/multiboot2.rs`). Higher-half kernel.
- Per-process address spaces, ELF64 loading (static `ET_EXEC`, PIE with ASLR, `PT_INTERP` dynamic
  via musl's `ld.so`), ring 3, a native BSD-style syscall ABI over `SYSCALL`/`SYSRETQ`.
- Syscalls are registered at runtime by dynamically loaded kernel modules (`sys/module.rs`,
  `sys/modules/*`): `native_abi`, `posix_compat`, `signal`, `vfs`, `oxfs`, `procfs`, `socket`,
  `clock`, `sysctl`, `msdosfs`, `cd9660`.
- A BSD vnode VFS (`OxideBSD-doc/VFS.md`, `sys/kern/vfs_*.rs`): the kernel's `namei`, name cache,
  mounts and path system calls; file systems are modules serving vnode operations. oxfs
  (`sys/modules/oxfs`): the disk's Unix inode/block file system; tmpfs, devfs (`/dev`), procfs
  (`/proc`), nullfs (layered over any type through the kernel's `oxidebsd_vop_*`), msdosfs
  (FAT12/16/32; `/boot/efi` on disks with an ESP) and cd9660 (ISO 9660, read-only, over
  `lib/libcd9660`) are modules of their own.
- Process table, round-robin scheduler with ring-3 preemption, fork/execve/wait4, real threads
  (`clone`/futex), signals, job control, ttys (`sys/tty`), SysV + POSIX IPC.
- Networking: rtl8139, Ethernet/ARP/IPv4/ICMP/UDP/TCP, `AF_UNIX`, poll/select, DNS via musl.
- Userland: pid 1 is `/sbin/init` (`init(8)`: `/etc/rc`, then getty/login on the `/etc/ttys`
  terminals; the console is `insecure`: log in as `user`, then `sudo`/`su`, sudo-rs at
  `external/mit/sudo-rs`, `user` in `wheel`); OxideBSD's own `/bin/sh`
  from `lib/libsh`; 94 BusyBox applets (one multi-call binary, all in `/usr`);
  native PIE utilities over `lib/oxlibc`; on-target Clang/LLVM, GCC/binutils, bmake, ninja, ncurses, nano, nvi;
  a real `x86_64-unknown-oxidebsd` Rust `std` target. Layout: `hier(7)` (`share/man/man7/hier.7`).

**Known deliberate gaps**: no module unload, no
kernel-mode preemption, no IPv6, static interfaces (no ifconfig/route), no SMP,
no IOAPIC/MSI. Architecture decisions for unbuilt subsystems haven't been made: discuss with the
user before large structural commitments.

## Git workflow

- Work directly on `master`; no feature branches. `v0.2.x` still gets fixes; `v0.1.x` is EOL.
- **Master is frozen from `v0.3.0-rc1`** (2026-12-29): bug fixes only, no new features, until 0.3.0. The
  release key signs `SHA256SUMS` and the tags (`OxideBSD-doc/SIGNING.md`); never put it under `~/.claude`.
- Commit before a risky change. Never `git stash`; read old versions with `git show <rev>:<path>`.

## Toolchain

- **Stable Rust, one per major release** (`rust-toolchain.toml`), unlocked with `RUSTC_BOOTSTRAP=1`
  like the Linux kernel: **export it in your shell**, because cargo silently ignores `[unstable]`
  without it (`.cargo/config.toml`'s `[env]` only reaches rustc, not cargo). The test scripts export
  it themselves. Load-bearing unstable features: `-Z build-std`, `-Z json-target-spec`,
  `-Z panic-abort-tests`. Between majors take only point releases.
- **`external/mit/rust` must sit on that release's exact commit** (`git_commit_hash` in
  `static.rust-lang.org/dist/channel-rust-<version>.toml`). Bump both together, plus the libc
  fork if std's required `libc` version moved.
- Needs `qemu-system-x86_64` and OVMF (UEFI is the default firmware).
- `.cargo/config.toml`: default target `x86_64-oxidebsd.json`, `runner = scripts/qemu_runner.sh`.
- **Cross compilers live in `toolchain/`** (gitignored, built by `build.rs`, `toolchain_dir`): the
  musl sysroot `toolchain/x86_64-unknown-oxidebsd`, `toolchain/bin/x86_64-unknown-oxidebsd-{cc,
  clang,clang++,ld.lld}` and `oxidebsd-rustc-wrapper`, the Rust sysroot, and `build/` (host LLVM,
  compiler-rt, libgcc_s). `cargo clean` leaves it; `scripts/wipe.sh` removes `target/` and
  `toolchain/`. Things built *for* OxideBSD stay in `target/`.

## Commands

- `cargo bv` / `cargo tv` / `cargo rv`: build / test / run with `-vv` so `build.rs` output
  streams live. Prefer these.
- The dev profile is `opt-level = 2` (with debug info): set it to 0 to step through the kernel in
  gdb. `sysctl -n debug.syscall.stats` shows per-system-call cost (`debug.syscall.reset=1`).
- `cargo run`: stages the ISO and boots QEMU, serial on stdio. `cargo run -- -s` (or
  `OXIDEBSD_KERNEL_CMDLINE=-s`) passes kernel boot flags.
- `cargo test --test <name>`: each test boots its own QEMU (slow; no fast path). Tests run with
  `-no-reboot` (a fault or panic fails at once) and a stall guard: no serial output for
  `OXIDEBSD_TEST_STALL_SECS` (default 600, 0 off) kills the run as HUNG.
- `cargo fmt -p oxidebsd`: **bare `cargo fmt` reformats the whole workspace.**
- Root commands target only the `oxidebsd` package. `regress/*`, `usr.bin/*`, `bin/*`,
  `sys/modules/*` are workspace members that `build.rs` cross-builds. To build one directly:
  `--manifest-path <dir>/Cargo.toml --target-dir target/userland` (or `target/modules`) to avoid a
  nested cargo lock deadlock.
- **Editing `build.rs` forces a large rebuild** (`build_busybox.rs` only rebuilds BusyBox, under
  a minute). Never `touch build.rs` to force rebuilds.
- Useful env: `OXIDEBSD_FIRMWARE=bios`, `OXIDEBSD_QEMU_DISK=ide|virtio|sata`, `OXIDEBSD_DISK_IMAGE`,
  `OXIDEBSD_QEMU_USB=1`, `OXIDEBSD_QEMU_DISPLAY=none`, `OXIDEBSD_QEMU_MONITOR=<port>`,
  `OXIDEBSD_QEMU_MEM=<MiB>` (default 8192; the floor is 64),
  `OXIDEBSD_QEMU_CPU=max` (QEMU's default CPU has no SMEP/SMAP; set this to exercise them),
  `OXIDEBSD_QEMU_ACCEL=tcg` (pure emulation: with `OXIDEBSD_QEMU_CPU=Opteron_G1` it checks the
  x86-64-v1 baseline, since under KVM `-cpu` only masks CPUID and newer instructions still run),
  `OXIDEBSD_REAL_HARDWARE=1` (adds `no-ata`).

## Test architecture

No libtest. Tests boot in QEMU and report through `isa-debug-exit` (`sys/qemu.rs`;
`test-success-exit-code` in `Cargo.toml` must match `QemuExitCode::Success`) and serial.

- `tests/*.rs` are `harness = false`, each with its own entry point, calling `exit_qemu()`.
- Test binaries/module objects live under `build/<crate>/<hash>/out/`, not `deps/`.
  `qemu_runner.sh` identifies a test by its `-<16 hex>` suffix.
- **Syscall-reachable code is tested by spawning a real ELF that executes `SYSCALL`**
  (`tests/*_syscall_smoke.rs` + `regress/*-syscall-smoke/`), never by calling handlers as Rust
  functions (interrupts stay on and `ticks()` advances, hiding real bugs). Test-only syscalls:
  `9999` exit, `9998` inject UDP frame, `9997` TCP step.
- **Interactive input can be scripted headlessly**: a test's `tests/<name>.serial` is typed on
  COM1 (`ttyv0`'s input under `-D`) once the guest prints `serial input: ready`; or QEMU monitor
  `sendkey`/`screendump` over `OXIDEBSD_QEMU_MONITOR`, or `scripts/qemu_sendkeys.py`. Only credential prompts and
  restart/reboot/poweroff persistence stay manual; hand those to the user.
- **Fuzzers** (`tests/net_fuzz_syscall_smoke.rs`, `tests/syscall_fuzz_smoke.rs`, each with a `regress/*` child):
  fixed seeds, every call printed before it is made, kernel canaries for writes through user pointers
  (`SYS_TEST_FUZZ`). `syscall_fuzz_smoke` also has a hostile-pointer sweep of every syscall number.
  `tools/fuzz_page_history.py` (what a trace did to one page), `tools/sample_rip.py` (where a hung
  guest is, via `OXIDEBSD_QEMU_MONITOR`). A hang the watchdog can't report is a guest idle with every
  process asleep, or one masked loop: sample `RIP` before guessing.
- **Leak check** (`tests/leak_check_syscall_smoke.rs`, `regress/leak-smoke/main.c`): each workload runs in
  children that exit, and `vm.kheap.used`, free frames, vnodes, open files and the process table must not
  grow past a warm-up. A new kernel resource gets a workload; a known leak goes in `run.sh`'s `KNOWN`
  (empty is the goal) and in CLEANUP.md.
- **POSIX pilot** (`tests/posix_conformance_smoke.rs`, full Open POSIX Test Suite) is the main
  regression and bug-finding check; its pass rate is not a conformance measure. Run with `scripts/run_posix_pilot_supervised.sh [--reset]`.
  `POSIX_PILOT_CANARY_ONLY=1` runs the curated regression subset. When the supervisor excludes a
  file for a stall, verify it in isolation: it often blames an innocent neighbour. Current numbers
  live in `OxideBSD-doc/POSIX_COMPLIANCE_CHECKLIST.md`, never in this file.
- **libsh keeps raw bytes as private-use characters** (`printf::raw_byte`): bytes become strings
  through `printf::from_bytes`, and leave through `printf::to_bytes` (or `sys::cstr`), never
  `from_utf8_lossy`/`as_bytes`, or `ü` and the byte `\374` get confused.
- `lib/libsh` is a host workspace: `cargo test` there diffs `tests/diff/*.sh` against `dash`.
  `tests/sh_syscall_smoke.rs` runs the same corpus on target against checked-in `*.expected`
  (regenerate with dash when a script changes).
- When a slow-I/O stretch looks like a hang, sample `RIP` several times over gdbserver before
  calling it stuck, and check whether a "corrupt" address is a named constant (`HEAP_START =
  0xffff_c100_0000_0000`).

## Target spec (`x86_64-oxidebsd.json`)

- `target-pointer-width`/`target-c-int-width` are numbers, not strings.
- Soft float needs both `+soft-float` in `features` and `"rustc-abi": "softfloat"`.
- `panic-strategy: abort` only (hence `-Z panic-abort-tests`). SSE/MMX off, red zone off.

## build.rs rules

- **Nested cargo invocations must `.env_remove("CARGO_ENCODED_RUSTFLAGS")`**, or the kernel's
  rustflags (linker script) leak into them and override their own `RUSTFLAGS`. Check any new
  top-level rustflag against this leak.
- Never `rerun-if-changed` a path that may not exist, or a file something writes every run: both
  make every build dirty. `cargo build -v` names the dirty path.
- cargo doesn't track `libc.a` (it's behind `-C linker=musl-gcc`) or musl's installed headers.
  Staleness checks compare against `musl_sysroot/lib/libc.a`; a musl header change needs a
  BusyBox `O=` dir wipe.
- `ccache` is used for BusyBox and the POSIX pilot when installed.
- **The build machine's paths stay out of what ships** (`tools/leakscan.sh` must exit 0 on
  `target/destdir`): Rust goes through `scripts/rustc-wrapper.sh` (`.cargo/config.toml`, and the std
  crates' generated wrapper), C through `-ffile-prefix-map` (`file_prefix_map()`: musl-gcc.specs, the
  clang wrappers, LLVM's cmake flags, `build_gcc_toolchain.sh`). Cargo doesn't fingerprint the wrapper:
  after changing it, delete `target/*/…/build/*/*/fingerprint`. A port that records its compiler or
  flags in the binary (OpenSSL) or builds in its source tree (vi) needs its own fix.

## Boot

- `sys/boot/mod.rs`: Limine request statics, `BootInfo` shim (`physical_memory_offset`,
  `memory_map`), `limine_entry_point!`. No direct `0xb8000` access: the console is the
  framebuffer (`sys/console/framebuffer.rs`), fed by `boot::FbInfo`.
- Kernel cmdline (`boot::parse_cmdline`): `no-ata`/`no-disk`, `console.underline=color`, `-s`
  single user, `-D` dual console, `-h` serial console, `init=`/`init_path=` (programs the kernel
  tries as pid 1, read from disk; `process::init`). Tests and headless runs get `-D`.
- **Multiboot2** is a deliberately maintained second boot path (it eases bootloader
  development); don't remove it. Works under Limine's multiboot2 loader and GRUB on BIOS. The full kernel needs
  `OXIDEBSD_FIRMWARE=bios` (UEFI has no contiguous hole for the ~266 MiB image; GRUB 2.14 under
  UEFI has an upstream relocator bug). `regress/multiboot2-boot-smoke/` is trampoline-only;
  `regress/multiboot2-kernel/` boots the real system via `scripts/run_multiboot2_kernel.sh`. The
  smoke crate depends on the `oxidebsd` lib, so its build is guarded by
  `OXIDEBSD_BUILDING_MULTIBOOT2_SMOKE`.
- `scripts/mkbootimg.sh <bootdir> <out.img>`: a self-booting GPT disk (BIOS boot partition via
  `mkimg -b`, FAT32 ESP via `makefs -t msdos`, the root image), from `target/iso_root/boot`;
  tests `disk_boot`/`disk_boot_bios` boot it with no ISO.
- `global_asm!` that switches sections must `.pushsection`/`.popsection`.

## Memory

- `memory::init` walks `CR3` + HHDM offset; call once.
- `BootInfoFrameAllocator` is built **before the heap exists**: no heap allocation inside it. Its
  free list is intrusive (stored in the freed frames). `oxidebsd::init` makes it the global one
  before returning (modules load after); boot code maps with the `memory::GlobalFrameAllocator`
  handle it returns, which locks per frame.
- Fresh mappings use `.ignore()` not `.flush()`.
- Heap at fixed `allocator::HEAP_START` (L4 slot 386), size scales with RAM (clamped). **Nothing
  kernel-only may be mapped in the user range** `[VM_MINUSER, VM_MAXUSER)` (`memory/usercopy.rs`,
  checked at boot): copyin relies on it. Kernel stacks live in
  `memory::kstack`'s window (L4 slot 385) with guard gaps; overflow logs `KERNEL STACK OVERFLOW`.
  The buffer cache's window (`kern::vfs_bio`) is L4 slot 387.
- **Ring-0 stacks in `gdt.rs` (and any stack like them) must be `static mut`**, or they land in
  `.rodata`.
- **The kernel image must end below `module::MODULE_VA_BASE` (`0xffff_ffff_a000_0000`).** Module
  data pools live at `MODULE_DATA_BASE` (L4 384).
- **New C programs and fixtures are PIEs** (`build_c_pie`, `musl-gcc -static-pie`; musl is built
  `-fPIE`): static in `/bin`, `/sbin` and the POSIX corpus, dynamic elsewhere (BusyBox, bmake,
  nano, ninja, doom). The fixed-address ones left (`regress/*` crates' `linker.ld`,
  `dynlink-smoke`) need a load base above the kernel's low reservations and below `0x2000_0000`;
  the floor moves as the image grows and fails as `MappingFailed`/`PageAlreadyMapped` at exec.
- **Port builds don't watch `build.rs`** (only sources and `libc.a`): changing a port's flags
  needs its `recipe_mtime` tag changed too, or the old binary stays.
- **One musl build makes `libc.a` and `libc.so`**: `musl-gcc` without `-static`/`-static-pie`
  links dynamically (`PT_INTERP` `/lib/ld-musl-x86_64.so.1`). Every `ET_DYN` main binary gets an
  ASLR bias, `PT_INTERP` or not, from `execve` and the kernel's own `spawn` (which refuses a
  `PT_INTERP` image: it loads no dynamic linker).
- **The install medium's tools are crunched into `rescue/`** (`distrib/mfsroot/list`, INSTALLER.md
  §4.3): each tool's `main.rs` is included as a module, so its `main` stays `pub(crate)` and its
  modules reach each other with `super::`, never `crate::`; a new dependency goes in
  `rescue/Cargo.toml` too.
- **`/bin` and `/sbin` are static** (OpenBSD-style; `build_static_std_crate`, `StdLink::StaticPie`),
  including `/sbin/init`, `/bin/sh` and `/sbin/emergency`, which the kernel reads from the root
  file system and spawns as pid 1 (nothing userland is embedded in it). **Everything else is a dynamic PIE** on `/lib/libc.so` and `/lib/libgcc_s.so.1` (LLVM
  libunwind, `build_libgcc_s`).
- **`/sbin/init` has no controlling terminal** (`InitProgram::console`); each child it starts is
  its own session and takes the console with `TIOCSCTTY`. The kernel never lets a session leader
  drop its terminal, so pid 1 must not be given one.
- User stacks grow on demand inside an 8 MiB reserve (`mm::try_grow_user_stack`, both rings).
- `AddressSpace` is `Arc`-refcounted; frames are reclaimed at exit. `SHARED_LEAF` PTEs (SysV shm,
  `MAP_SHARED`) are never freed by teardown.
- **Fork is copy-on-write** (`OxideBSD-doc/COW.md`): private frames are shared, counted in
  `memory::refs`. **Drop a private frame only via `refs::release`** (free it when that returns
  true). **Never write a user page through the HHDM** unless it's freshly allocated or
  `SHARED_LEAF`: write through the user address (copyout), so the COW fault (`mm::try_resolve_cow`,
  both rings) copies it first. The frame allocator lock is never held across a sleep.
- **W^X** (`THREAT_MODEL.md` §3.3): every new mapping is `NO_EXECUTE` (`cpu::nx::no_execute()`)
  unless it holds code; nothing is writable and executable. `memory::wx` audits the kernel at boot
  and after the modules load (`[wx]` lines must say none). User `PROT_WRITE|PROT_EXEC` is
  `ENOTSUP` unless `wxneeded` (`PT_OXIDEBSD_WXNEEDED`, `ld.lld -z wxneeded`) on a `wxallowed` mount.
- User leaves carry software bits: `SHARED_LEAF`, `CACHED_LEAF`, `PROT_NONE_LEAF` (non-present,
  keeps its frame), `MAY_WRITE_LEAF`, `COW_LEAF`, `FILE_LEAF` (non-present, **no** frame: a page
  cache page not filled yet, entry id + file page in its address bits).
- **File mappings are demand-paged** (`OxideBSD-doc/DEMANDPAGE.md`): exec and `mmap` write
  `FILE_LEAF` entries; the fault fills them from the disk through the entry's block map, never
  through oxfs. A new page table walk must handle `FILE_LEAF` (fork copies it, munmap forgets it,
  mprotect/mlock fill it first). **A fault in a copy routine must never sleep or wait**: the
  interrupted code may hold any spin lock (syscalls do copy in under the process table's lock). **A page-table walk must not treat a non-`USER_ACCESSIBLE`
  user-range entry as kernel-owned**; a non-present leaf may still own a frame.

## Syscall ABI (`sys/syscall/`)

Native, BSD-flavoured, not Linux-compatible. Number in `RAX`, args in `RDI`/`RSI`/`RDX`/`R10`.
**Carry flag** signals failure (`CF=1`, positive errno in `RAX`). Handlers registered with
`oxidebsd_register_syscall`; a handler returns `i64` (negative = `-errno`). Unregistered numbers
log `unrecognized syscall number N` and return `ENOSYS`.

- **Picking a new number**: check `sys/syscall/` and module sources for the current highest.
  Invented numbers go at `471`+ (permanently collision-free with this frozen musl `v1.2.6`), or
  above the highest assigned. **Also check the `__NR_*` macro name** against
  `external/mit/musl/arch/x86_64/bits/syscall.h.in`: a duplicate name silently wins by textual
  order. Never write a literal `__NR_` in a comment in that file.
- **errno values must match musl's `bits/errno.h`**, not FreeBSD's.
- New syscalls go in a dedicated module, not `native_abi`. OxideBSD invents its own numbers and
  semantics rather than copying FreeBSD's.
- Matching a number isn't enough: argument shapes differ (length-prefixed paths/argv, `RawAtPath`
  for `*at()`, packed mmap flags). Audit the musl call site.
- Hand-written musl asm stubs (`vfork.s`, `clone.s`, `__unmapself.s`, ...) bypass both the number
  remap and the carry-flag conversion: patch them directly.
- If a remapped syscall has a `*64` sibling (`getdents64`, `stat64`, ...), remap both.
- GDT order is forced by `SYSRETQ`: kernel code, kernel data, placeholder, user data, user code,
  TSS. `Star::write` panics if it regresses.
- No automatic stack switch on `SYSCALL`: `gdt::CURRENT_RSP0` names the current kernel stack.
- **`SYSRETQ` takes `RIP` from `RCX` at execution time**: any async redirect of a ring-3 frame
  must restore `RCX`/`R11` through the two-stage trampoline, not clobber them.
- **A call that takes a caller-chosen range** (`munmap`, `mprotect`, `mlock`, file sizes) checks it
  against `[VM_MINUSER, VM_MAXUSER)` first (canonical ends are not enough: the hole between them
  panics `VirtAddr`) and visits only what exists (`address_space::next_leaf`, the map, block
  pointers), never every page or block of it: the range may be 100 TiB.
- **Allocate nothing sized by a file's length or offset** (sparse files make them anything): kernel
  buffers, frame lists and cache preloads cover only pages used, bounded, failing with `ENOMEM`.
- **Interrupts are masked for a whole syscall (`SFMASK`).** Inside a syscall: never `hlt()`,
  never gate on `ticks()` (frozen); bound busy-waits with `sys/cpu/tsc.rs` and `spin_loop()`.
  Anything waiting on an interrupt-driven event (tty input, IRQ-woken devices) must block via the
  scheduler, which re-enables interrupts; spinning makes the event impossible.
- IDT gates reachable from ring 3 via `int n` need `DPL = Ring3`.
- **The entry area** (`cpu::entry`): anything a ring-3 trap or `syscall` touches before reaching
  Rust, or after leaving it, goes in `.text.entry*`/`.data.entry*` (KPTI maps only those);
  `entry::check` panics at boot otherwise. Ring-3 traps land on `ENTRY_STACK` (fixed `TSS.RSP0`).
- The NMI handler takes no locks (it only counts): an NMI can interrupt any lock holder.
- **UEFI runtime calls** (`efirt`, `OxideBSD-doc/EFIRT.md`) run on a page table of their own with
  the firmware mapped one to one; ring-0 trap handlers ask `efirt::fixup_fault` before anything
  else (COW/demand paging must not try to resolve a firmware fault). Never call one from
  interrupt context or holding a spin lock.
- **KPTI** (`cpu::pti`, `THREAT_MODEL.md` §3.4): on for Intel without RDCL_NO, off otherwise;
  `pti=`/`kpti=`/`meltdown=` on|off override, `vm.pmap.pti`/`machdep.kpti`/`hw.meltdown` report it.
  Each `AddressSpace` gets a second (user) L4 mapping only the entry area plus its user half
  (mirrored lazily on fault, `mirror_user_l4`); the trap/syscall entry+exit asm switches CR3 when
  `PTI_ON`. NMI/#DF/#MC use `trap_common_paranoid` (save/restore CR3). With PCID (CPUID.1:ECX[17])
  the kernel table runs on PCID 1 kept across a syscall (entry sets CR3's no-flush bit) and the
  user table on PCID 2 flushed on every ring-3 return -- so no `.flush()` site needs PCID
  awareness; without PCID each switch flushes the whole TLB (fallback).
- Wire structs duplicated in `regress/*` crates (siginfo, ucontext, ...) must be updated together
  with the kernel copy.

## Kernel modules (`sys/module.rs`)

- Built with `cargo rustc --emit=obj` then `rust-lld -r --gc-sections -u module_init` (the gc is
  mandatory). `RUSTFLAGS="-C relocation-model=static -C code-model=kernel"`.
- Module code may use `alloc` and `core::fmt` by depending on `lib/libkern-mod` (`use kern_mod as
  _;`): a global allocator over the kernel heap (1/8 of RAM, 8 MiB at 64 MB), charged per module
  (`kern.module.<name>.alloc`). An infallible allocation that fails is a module panic: use
  `try_reserve` and return `ENOMEM` where a call can fail. **Never hand out `&'static mut` into a
  growable `Vec`** (it moves): grow in boxed chunks. Large boot-time pools still come from
  `oxidebsd_module_alloc_zeroed` inside `module_init`.
- A `static mut` written but never read through a syscall-reachable path can be optimised away.
- `serial_println!` can't take implicit `{name}` captures.
- A module panic is fatal to the call; oxfs's panic reboots.
- **File systems are VFS types** (`OxideBSD-doc/VFS.md`): a module registers a static `VfsConf`
  with `oxidebsd_vfs_register` and calls `oxidebsd_module_serialize` (the giant lock); the
  interface types live in `lib/libvfs` (crate `vfs_if`), shared with the kernel: never duplicate
  them. The root mounts when its type (`/boot/fsconf`, else `oxfs`) registers; devfs and procfs
  mount on `/dev` and `/proc` when theirs does. Path calls are the kernel's
  (`kern::vfs_syscalls`): a file system never sees a path, only components (`vop_lookup`).
- **Kernel code calling a vnode operation holds the giant lock** (`fslock::Giant`; the `vop_*`
  wrappers in `kern::vnode_if` take it). **The last `vrele` can enter a file system**: from a
  context holding a spin lock (the process table, as a process is reaped) use
  `vfs_subr::vrele_deferred`.
- A type neither `VFCF_SYNTHETIC` nor `VFCF_FROM_VNODE` gets its device from `nmount`, which
  opens the disk node `from` names (`MountArgs::dev`); one mount per device. devfs's `v_rdev` is
  musl's full `makedev` encoding (`vfs_if::makedev`/`major`/`minor`; never `<< 8`).
- msdosfs's format is `lib/libmsdosfs` (shared with makefs, newfs_msdos, fsck_msdosfs); FAT times
  are local (`kern.utc_offset`, `adjkerntz(8)`). Its bio hook orders writes data, then FAT, then
  directories; anything freeing clusters writes the entry naming them first.
- Modules talk only to the kernel, never to each other. `sys/fs/fd.rs` is the shared fd registry:
  `(tgid, fd) -> real_fd -> Description` (a `struct file`: static `FileOps` table, data, `f_flag`,
  offset). A new kind of file is one `#[repr(C)] static FileOps` (null entry = kernel default),
  made with `finstall`/`oxidebsd_finstall(real_fd, &OPS, data, oflags)`, which returns the user fd.
  The kernel checks the access mode and keeps a `DFLAG_SEEKABLE` file's offset (`FOF_NEXTOFF` vs
  `pread`'s `FOF_OFFSET`); close/lseek/fstat/ioctl/ftruncate/fsync go through the table. An open
  the kernel makes for itself goes inside `fd::kernel_open` (no fd; `release` the handle).

## Processes, scheduling, threads (`sys/process/`)

- Process table is `Mutex<BTreeMap<Pid, Box<Process>>>`; the `Box` is load-bearing. **Drop the
  table lock before `scheduler::schedule()`.**
- **Every blocking `schedule()` call site must loop and re-check its wake condition**: `SIGCONT`
  and other cross-process wakes can make a process `Ready` early. New force-wake mechanisms need an
  audit of all call sites.
- Blocking follows check-before-block / re-check-after-wake. EINTR decisions use
  `signals::has_interrupting_signal` (ignored signals don't interrupt).
- Ring-3 preemption only (checked via interrupted CS RPL); 4-tick quantum. **Timer EOI before
  `schedule()`.** An IRQ handler may only call `schedule()` when it interrupted ring 3.
- Per-process `FXSAVE`/`FXRSTOR` and `fs_base` are restored on every switch.
- `do_execve` builds everything before touching the caller, so failure leaves it intact.
- `wait4` status is `wait(2)`-encoded (exit status shifted into bits 8-15; signal deaths not).
- Threads: `Process::tgid`, `ThreadGroupShared` (`Arc<Mutex<>>`: cwd, root, umask, ids, brk,
  sigactions, ...). fd table is keyed by `tgid`; `do_clone` must not call `fork_inherit`.
  Group-killing signals go through `terminate_thread_group` (leader last). `exit` is
  `SYS_EXIT_GROUP`.
- Private futexes key on `(tgid, addr)`; shared ones on physical address only for `SHARED_LEAF`
  pages (a private page's frame changes at its COW copy).
- Orphans reparent to pid 1.
- **Kernel threads** (`OxideBSD-doc/KTHREAD.md`, `kern_kthread`, `kern_synch::tsleep`,
  `subr_taskqueue`) are table entries with tgid 0 (`process::is_kernel_thread`), never leaders: a new
  walk or by-id call on the table must decide what it does with them (EPERM, skip, `/proc/0`).
- Kernel stack floor 128 KiB.

## Signals, ttys, time

- Saved signal contexts are kernel-held (`Process::signal_stack`, capped): GPRs, FPU/SSE state. A new
  piece of machine state a handler can change must be saved there too, never trusted from user memory.
- Signals `1..=64`; `32..=34` are valid kernel-side. Delivery at syscall exit and from
  `sigreturn` (chaining). Faults deliver via `force_fault_signal` (ignores the blocked mask) and
  the trampoline at `0x1FFF_FFFF_F000` + `SYS_FAULT_PUMP`. Ring-0 faults reboot.
- `sys/tty`: each terminal is a `Tty` with its own termios and line discipline; `ttyv0` is the
  console. Spec and status: `OxideBSD-doc/TTY.md` §10. The keyboard sends CR for Enter
  (`normalize_enter_key`; Ctrl+J stays LF), DEL for Backspace, Linux-console escape sequences.
- `sys/console/vga.rs`'s CSI parser silently drops unknown sequences; a garbled curses screen
  usually means a missing CSI final byte.
- A console `write` costs ~1 ms: utilities that print a lot must batch (`oxlibc::io::BufWriter`).
- PIT at 100 Hz is the tick. HPET is a counter-only overlay (no interrupts). `CLOCK_REALTIME` is
  RTC-calibrated once, then tick-derived; use it (not raw CMOS reads) for timestamps.
- sysctl: `OxideBSD-doc/SYSCTL.md`. Kernel prints also go to the msgbuf.

## oxfs and disks (`sys/modules/oxfs`, `sys/drivers/`)

- Fixed block pool (`NUM_BLOCKS`, `NAME_MAX=255`, ...); inodes live in a growable inode file
  (`InodeTable`), freed by `maybe_release` once no name and no vnode of it in use remain.
  **Kernel code that keeps a file holds its vnode** (`vref`, or `vhold` for memory only; a
  content ID is the vnode of `vfs_vnops::object_vp`), never an inode number: a file system frees
  what no vnode uses, and recycles the vnode (`oxidebsd_vfs_recycle`) before an ID is reused.
  Changing anything in the on-disk layout **must bump `SUPERBLOCK_VERSION`** (mount checks, else
  reformats).
- Only `write_block`, `write_inode`, `set_block_used` touch the backing pools (write-through
  persistence). Inodes are serialized by `pack_inode`/`unpack_inode`, never transmuted.
- **A file's contents change only through `vop_write`/`vop_setattr`/`vop_allocate`** (the
  `kern::vnode_if` wrappers), which retire its page cache entry first (`pagecache::changed`), or
  the cache (`sys/memory/pagecache.rs`, `OxideBSD-doc/PAGECACHE.md`) keeps mapping the old pages
  into new execs. Cached pages are `SHARED_LEAF | CACHED_LEAF`, read-only.
- **RAM rule: never require more than 64 MB**, boot and console install, forever (user, 2026-10-14);
  UEFI is exempt only if OVMF itself needs more. `ram_floor_boot` boots at 64 MB and fails on any
  `[fault]` or failed rc service, not just panics. Under UEFI that takes our Limine fork's
  `LIMINE_FIRMWARE_RESERVE_MIB` (set in `build.rs`) and `memory::reclaim_bootloader_memory`, run
  first, before any driver (it makes free runs); boot responses read after boot are cached first
  (`boot::snapshot`). **Contiguous memory (DMA) only from `memory::allocate_contiguous`**
  (`DmaBuffer::alloc`), never by hoping consecutive `allocate_frame` calls line up. `install_disk`
  boots an installed disk at 64 MB on both firmwares. **Never add a Limine `ExecutableFileRequest`**:
  the fork frees the kernel's file only without one, and the install medium's mfsroot needs that
  room at 64 MB under UEFI with a partitioned disk (`install_beside`). The fork also reads the kernel
  file *in place* (one copy, not file + image): keep the kernel a static `ET_EXEC` whose `PT_LOAD`
  offsets track their addresses page for page, or it loads the old way and 64 MB UEFI breaks.
- **The kernel never formats or seeds** (RAM_FLOOR.md §4): the system is `target/images/disk.img`,
  built by `build_install.rs` (makefs/mkimg, fsck'd at build). Tests boot a fresh copy; the dev
  disk `target/oxfs_disk.img` is replaced when the sets' contents change (`OXIDEBSD_KEEP_DISK=1`
  keeps it), and may be deleted to get a fresh one.
- New mount options go through `kern::vfs_syscalls::oxidebsd_sys_nmount` as `MNT_*` flags on the
  `struct mount`, read where they apply (exec: `vfs_vnops::exec_setid`).
- `/dev` is devfs (`OxideBSD-doc/DEVFS.md`): built every boot from the kernel's device registry
  (`sys/fs/devfs.rs`). **A new device registers with `make_dev`/`oxidebsd_make_dev`**, never by
  seeding a node; every device node opens through `oxidebsd_dev_open` by number.
- Device events (`OxideBSD-doc/DEVD.md`, `/dev/devctl`): `kern::subr_devctl::event(verb, class)
  .field(..).post()`; `make_dev`/`destroy_dev` and the disk registry already post theirs. Never post
  from an interrupt handler or under the process table's lock (it wakes the reader through it).
- A new installed file goes in `distrib/install.mtree`, and its set in `distrib/sets/lists/*`
  (the build fails on an unlisted path). Modes: `0755` only for ELFs and `#!` scripts (the
  default).
- Disks: a registry (`drivers::disk`, INSTALLER.md §5): virtio-blk, IDE (ATA DMA per channel,
  LBA48; ATAPI CDs), AHCI (`sata<C>.<P>[.<M>]`, named by port, not a counter), virtio-scsi (`scsi0` = the boot ISO under QEMU), named by bus; minors
  `unit << 8 | partition`. SCSI commands live in `drivers::scsi` over a `Transport`. The block
  layer is 512-byte; `disk` translates for 2048 (CD) / 4096 sectors. Root from fsconf.
  `no-ata` protects real hardware from being formatted.
- **Partition tables are `lib/libpart`'s** (the kernel's reader, mkimg, gpart, the installer): never
  parse or write GPT/MBR by hand. A changed table is reread on `DIOCRESCAN` or a whole disk's
  last writer closing it (`drivers::disk::rescan`), deferred while a partition is in use.
- **Take the giant lock before a disk driver's lock** (raw devices and AHCI's hot plug task do): a
  transfer under the giant lock sleeps holding the driver's spin lock, and anything spinning on it
  then never lets the sleeper run. AHCI hot plug retires a drive (`drivers::disk::retire`: gone
  first, then forced unmounts); `debug.disk.unplug=<name>` does it in software.
- rtl8139 DMA is 32-bit: its RX ring is `allocate_contiguous(.., below_4g)`.

## Porting (musl, BusyBox, std, C/C++)

- **musl** (`external/mit/musl`, fork branch `oxidebsd` on tag `v1.2.6`): patched to speak this
  ABI. Update by committing on that branch, pushing, then `git add external/mit/musl`. Known,
  accepted stock-musl bugs (stale-tid UAF in pthread_*, async-cancel deadlock) are not ours.
- **BusyBox** (`external/gpl2/busybox`, `1_38_0`, no patches): one multi-call dynamic PIE,
  `/usr/libexec/busybox`, hard-linked once per applet (it dispatches on `argv[0]`); `build_busybox`
  asserts `NUM_APPLETS` equals the roster (`build_busybox.rs`, `OxideBSD-doc/BUSYBOX_APPLETS.md`).
  `/bin/sh` runs autoconf `configure` (bmake's on target, nano/ncurses on the host match dash).
- **std target** (`external/mit/rust` + libc fork): reuses `sys::pal::unix`. A mysterious
  `ENOTTY`/`ENOSYS` from a std program is usually a hardcoded `target_os` allowlist in std missing
  `oxidebsd` (`ioctl` only handles tty requests on tty fds).
- **Rust crates using OpenSSL** (`openssl`/`openssl-sys`, unpatched): build with `OPENSSL_DIR` =
  `target/openssl/root/usr` and `CC_x86_64_unknown_oxidebsd` = `toolchain/bin/x86_64-unknown-
  oxidebsd-cc` (`openssl-rs-smoke`).
- **PIE binaries** (`lib/oxlibc`, `bin/*`, `build_pie_crate_at`) must have zero relocations
  (checked at build): `panic=immediate-abort`, `location-detail=none`, symbol addresses via
  `asm!("lea ...")`, no `core::fmt`, no tables of slices, no `-T` linker script.
- **Clang/LLVM** (`external/apache2/llvm`, `llvmorg-23.1.8`, see its `VENDOR_NOTES.md`):
  `Triple::OxideBSD` toolchain driver; lld's `-m elf_x86_64_oxidebsd` emulation (OxideBSD's
  program header types, `0x6f78xxxx`). `build.rs` rebuilds on `clang/lib/Driver` and `lld/ELF`. The on-target toolchain's configure-args stamp and musl
  `libc.a` mtime decide relinks.
- **GCC 16 / binutils** (`external/gpl3/*`, GMP/MPFR/MPC in `external/lgpl3`; `OxideBSD-doc/GCC.md`):
  `scripts/build_gcc_toolchain.sh` via `build_gcc.rs` (cross in `toolchain/gcc`, native staged in
  `target/gcc/stage`); a stage rebuilds only when a file in `GCC_SOURCE_STAMPS` changes. `libstdc++`
  is static; `/lib/libgcc_s.so.1` stays LLVM's libunwind. Compilers need the `comp` set (headers, crt).
- ncurses (`lib/ncurses`), bmake (`usr.bin/make`) are committed trees; nano, OpenVi, ninja are
  forks on `oxidebsd` branches. Make variable precedence matters: see `build_nvi`/`build_nano`.
- Placement: `/bin` vs `/usr/bin` per `hier(7)`; per-binary inventory in `OxideBSD-doc/HIER.md`.
  Root `PATH` includes `/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/...`.

## Networking (`sys/net`, `sys/netinet`, `sys/kern/uipc_*.rs`)

- BSD layout; spec `OxideBSD-doc/UNIX.md`. Protocols never block: they return `EAGAIN` and the
  socket layer waits via `net::wait_for_change`.
- Interfaces `lo0` (127.0.0.1/8) and `rl0` (10.0.2.15/24) are static (`sys/net/ifnet.rs`);
  `ifnet::route` picks interface, next hop and source. Loopback output is queued (`if_loop`) and
  drained by `net::poll`, never delivered inside the send (protocol locks would re-enter).
- QEMU needs `-accel kvm -accel tcg` or everything runs under TCG.
- A test using sockets, `poll`, or `socketpair` must load the `socket` module.
- Every test that loads `native_abi` also loads `vfs` (close, lseek, fstat, ioctl, every path
  call); file systems load through `kernel_main::load_file_systems` (oxfs, procfs, devfs, tmpfs,
  nullfs), as at boot, never one by one. `/dev/shm` is a tmpfs from `/etc/fstab`; a test using it calls
  `kernel_main::mount_shm_for_tests`.
- TCP is stop-and-wait, fixed MSS. An unaccepted connection is reset after 60 s; `SO_KEEPALIVE` works
  (FreeBSD's times).

## USB (`sys/drivers/usb/`)

Polling xHCI + HID boot keyboard (Surface target has no PS/2). BARs are mapped explicitly
`NO_CACHE` (`xhci.rs`); don't assume HHDM covers MMIO (firmware parks 64-bit BARs above 4 GiB). Feeds the PS/2 decode path via
`feed_synthetic_scancode`. QEMU devices opt-in with `OXIDEBSD_QEMU_USB=1`.

## Dependencies

- `x86_64`: `default-features = false, features = ["instructions"]`. No `extern "x86-interrupt"`:
  every IDT vector enters through `cpu::trap`'s asm stubs and gets a `&mut TrapFrame`.
- `linked_list_allocator`: `default-features = false`, wrapped in local `Locked<T>` over `spin`.
- `pc-keyboard` 0.9: `PS2Keyboard<L, S>`; `add_byte` then `process_keyevent` on one guard.
- `pic8259`/`uart_16550` are deliberately not dependencies.
- `sha2` (`sha2_backend="soft"`) and `chacha20` (`chacha20_backend="soft"`) must avoid SIMD backends: the
  cfgs are in `.cargo/config.toml`, `build.rs` and `scripts/run_multiboot2_kernel.sh`; a new nested kernel build needs both.

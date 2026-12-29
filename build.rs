//! Cross-builds the regression/utility binaries under `regress/`/`usr.bin/` and the kernel modules
//! under `sys/modules/` so `sys/main.rs` can embed them via `include_bytes!(env!(...))`. This keeps
//! `cargo build`/`cargo run`/`cargo test` working with no manual pre-step.
//!
//! Builds into target-dirs of their own (`target/userland`, `target/modules`), not the shared
//! workspace `target/` directory: cargo takes a lock on the target directory for the whole outer
//! build, including while this build script runs, so a nested `cargo build` sharing that same
//! target directory can deadlock waiting for a lock the outer, still-running build already holds.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Prefixes a compiler invocation with `ccache` when it's available on the host, letting
/// BusyBox's own ~232-applet fanout (and the POSIX pilot's own up-to-~1700-file fanout) reuse
/// identical object code across build directories instead of recompiling shared BusyBox-core/
/// musl-static-lib content from scratch every time. Both already do a real rm-rf-and-rebuild on
/// any musl core change (see `build_busybox`'s doc comment) -- correct for staleness,
/// but it throws away an enormous amount of otherwise-identical recompilation across applets/test
/// files that share the vast majority of their own object code. Detected once via `OnceLock`, not
/// per call site (`Command::new("ccache")` spawning a process per applet/test file at this fanout
/// would itself add real overhead) -- safe to call from the parallel worker pools both `main()`
/// and `build_busybox` already use, since `OnceLock::get_or_init` serializes concurrent
/// first callers. Falls back to the plain compiler, unprefixed, when `ccache` isn't on `PATH` --
/// this is a pure speed optimization, never load-bearing for correctness. Returns the argv prefix
/// (`["ccache", "<compiler>"]` or just `["<compiler>"]`) rather than a single string so callers
/// building a real `Command` don't need to re-split a shell-quoted string; a `make CC=` caller
/// instead wants `.join(" ")` (`make` treats a multi-word `$(CC)` as a shell command prefix
/// inside its own recipe lines, so this is safe to hand it directly).
fn compiler_invocation(compiler: &Path) -> Vec<String> {
    static CCACHE_AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let available = *CCACHE_AVAILABLE.get_or_init(|| {
        Command::new("ccache")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    });
    if available {
        vec!["ccache".to_string(), compiler.display().to_string()]
    } else {
        vec![compiler.display().to_string()]
    }
}

/// Real host parallelism to use for every C-side build fanout (musl's own `make -j`, BusyBox's
/// per-applet worker pool, the POSIX pilot's per-file worker pool). Reads cargo's own `NUM_JOBS`
/// env var -- set by cargo for every build script invocation to whatever job count *this specific
/// build* is actually using (`cargo build -j N`, or a `[build] jobs = N` in `.cargo/config.toml`/
/// `CARGO_BUILD_JOBS`, or the real host core count if the caller never configured one) -- rather
/// than hardcoding a number here: this file is shared/committed, so a fixed cap picked for one
/// contributor's own machine would wrongly under- or over-subscribe everyone else's. A contributor
/// who wants these C-side builds to leave real headroom for other work should set their own `jobs`
/// via one of those normal cargo mechanisms; this just relays whatever that resolves to. Falls back
/// to real host parallelism only if `NUM_JOBS` is somehow absent (a raw `rustc`/non-cargo build).
fn build_jobs() -> usize {
    std::env::var("NUM_JOBS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
}

/// `toolchain/`: the cross compilers that build OxideBSD, kept apart from `target/` so that
/// `cargo clean` leaves them (the host LLVM alone takes hours to build); `scripts/wipe.sh` removes
/// both. Gitignored, laid out like a GNU cross toolchain:
///
/// - `bin/`: `x86_64-unknown-oxidebsd-{cc,gcc,clang,clang++,ld.lld}` and `oxidebsd-rustc-wrapper`
///   (`write_toolchain_bin`, `write_oxidebsd_rustc_wrapper`);
/// - `x86_64-unknown-oxidebsd/`: the sysroot, musl installed with `musl-gcc` (`build_musl_sysroot`);
/// - `rust/sysroot`, `rust/src`: the hybrid Rust sysroot over our rust fork's `library/`
///   (`build_oxidebsd_rust_sysroot`);
/// - `build/`: build trees and stamps: `llvm-host` (host Clang and LLD, and the target's libc++
///   and libunwind), `compiler-rt` (its builtins), `libgcc_s`, `musl-configure.stamp`.
///
/// Things built *for* OxideBSD (the on-target LLVM, ncurses, OpenSSL, OpenPAM, ...) stay in
/// `target/`.
fn toolchain_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("toolchain")
}

/// What this source tree is called in everything we ship (`__FILE__`, panic locations, debug
/// info): never the build machine's own path. C compilers get `file_prefix_map()`; Rust's side is
/// `scripts/rustc-wrapper.sh`. `tools/leakscan.sh` checks the install tree for what got through.
const SOURCE_DIR_IN_IMAGE: &str = "/usr/src/oxidebsd";

/// The `-ffile-prefix-map` option (GCC and Clang) that maps this tree to `SOURCE_DIR_IN_IMAGE`.
fn file_prefix_map() -> String {
    format!("-ffile-prefix-map={}={SOURCE_DIR_IN_IMAGE}", env!("CARGO_MANIFEST_DIR"))
}

/// `toolchain/bin`'s compiler names (see `toolchain_dir`): `cc` and `gcc` are `musl-gcc` (the host
/// GCC with musl's specs), `clang`, `clang++` the host Clang aimed at OxideBSD and the sysroot, and
/// `ld.lld` its linker. Rewritten when their content changes.
fn write_toolchain_bin(musl_sysroot: &Path, llvm_host_build: &Path) {
    let bin = toolchain_dir().join("bin");
    std::fs::create_dir_all(&bin).expect("failed to create toolchain/bin");
    let prefix = "x86_64-unknown-oxidebsd";
    let write_script = |name: &str, script: String| {
        let path = bin.join(name);
        if std::fs::read_to_string(&path).ok().as_deref() != Some(script.as_str()) {
            let _ = std::fs::remove_file(&path);
            std::fs::write(&path, &script).unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
            std::fs::set_permissions(&path, perms).unwrap();
        }
    };
    for name in ["cc", "gcc"] {
        symlink_if_missing(&musl_sysroot.join("bin/musl-gcc"), &bin.join(format!("{prefix}-{name}")));
    }
    for name in ["clang", "clang++"] {
        write_script(
            &format!("{prefix}-{name}"),
            format!(
                "#!/bin/sh\nexec \"{}\" --target={CLANG_TARGET_TRIPLE} --sysroot=\"{}\" {} \"$@\"\n",
                llvm_host_build.join("bin").join(name).display(),
                musl_sysroot.display(),
                file_prefix_map()
            ),
        );
    }
    symlink_if_missing(&llvm_host_build.join("bin/ld.lld"), &bin.join(format!("{prefix}-ld.lld")));
}

// The BusyBox roster and its build, in their own file so that editing this one doesn't rebuild
// BusyBox (`build_busybox.rs`).
include!("build_busybox.rs");

// GCC and GNU binutils, the `gcc` dist set (OxideBSD-doc GCC.md).
include!("build_gcc.rs");

// The install step: dist sets and the system's images (RAM_FLOOR.md §4.3-4.4).
include!("build_install.rs");

/// The index of the system's manual pages (MAN.md §7 in OxideBSD-doc): liboxdoc's makewhatis,
/// built for the host, over a copy of `share/man`. oxfs seeds it as `/usr/share/man/oxdoc.db`,
/// so apropos(1) and man(1)'s lookup by any page name work from the first boot, as the BSDs
/// ship theirs prebuilt. Returns the index's path.
/// `target/boot/fsconf`: etc/fstab compiled by a host build of fsconf_mkdb(8), which the QEMU
/// runner puts on the boot image as `/boot/fsconf` for the kernel to find the root by
/// (OxideBSD-doc `RAM_FLOOR.md` §3.4.5).
fn build_boot_fsconf() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fstab = root.join("etc/fstab");
    println!("cargo:rerun-if-changed={}", fstab.display());
    let target_dir = root.join("target/fsconf-host");
    let status = Command::new(cargo_bin())
        .current_dir(root.join("usr.sbin/fsconf_mkdb"))
        .args(["build", "--release", "--target", "x86_64-unknown-linux-gnu", "--target-dir"])
        .arg(&target_dir)
        .env_remove("CARGO_MANIFEST_DIR")
        .env_remove("CARGO_PKG_NAME")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTFLAGS")
        .env_remove("RUSTC_WRAPPER")
        .status()
        .unwrap_or_else(|e| panic!("failed to run cargo for fsconf_mkdb (host): {e}"));
    if !status.success() {
        panic!("building fsconf_mkdb for the host failed: {status}");
    }
    let out = root.join("target/boot");
    std::fs::create_dir_all(&out).unwrap_or_else(|e| panic!("{}: {e}", out.display()));
    let status = Command::new(target_dir.join("x86_64-unknown-linux-gnu/release/fsconf_mkdb"))
        .arg("-f")
        .arg(&fstab)
        .arg("-o")
        .arg(out.join("fsconf"))
        .status()
        .unwrap_or_else(|e| panic!("failed to run fsconf_mkdb (host): {e}"));
    if !status.success() {
        panic!("fsconf_mkdb {} failed: {status}", fstab.display());
    }
}

fn build_man_index() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let pages = root.join("share/man");
    println!("cargo:rerun-if-changed={}", pages.display());
    let target_dir = root.join("target/liboxdoc-host");
    // From the library's own directory, so its .cargo/config.toml (a host build) applies.
    let status = Command::new(cargo_bin())
        .current_dir(root.join("lib/liboxdoc"))
        .args(["build", "--release", "--bin", "makewhatis-host", "--target-dir"])
        .arg(&target_dir)
        .env_remove("CARGO_MANIFEST_DIR")
        .env_remove("CARGO_PKG_NAME")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTFLAGS")
        .env_remove("RUSTC_WRAPPER")
        .status()
        .unwrap_or_else(|e| panic!("failed to run cargo for makewhatis-host: {e}"));
    if !status.success() {
        panic!("building makewhatis-host failed: {status}");
    }
    let tool = target_dir.join("x86_64-unknown-linux-gnu/release/makewhatis-host");
    // A copy of the pages as they are laid out on the system: `manN/page.N`.
    let stage = root.join("target/man-index");
    let _ = std::fs::remove_dir_all(&stage);
    for dir in std::fs::read_dir(&pages).unwrap_or_else(|e| panic!("{}: {e}", pages.display())).flatten() {
        if !dir.path().is_dir() {
            continue;
        }
        let into = stage.join(dir.file_name());
        std::fs::create_dir_all(&into).unwrap_or_else(|e| panic!("{}: {e}", into.display()));
        for f in std::fs::read_dir(dir.path()).unwrap().flatten() {
            if f.path().is_file() {
                std::fs::copy(f.path(), into.join(f.file_name())).unwrap_or_else(|e| panic!("{}: {e}", f.path().display()));
            }
        }
    }
    // Pages oxfs seeds from vendored trees rather than share/man.
    for (from, section) in [
        ("external/public-domain/tz/tzfile.5", "man5"),
        ("external/public-domain/tz/zic.8", "man8"),
        ("external/public-domain/tz/zdump.8", "man8"),
    ] {
        let from = root.join(from);
        let into = stage.join(section);
        std::fs::create_dir_all(&into).unwrap_or_else(|e| panic!("{}: {e}", into.display()));
        std::fs::copy(&from, into.join(from.file_name().unwrap()))
            .unwrap_or_else(|e| panic!("{}: {e}", from.display()));
    }
    let status = Command::new(&tool).arg(&stage).status().unwrap_or_else(|e| panic!("failed to run {}: {e}", tool.display()));
    if !status.success() {
        panic!("makewhatis-host {} failed: {status}", stage.display());
    }
    stage.join("oxdoc.db")
}

/// Builds Limine from source (`external/bsd/limine`, a fork pinned the same way as musl/busybox:
/// upstream's release tag plus the release tarball's bootstrapped files, so no network is needed)
/// out of tree in `target/limine-build`, then stages the deploy tool and the bootloader stages
/// `scripts/qemu_runner.sh` needs into `target/limine-stage/` -- the runner never reaches into
/// `external/*` itself. Limine 12 stopped publishing the prebuilt `-binary` branch this used to
/// track. `configure` reruns only when its arguments or the source's `version` change; `make`
/// always runs, its own dependency tracking makes a no-op build about a second.
fn build_limine_deploy_tool() {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let limine_dir = Path::new(manifest_dir).join("external/bsd/limine");
    let build_dir = Path::new(manifest_dir).join("target/limine-build");
    let stage_dir = Path::new(manifest_dir).join("target/limine-stage");

    println!("cargo:rerun-if-changed={}", limine_dir.display());

    const CONFIGURE_ARGS: &[&str] = &[
        "--enable-bios",
        "--enable-bios-cd",
        "--enable-uefi-x86-64",
        "--enable-uefi-ia32",
        "--enable-uefi-cd",
    ];
    // What Limine leaves the UEFI firmware before it claims memory (our fork's knob; upstream
    // keeps 64 MiB): OxideBSD must boot in 64 MB of RAM (CLAUDE.md, oxfs and disks).
    const CPPFLAGS_FOR_TARGET: &str = "-DLIMINE_FIRMWARE_RESERVE_MIB=4";
    let version = std::fs::read_to_string(limine_dir.join("version"))
        .unwrap_or_else(|e| panic!("{}/version: {e} (submodule not checked out?)", limine_dir.display()));
    let stamp_contents = format!("{}\n{}\n{}", version.trim(), CONFIGURE_ARGS.join(" "), CPPFLAGS_FOR_TARGET);
    let stamp = build_dir.join("oxidebsd-configure.stamp");
    if std::fs::read_to_string(&stamp).ok().as_deref() != Some(stamp_contents.as_str()) {
        let _ = std::fs::remove_dir_all(&build_dir);
        std::fs::create_dir_all(&build_dir)
            .unwrap_or_else(|e| panic!("failed to create {}: {e}", build_dir.display()));
        let status = Command::new(limine_dir.join("configure"))
            .current_dir(&build_dir)
            .env("CPPFLAGS_FOR_TARGET", CPPFLAGS_FOR_TARGET)
            .args(CONFIGURE_ARGS)
            .status()
            .unwrap_or_else(|e| panic!("failed to run limine's configure: {e}"));
        if !status.success() {
            panic!("configuring limine failed: {status}");
        }
        std::fs::write(&stamp, &stamp_contents)
            .unwrap_or_else(|e| panic!("failed to write {}: {e}", stamp.display()));
    }

    let status = Command::new("make")
        .current_dir(&build_dir)
        .status()
        .unwrap_or_else(|e| panic!("failed to run make for limine: {e}"));
    if !status.success() {
        panic!("building limine failed: {status}");
    }

    std::fs::create_dir_all(&stage_dir)
        .unwrap_or_else(|e| panic!("failed to create {}: {e}", stage_dir.display()));

    // Everything scripts/qemu_runner.sh needs to stage a bootable hybrid BIOS+UEFI ISO: the
    // deploy tool itself (for `limine bios-install`), both CD boot images, `limine-bios.sys`
    // (BIOS boot from a raw/hybrid image), the hard-disk boot code `mkimg -b` installs
    // (scripts/mkbootimg.sh), and the two EFI executables the ISO's `EFI/BOOT/`
    // directory needs for UEFI (x86_64 32- and 64-bit).
    const STAGE_FILES: &[&str] = &[
        "limine",
        "limine-bios.sys",
        "limine-bios-hdd.bin",
        "limine-bios-cd.bin",
        "limine-uefi-cd.bin",
        "BOOTX64.EFI",
        "BOOTIA32.EFI",
    ];
    for name in STAGE_FILES {
        let src = build_dir.join("bin").join(name);
        let dst = stage_dir.join(name);
        std::fs::copy(&src, &dst).unwrap_or_else(|e| {
            panic!(
                "failed to stage {} -> {}: {e}",
                src.display(),
                dst.display()
            )
        });
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build_busybox.rs");
    build_limine_deploy_tool();
    let ring3_smoke_elf_path = build_userland_crate("ring3-smoke", "RING3_SMOKE_ELF_PATH");
    build_userland_crate("fork-exec-smoke", "FORK_EXEC_SMOKE_ELF_PATH");
    // Real-SYSCALL counterparts to the direct-call network smoke tests -- see CLAUDE.md's "Real
    // networking" section for the blind spot these close (every prior network test called kernel
    // handlers as plain Rust functions, never through a genuine SYSCALL with interrupts actually
    // masked).
    build_userland_crate(
        "socketpair-syscall-smoke",
        "SOCKETPAIR_SYSCALL_SMOKE_ELF_PATH",
    );
    build_userland_crate("ping-syscall-smoke", "PING_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("udp-syscall-smoke", "UDP_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("poll-syscall-smoke", "POLL_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("tcp-syscall-smoke", "TCP_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("net-fuzz-syscall-smoke", "NET_FUZZ_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("syscall-fuzz-smoke", "SYSCALL_FUZZ_SMOKE_ELF_PATH");
    build_userland_crate("proc-smoke", "PROC_SMOKE_ELF_PATH");
    build_userland_crate("itimer-syscall-smoke", "ITIMER_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("uid-syscall-smoke", "UID_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("mmap-syscall-smoke", "MMAP_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate(
        "oxfs-persistence-syscall-smoke",
        "OXFS_PERSISTENCE_SYSCALL_SMOKE_ELF_PATH",
    );
    build_userland_crate("mount-syscall-smoke", "MOUNT_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("session-syscall-smoke", "SESSION_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("needs-syscall-smoke", "NEEDS_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("needs-syscall2-smoke", "NEEDS_SYSCALL2_SMOKE_ELF_PATH");
    build_userland_crate("clang-syscall-smoke", "CLANG_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("clangxx-syscall-smoke", "CLANGXX_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate(
        "std-hello-oxidebsd-syscall-smoke",
        "STD_HELLO_OXIDEBSD_SYSCALL_SMOKE_ELF_PATH",
    );
    build_userland_crate(
        "std-process-fs-oxidebsd-syscall-smoke",
        "STD_PROCESS_FS_OXIDEBSD_SYSCALL_SMOKE_ELF_PATH",
    );
    build_userland_crate(
        "std-thread-net-signal-oxidebsd-syscall-smoke",
        "STD_THREAD_NET_SIGNAL_OXIDEBSD_SYSCALL_SMOKE_ELF_PATH",
    );
    build_userland_crate("access-syscall-smoke", "ACCESS_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate(
        "pipe-backpressure-syscall-smoke",
        "PIPE_BACKPRESSURE_SYSCALL_SMOKE_ELF_PATH",
    );
    build_userland_crate("dynlink-syscall-smoke", "DYNLINK_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("pie-aslr-driver", "PIE_ASLR_DRIVER_ELF_PATH");
    build_userland_crate(
        "native-bin-syscall-smoke",
        "NATIVE_BIN_SYSCALL_SMOKE_ELF_PATH",
    );
    build_userland_crate(
        "sa-siginfo-syscall-smoke",
        "SA_SIGINFO_SYSCALL_SMOKE_ELF_PATH",
    );
    build_userland_crate(
        "getrandom-syscall-smoke",
        "GETRANDOM_SYSCALL_SMOKE_ELF_PATH",
    );
    build_userland_crate("sysinfo-syscall-smoke", "SYSINFO_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("usermem-syscall-smoke", "USERMEM_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("wx-syscall-smoke", "WX_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("cow-syscall-smoke", "COW_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("oom-syscall-smoke", "OOM_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("trap-syscall-smoke", "TRAP_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("meltdown-poc", "MELTDOWN_POC_ELF_PATH");
    build_userland_crate(
        "sigaltstack-syscall-smoke",
        "SIGALTSTACK_SYSCALL_SMOKE_ELF_PATH",
    );
    build_userland_crate("pause-syscall-smoke", "PAUSE_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate(
        "sigsuspend-syscall-smoke",
        "SIGSUSPEND_SYSCALL_SMOKE_ELF_PATH",
    );
    build_userland_crate(
        "posix-timer-syscall-smoke",
        "POSIX_TIMER_SYSCALL_SMOKE_ELF_PATH",
    );
    build_userland_crate("mq-syscall-smoke", "MQ_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("sysv-msg-syscall-smoke", "SYSV_MSG_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("sysv-sem-syscall-smoke", "SYSV_SEM_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("sysv-shm-syscall-smoke", "SYSV_SHM_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("sig-syscall-smoke", "SIG_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate(
        "rt-signal-syscall-smoke",
        "RT_SIGNAL_SYSCALL_SMOKE_ELF_PATH",
    );
    build_userland_crate(
        "posix-conformance-driver",
        "POSIX_CONFORMANCE_DRIVER_ELF_PATH",
    );
    build_userland_crate("clock-syscall-smoke", "CLOCK_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("sched-syscall-smoke", "SCHED_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("clone-syscall-smoke", "CLONE_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("pthread-syscall-smoke", "PTHREAD_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("at-syscall-smoke", "AT_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("socket-syscall-smoke", "SOCKET_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("sysctl-syscall-smoke", "SYSCTL_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("kmod-alloc-syscall-smoke", "KMOD_ALLOC_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("pagecache-syscall-smoke", "PAGECACHE_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("vfork-syscall-smoke", "VFORK_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("ipc-tools-syscall-smoke", "IPC_TOOLS_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("serial-input-syscall-smoke", "SERIAL_INPUT_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("ppoll-syscall-smoke", "PPOLL_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("fd-syscall-smoke", "FD_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("tty-syscall-smoke", "TTY_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("ninja-syscall-smoke", "NINJA_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("gcc-syscall-smoke", "GCC_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("sh-syscall-smoke", "SH_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("rc-syscall-smoke", "RC_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("syslog-syscall-smoke", "SYSLOG_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("cron-syscall-smoke", "CRON_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("bin-syscall-smoke", "BIN_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("tz-syscall-smoke", "TZ_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("kern-syscall-smoke", "KERN_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("leak-check-syscall-smoke", "LEAK_CHECK_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("msdosfs-syscall-smoke", "MSDOSFS_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("fsfuzz-syscall-smoke", "FSFUZZ_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("cd9660-syscall-smoke", "CD9660_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("openssl-syscall-smoke", "OPENSSL_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("loopback-syscall-smoke", "LOOPBACK_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("devfs-syscall-smoke", "DEVFS_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("efirt-syscall-smoke", "EFIRT_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("sem-open-syscall-smoke", "SEM_OPEN_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate(
        "pthread-cancel-crash-smoke",
        "PTHREAD_CANCEL_CRASH_SMOKE_ELF_PATH",
    );
    build_userland_crate(
        "pshared-cond-crash-smoke",
        "PSHARED_COND_CRASH_SMOKE_ELF_PATH",
    );
    // Phase 1 verification for the fbdoom/doomgeneric port's own new kernel primitives -- see
    // these two crates' own module doc comments.
    build_userland_crate("fb-mmap-syscall-smoke", "FB_MMAP_SYSCALL_SMOKE_ELF_PATH");
    build_userland_crate("keyevent-syscall-smoke", "KEYEVENT_SYSCALL_SMOKE_ELF_PATH");
    // A real standalone userland utility (embedded into oxfs's own /bin below, not a test) --
    // same category as ring3-smoke/musl-smoke above, not a BusyBox applet. Lists OxideBSD's own
    // loaded kernel modules by reading the real /proc/modules this pass added to sys/modules/oxfs.
    // Lives at `sbin/lsoxmod`, not `regress/`, like every other userland crate -- it's a real
    // BSD-shaped utility, not test infrastructure.
    let lsoxmod_elf_path = build_pie_crate_at("sbin/lsoxmod", "LSOXMOD_ELF_PATH");

    build_module_crate("hello", "HELLO", &[]);
    build_module_crate("native_abi", "NATIVE_ABI", &[]);
    build_module_crate("posix_compat", "POSIX_COMPAT", &[]);
    build_module_crate("signal", "SIGNAL", &[]);
    build_module_crate("clock", "CLOCK", &[]);
    build_module_crate("socket", "SOCKET", &[]);
    build_module_crate("sysctl", "SYSCTL", &[]);
    build_module_crate("procctl", "PROCCTL", &[]);
    build_module_crate("vfork", "VFORK", &[]);
    build_module_crate("vfs", "VFS", &[]);
    build_module_crate("alloc_smoke", "ALLOC_SMOKE", &[]);
    build_module_crate("kthread_smoke", "KTHREAD_SMOKE", &[]);

    // ring3-smoke is a real, already-working fork+execve+wait target -- see CLAUDE.md's
    // process/scheduler section. Also embedded into oxfs below.
    let musl_sysroot = build_musl_sysroot();
    write_syscall_names();

    // The host cross compiler and the target's C++ runtime and libunwind (see the Clang/LLVM
    // comment further down), early: /lib/libgcc_s.so.1, which every dynamically linked Rust
    // program needs, is built from that libunwind.
    vendor_linux_uapi_headers(&musl_sysroot);
    let llvm_host_build = build_llvm_host_toolchain();
    build_llvm_target_runtimes(&llvm_host_build, &musl_sysroot);
    let libgcc_s_path = build_libgcc_s(&musl_sysroot, &llvm_host_build);
    install_libunwind_in_sysroot(&musl_sysroot, &llvm_host_build);
    write_toolchain_bin(&musl_sysroot, &llvm_host_build);
    let libc_so_path = musl_sysroot.join("lib/libc.so");

    // musl-smoke is a first real (patched) musl static binary -- see CLAUDE.md's musl section.
    // Also embedded into oxfs below.
    let musl_smoke_elf_path = build_c_pie(&musl_sysroot, "musl-smoke");

    // The real thing: OxideBSD's own x86_64-unknown-oxidebsd target (genuinely reports
    // target_os = "oxidebsd", not borrowed Linux identity) -- see `regress/std/
    // std-hello-oxidebsd/src/main.rs`'s own doc comment and `build_std_oxidebsd_userland_crate`'s
    // for the real, disclosed ~40s-per-build cost (a genuine std/core/alloc recompile every time,
    // no prebuilt std exists for a brand-new custom target). Also embedded into oxfs below.
    let std_hello_oxidebsd_elf_path = build_std_oxidebsd_userland_crate(
        "regress/std/std-hello-oxidebsd",
        "OXFS_STD_HELLO_OXIDEBSD_ELF_PATH",
        &musl_sysroot,
    );

    // v0.3.0's "first real std consumer" proof -- std::fs + std::process::Command actually
    // driving their own internal fork+execve+waitpid, not just runtime startup/shutdown. See
    // regress/std/std-process-fs-oxidebsd/src/main.rs's own doc comment.
    let std_process_fs_oxidebsd_elf_path = build_std_oxidebsd_userland_crate(
        "regress/std/std-process-fs-oxidebsd",
        "OXFS_STD_PROCESS_FS_OXIDEBSD_ELF_PATH",
        &musl_sysroot,
    );

    // Extends the real std consumer proof into std::thread, signals, and std::net -- see
    // regress/std/std-thread-net-signal-oxidebsd/src/main.rs's own doc comment.
    // The kernel's supervision of pid 1 -- see tests/init_respawn_smoke.rs. Spawned by the kernel
    // as pid 1, so a static PIE like /bin/sh; installed for the restarts the kernel reads from disk.
    let init_respawn_smoke_elf_path = build_std_oxidebsd_userland_crate_with_env(
        "regress/std/init-respawn-smoke",
        "INIT_RESPAWN_SMOKE_ELF_PATH",
        &musl_sysroot,
        &[],
        StdLink::StaticPie,
    );

    // Pseudo-terminals -- see tests/pty_syscall_smoke.rs. Spawned by the kernel as pid 1.
    build_std_oxidebsd_userland_crate_with_env(
        "regress/std/pty-smoke",
        "PTY_SMOKE_ELF_PATH",
        &musl_sysroot,
        &[],
        StdLink::StaticPie,
    );
    // Process credentials and set-user-ID exec -- see tests/cred_syscall_smoke.rs. Spawned by the
    // kernel as pid 1 and seeded as /usr/tests/cred/cred-smoke; static like /bin/sh.
    let cred_smoke_elf_path = build_std_oxidebsd_userland_crate_with_env(
        "regress/std/cred-smoke",
        "OXFS_CRED_SMOKE_ELF_PATH",
        &musl_sysroot,
        &[],
        StdLink::StaticPie,
    );
    // /sbin/init's states end to end -- see tests/init_syscall_smoke.rs. Spawned by the kernel as
    // pid 1 and seeded as /usr/tests/init/init-smoke, which init runs again; static like /bin/sh.
    let init_smoke_elf_path = build_std_oxidebsd_userland_crate_with_env(
        "regress/std/init-smoke",
        "OXFS_INIT_SMOKE_ELF_PATH",
        &musl_sysroot,
        &[],
        StdLink::StaticPie,
    );

    let std_thread_net_signal_oxidebsd_elf_path = build_std_oxidebsd_userland_crate(
        "regress/std/std-thread-net-signal-oxidebsd",
        "OXFS_STD_THREAD_NET_SIGNAL_OXIDEBSD_ELF_PATH",
        &musl_sysroot,
    );

    // OxideBSD's own shell (lib/libsh, INIT_SH.md in OxideBSD-doc): /bin/sh, and /sbin/init_sh
    // with the init dialect. Both are std programs over the same core, which neither crate's own
    // directory contains -- watch it explicitly.
    println!(
        "cargo:rerun-if-changed={}",
        Path::new(env!("CARGO_MANIFEST_DIR")).join("lib/libsh/src").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        Path::new(env!("CARGO_MANIFEST_DIR")).join("lib/libsh/Cargo.toml").display()
    );
    // /bin/sh is pid 1 (sys/kernel_main.rs embeds it), so it's a static PIE: it has to start
    // even with a broken dynamic linker or libc.so.
    let sh_elf_path = build_std_oxidebsd_userland_crate_with_env(
        "bin/sh",
        "OXFS_SH_ELF_PATH",
        &musl_sysroot,
        &[],
        StdLink::StaticPie,
    );
    let init_sh_elf_path =
        build_static_std_crate("sbin/init_sh", "OXFS_INIT_SH_ELF_PATH", &musl_sysroot);
    // /sbin/rcorder links libsh too, for service blocks (INIT_SH.md §6).
    let rcorder_elf_path =
        build_static_std_crate("sbin/rcorder", "OXFS_RCORDER_ELF_PATH", &musl_sysroot);
    // /sbin/devd runs its configuration in a libsh shell (DEVD.md §5.2).
    let devd_elf_path = build_static_std_crate("sbin/devd", "OXFS_DEVD_ELF_PATH", &musl_sysroot);
    // The console's settings (INSTALLER.md §7) and partition tables (§8), over lib/libpart.
    let wsconsctl_elf_path = build_static_std_crate("sbin/wsconsctl", "OXFS_WSCONSCTL_ELF_PATH", &musl_sysroot);
    println!("cargo:rerun-if-changed={}", Path::new(env!("CARGO_MANIFEST_DIR")).join("lib/libpart/src").display());
    // lib/libefivar: efivar(8) and efibootmgr(8)'s formats and /dev/efi calls (EFIRT.md §6).
    println!("cargo:rerun-if-changed={}", Path::new(env!("CARGO_MANIFEST_DIR")).join("lib/libefivar/src").display());
    let gpart_elf_path = build_static_std_crate("sbin/gpart", "OXFS_GPART_ELF_PATH", &musl_sysroot);
    // The install medium's tools, crunched into one program (INSTALLER.md §4.3).
    let rescue_elf_path = build_static_std_crate("rescue", "OXFS_RESCUE_ELF_PATH", &musl_sysroot);
    let reboot_elf_path =
        build_static_std_crate("sbin/reboot", "OXFS_REBOOT_ELF_PATH", &musl_sysroot);
    let shutdown_elf_path =
        build_static_std_crate("sbin/shutdown", "OXFS_SHUTDOWN_ELF_PATH", &musl_sysroot);
    // SBIN_: the names BusyBox's sysctl and dmesg used (OXFS_SYSCTL_...) were taken until the
    // roster cut of 2026-09-30.
    let sysctl_elf_path =
        build_static_std_crate("sbin/sysctl", "OXFS_SBIN_SYSCTL_ELF_PATH", &musl_sysroot);
    let dmesg_elf_path =
        build_static_std_crate("sbin/dmesg", "OXFS_SBIN_DMESG_ELF_PATH", &musl_sysroot);
    let update_elf_path =
        build_static_std_crate("sbin/update", "OXFS_UPDATE_ELF_PATH", &musl_sysroot);
    let fsck_elf_path = build_static_std_crate("sbin/fsck", "OXFS_FSCK_ELF_PATH", &musl_sysroot);
    let adjkerntz_elf_path =
        build_static_std_crate("sbin/adjkerntz", "OXFS_ADJKERNTZ_ELF_PATH", &musl_sysroot);
    // fsck_oxfs, the oxfs module and the kernel's partition code share oxfs's on-disk format,
    // lib/liboxfs (RAM_FLOOR.md §4.1).
    println!(
        "cargo:rerun-if-changed={}",
        Path::new(env!("CARGO_MANIFEST_DIR")).join("lib/liboxfs/src").display()
    );
    // makefs's `-t msdos` writer: FAT's on-disk format, lib/libmsdosfs.
    println!(
        "cargo:rerun-if-changed={}",
        Path::new(env!("CARGO_MANIFEST_DIR")).join("lib/libmsdosfs/src").display()
    );
    let fsck_oxfs_elf_path =
        build_static_std_crate("sbin/fsck_oxfs", "OXFS_FSCK_OXFS_ELF_PATH", &musl_sysroot);
    let newfs_oxfs_elf_path =
        build_static_std_crate("sbin/newfs_oxfs", "OXFS_NEWFS_OXFS_ELF_PATH", &musl_sysroot);
    let growfs_elf_path = build_static_std_crate("sbin/growfs", "OXFS_GROWFS_ELF_PATH", &musl_sysroot);
    // fsck_msdosfs and newfs_msdos share FAT's on-disk format with makefs, lib/libmsdosfs.
    let fsck_msdosfs_elf_path =
        build_static_std_crate("sbin/fsck_msdosfs", "OXFS_FSCK_MSDOSFS_ELF_PATH", &musl_sysroot);
    let newfs_msdos_elf_path =
        build_static_std_crate("sbin/newfs_msdos", "OXFS_NEWFS_MSDOS_ELF_PATH", &musl_sysroot);
    let nologin_elf_path =
        build_static_std_crate("sbin/nologin", "OXFS_NOLOGIN_ELF_PATH", &musl_sysroot);
    // mount(8) and umount(8), over nmount(2), replacing BusyBox's under the same oxfs names (pushed
    // after the applets below). Both read /etc/fstab with lib/libfstab.
    println!(
        "cargo:rerun-if-changed={}",
        Path::new(env!("CARGO_MANIFEST_DIR")).join("lib/libfstab/src").display()
    );
    let mount_elf_path = build_static_std_crate("sbin/mount", "NATIVE_MOUNT_ELF_PATH", &musl_sysroot);
    let umount_elf_path = build_static_std_crate("sbin/umount", "NATIVE_UMOUNT_ELF_PATH", &musl_sysroot);
    // /bin utilities rewritten in Rust std, replacing BusyBox's (INIT_WORKPLAN, "still BusyBox").
    // chmod parses modes with lib/libmode, which the helper doesn't watch itself.
    println!(
        "cargo:rerun-if-changed={}",
        Path::new(env!("CARGO_MANIFEST_DIR")).join("lib/libmode/src").display()
    );
    let mknod_elf_path = build_static_std_crate("sbin/mknod", "OXFS_MKNOD_ELF_PATH", &musl_sysroot);
    let ping_elf_path = build_static_std_crate("sbin/ping", "OXFS_PING_ELF_PATH", &musl_sysroot);
    // The network configuration tools: ifconfig(8), route(8), dhclient(8).
    let net_tool_paths: Vec<(&str, PathBuf)> = [
        ("sbin/ifconfig", "OXFS_IFCONFIG_ELF_PATH"),
        ("sbin/route", "OXFS_ROUTE_ELF_PATH"),
        ("sbin/dhclient", "OXFS_DHCLIENT_ELF_PATH"),
    ]
    .into_iter()
    .map(|(dir, var)| (var, build_static_std_crate(dir, var, &musl_sysroot)))
    .collect();
    // The text and archive tools' own libraries (POSIX regular expressions, DEFLATE), which the
    // helper doesn't watch itself.
    for lib in ["lib/libregex/src", "lib/libz/src"] {
        println!("cargo:rerun-if-changed={}", Path::new(env!("CARGO_MANIFEST_DIR")).join(lib).display());
    }
    let std_bin_paths: Vec<(String, String)> = [
        "sleep", "sync", "link", "unlink", "rmdir", "nproc", "kill", "test", "chmod", "touch", "echo", "true", "false",
        "pwd", "cat", "ls", "mkdir", "rm", "cp", "mv", "ln", "realpath", "hostname", "timeout", "dd", "df", "date",
        "stty", "grep", "sed", "ed", "expr", "gzip", "tar", "ps", "pgrep",
    ]
        .iter()
        .map(|name| {
            let env = oxfs_env_var_name(name);
            let elf = build_static_std_crate(&format!("bin/{name}"), &env, &musl_sysroot);
            (env, elf.to_str().unwrap().to_string())
        })
        .collect();
    // System logging (SYSLOG.md in OxideBSD-doc). The helper only watches each program's own
    // src/, so the library they share is watched here.
    println!(
        "cargo:rerun-if-changed={}",
        Path::new(env!("CARGO_MANIFEST_DIR")).join("lib/libsyslog/src").display()
    );
    let newsyslog_elf_path =
        build_std_oxidebsd_userland_crate("usr.sbin/newsyslog", "OXFS_NEWSYSLOG_ELF_PATH", &musl_sysroot);
    let logger_elf_path =
        build_std_oxidebsd_userland_crate("usr.bin/logger", "OXFS_LOGGER_ELF_PATH", &musl_sysroot);
    // protect(1): the OOM killer's per-process adjustment (COW.md §6.3).
    let protect_elf_path =
        build_std_oxidebsd_userland_crate("usr.bin/protect", "OXFS_PROTECT_ELF_PATH", &musl_sysroot);
    // ipcs(1) and ipcrm(1), over the kern.ipc tables (SYSCTL.md §5.2); replaced BusyBox's ipcrm.
    let ipcs_elf_path = build_std_oxidebsd_userland_crate("usr.bin/ipcs", "OXFS_IPCS_ELF_PATH", &musl_sysroot);
    let ipcrm_elf_path = build_std_oxidebsd_userland_crate("usr.bin/ipcrm", "OXFS_IPCRM_ELF_PATH", &musl_sysroot);
    // /sbin/init: embedded in the kernel, which runs it as pid 1 (INIT.md §9.6); static for
    // the same reason as /bin/sh.
    let init_elf_path = build_std_oxidebsd_userland_crate_with_env(
        "sbin/init",
        "OXFS_INIT_ELF_PATH",
        &musl_sysroot,
        &[],
        StdLink::StaticPie,
    );
    // What the kernel runs as pid 1 when init keeps dying (INIT.md §9.4), read from the disk:
    // static for the same reason as /bin/sh.
    let emergency_elf_path = build_std_oxidebsd_userland_crate_with_env(
        "sbin/emergency",
        "OXFS_EMERGENCY_ELF_PATH",
        &musl_sysroot,
        &[],
        StdLink::StaticPie,
    );

    // Getty, login and the account tools (LOGIN.md in OxideBSD-doc). They replace BusyBox's, and
    // keep their env var names, so oxfs seeds them at the same paths. login and passwd link
    // OpenPAM, whose modules are Rust (lib/libpam); every lib/ crate they use is watched here
    // since the helper only watches the program's own src/.
    for lib in ["libpam", "libpwd", "liblogincap", "libgetcap", "libttyent", "libcron"] {
        println!(
            "cargo:rerun-if-changed={}",
            Path::new(env!("CARGO_MANIFEST_DIR")).join("lib").join(lib).join("src").display()
        );
    }
    let openpam_dir = build_openpam(&musl_sysroot);
    let pam_env: &[(&str, &Path)] = &[("OXIDEBSD_LIBPAM_DIR", &openpam_dir)];
    let getty_elf_path =
        build_std_oxidebsd_userland_crate("libexec/getty", "OXFS_GETTY_ELF_PATH", &musl_sysroot);
    let login_elf_path = build_std_oxidebsd_userland_crate_with_env(
        "usr.bin/login",
        "OXFS_LOGIN_ELF_PATH",
        &musl_sysroot,
        pam_env,
        StdLink::Dynamic,
    );
    let passwd_elf_path = build_std_oxidebsd_userland_crate_with_env(
        "usr.bin/passwd",
        "OXFS_PASSWD_ELF_PATH",
        &musl_sysroot,
        pam_env,
        StdLink::Dynamic,
    );
    // sudo-rs (OxideBSD-doc SUDO.md §6): sudo, su and visudo, on OpenPAM like login.
    let sudo_rs = build_std_oxidebsd_userland_bins(
        "external/mit/sudo-rs",
        &[("sudo", "OXFS_SUDO_ELF_PATH"), ("su", "OXFS_SUDO_RS_SU_ELF_PATH"), ("visudo", "OXFS_VISUDO_ELF_PATH")],
        &musl_sysroot,
        pam_env,
        StdLink::Dynamic,
    );
    // cron (CRON.md in OxideBSD-doc) checks each job's account with PAM, as login does.
    let cron_elf_path = build_std_oxidebsd_userland_crate_with_env(
        "usr.sbin/cron",
        "OXFS_CRON_ELF_PATH",
        &musl_sysroot,
        pam_env,
        StdLink::Dynamic,
    );
    // crontab(1) (CRON.md §5) replaces BusyBox's under the same oxfs name (pushed after the
    // applets below), so /usr/bin/crontab is ours even while BusyBox still builds its own.
    let crontab_elf_path =
        build_std_oxidebsd_userland_crate("usr.bin/crontab", "NATIVE_CRONTAB_ELF_PATH", &musl_sysroot);
    let pwd_mkdb_elf_path =
        build_std_oxidebsd_userland_crate("usr.sbin/pwd_mkdb", "OXFS_PWD_MKDB_ELF_PATH", &musl_sysroot);
    let pw_elf_path = build_std_oxidebsd_userland_crate("usr.sbin/pw", "OXFS_PW_ELF_PATH", &musl_sysroot);
    let vipw_elf_path = build_std_oxidebsd_userland_crate("usr.sbin/vipw", "OXFS_VIPW_ELF_PATH", &musl_sysroot);
    let fsconf_mkdb_elf_path =
        build_std_oxidebsd_userland_crate("usr.sbin/fsconf_mkdb", "OXFS_FSCONF_MKDB_ELF_PATH", &musl_sysroot);
    // efivar(8): UEFI variables through /dev/efi (OxideBSD-doc EFIRT.md §6.1).
    let efivar_elf_path = build_std_oxidebsd_userland_crate("usr.sbin/efivar", "OXFS_EFIVAR_ELF_PATH", &musl_sysroot);
    // efibootmgr(8): the firmware's boot entries (EFIRT.md §6.2).
    let efibootmgr_elf_path =
        build_std_oxidebsd_userland_crate("usr.sbin/efibootmgr", "OXFS_EFIBOOTMGR_ELF_PATH", &musl_sysroot);
    build_boot_fsconf();
    // makefs(8) and mkimg(1), on the target as well as the host (RAM_FLOOR.md §4.2.4); makefs
    // reads mtree(5) through lib/libmtree.
    println!(
        "cargo:rerun-if-changed={}",
        Path::new(env!("CARGO_MANIFEST_DIR")).join("lib/libmtree/src").display()
    );
    let makefs_elf_path =
        build_std_oxidebsd_userland_crate("usr.sbin/makefs", "OXFS_MAKEFS_ELF_PATH", &musl_sysroot);
    let mkimg_elf_path = build_std_oxidebsd_userland_crate("usr.bin/mkimg", "OXFS_MKIMG_ELF_PATH", &musl_sysroot);

    // The manual system (MAN.md in OxideBSD-doc): oxdoc(1), man(1) and more(1) over liboxdoc,
    // replacing BusyBox's man, more and less.
    println!(
        "cargo:rerun-if-changed={}",
        Path::new(env!("CARGO_MANIFEST_DIR")).join("lib/liboxdoc/src").display()
    );
    let oxdoc_elf_path = build_std_oxidebsd_userland_crate("usr.bin/oxdoc", "OXFS_OXDOC_ELF_PATH", &musl_sysroot);
    let man_elf_path = build_std_oxidebsd_userland_crate("usr.bin/man", "OXFS_MAN_ELF_PATH", &musl_sysroot);
    let more_elf_path = build_std_oxidebsd_userland_crate("usr.bin/more", "OXFS_MORE_ELF_PATH", &musl_sysroot);
    let apropos_elf_path = build_std_oxidebsd_userland_crate("usr.bin/apropos", "OXFS_APROPOS_ELF_PATH", &musl_sysroot);
    let makewhatis_elf_path =
        build_std_oxidebsd_userland_crate("usr.sbin/makewhatis", "OXFS_MAKEWHATIS_ELF_PATH", &musl_sysroot);
    let man_db_path = build_man_index();
    println!(
        "cargo:rerun-if-changed={}",
        Path::new(env!("CARGO_MANIFEST_DIR")).join("lib/libttyent/src").display()
    );

    // Derisk check for the fbdoom/doomgeneric port -- see regress/float-smoke/main.c's own doc
    // comment.
    let float_smoke_elf_path = build_c_pie(&musl_sysroot, "float-smoke");

    // "Real threading" phases 1-5's own finish line -- see regress/pthread-smoke/main.c's own
    // doc comment.
    let pthread_smoke_elf_path = build_c_pie(&musl_sysroot, "pthread-smoke");
    let at_smoke_elf_path = build_c_pie(&musl_sysroot, "at-smoke");
    let socket_smoke_elf_path = build_c_pie(&musl_sysroot, "socket-smoke");
    let sysctl_smoke_elf_path = build_c_pie(&musl_sysroot, "sysctl-smoke");
    let pagecache_smoke_elf_path = build_c_pie(&musl_sysroot, "pagecache-smoke");
    let vfork_smoke_elf_path = build_c_pie(&musl_sysroot, "vfork-smoke");
    let ipc_tools_smoke_elf_path = build_c_pie(&musl_sysroot, "ipc-tools-smoke");
    let wx_needed_elf_path = build_clang_pie("wx-needed", "wx-needed", &["-Wl,-z,wxneeded"]);
    let wx_plain_elf_path = build_clang_pie("wx-needed", "wx-plain", &[]);
    let tz_smoke_elf_path = build_c_pie(&musl_sysroot, "tz-smoke");
    let kern_smoke_elf_path = build_c_pie(&musl_sysroot, "kern-smoke");
    let leak_smoke_elf_path = build_c_pie(&musl_sysroot, "leak-smoke");
    let ppoll_smoke_elf_path = build_c_pie(&musl_sysroot, "ppoll-smoke");
    let fd_smoke_elf_path = build_c_pie(&musl_sysroot, "fd-smoke");
    let tty_smoke_elf_path = build_c_pie(&musl_sysroot, "tty-smoke");

    // Real cross-process named-semaphore coordination -- see regress/sem-open-smoke/main.c's own
    // doc comment.
    let sem_open_smoke_elf_path = build_c_pie(&musl_sysroot, "sem-open-smoke");

    // Isolated pthread_cancel/5-1.c crash-then-wedge repro -- see regress/pthread-cancel-crash/
    // main.c's own doc comment.
    let pthread_cancel_crash_elf_path = build_c_pie(&musl_sysroot, "pthread-cancel-crash");

    // Isolated pthread_cond_broadcast/1-2.c real-cross-process-stall repro -- see
    // regress/pshared-cond-crash/main.c's own doc comment.
    let pshared_cond_crash_elf_path = build_c_pie(&musl_sysroot, "pshared-cond-crash");

    // Real, on-target `/usr/include`+`/usr/lib` musl runtime tree -- what Clang/LLVM's own
    // on-target `clang`/`ld.lld` links a user's C file against.
    let musl_runtime_manifest_path = write_musl_runtime_manifest(&musl_sysroot);

    // Clang/LLVM: OxideBSD's real on-target C/C++ compiler (see CLAUDE.md's Clang/LLVM port
    // section -- TinyCC, an earlier, simpler on-target compiler, served as this project's first
    // proof that a real on-target compile+link was even possible, and was removed once Clang/LLVM
    // superseded it). A two-stage cross-compile: a host-executable cross compiler
    // (`build_llvm_host_toolchain`) builds the target's own C++ runtime
    // (`build_llvm_target_runtimes`) and then the real, on-target-executable clang+lld
    // (`build_llvm_target_toolchain`) using that same cross compiler. Genuinely slow on a clean
    // checkout (multi-hour).
    let llvm_target_build = build_llvm_target_toolchain(&llvm_host_build, &musl_sysroot);
    let clang_elf_path = llvm_target_build.join("bin/clang-23");
    let lld_elf_path = llvm_target_build.join("bin/lld");
    let clang_runtime_manifest_path = write_clang_runtime_manifest(&llvm_target_build);
    let libcxx_runtime_manifest_path = write_libcxx_runtime_manifest(&llvm_host_build);
    let gcc_manifest_path = write_gcc_manifest(&build_gcc_toolchain(&musl_sysroot));
    let bmake_elf_path = build_bmake(&musl_sysroot);
    let bmake_mk_manifest_path = write_bmake_mk_manifest();
    // `/sbin/zstd`, static, so a set archive can be unpacked before `/usr` exists
    // (RAM_FLOOR.md §4.3.4).
    let zstd_elf_path = build_zstd(
        &musl_sysroot.join("bin/musl-gcc"),
        &["-static-pie"],
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("target/zstd/zstd"),
        Some(&musl_sysroot.join("lib/libc.a")),
    );

    // Real ncurses (vendored at `lib/ncurses`, matching FreeBSD's own base layout -- see
    // CLAUDE.md's ncurses/nano/nvi section), the curses/terminfo library `nano`/`nvi` both link
    // against. Library + headers only for now (see `build_ncurses`'s own doc comment), plus a
    // deliberately minimal compiled terminfo database (`write_ncurses_terminfo_manifest`'s own
    // doc comment).
    let ncurses_sysroot = build_ncurses(&musl_sysroot);
    let ncurses_runtime_manifest_path = write_ncurses_runtime_manifest(&ncurses_sysroot);
    let ncurses_terminfo_manifest_path = write_ncurses_terminfo_manifest();
    // The installer (INSTALLER.md §9), on the install medium's mfsroot only: static, as the
    // mfsroot has no /lib, and drawing with ncurses.
    let ncurses_lib = ncurses_sysroot.join("lib");
    let installer_elf_path = build_std_oxidebsd_userland_crate_with_env(
        "usr.sbin/installer",
        "OXFS_INSTALLER_ELF_PATH",
        &musl_sysroot,
        &[("OXIDEBSD_NCURSES_DIR", &ncurses_lib)],
        StdLink::StaticPie,
    );

    // Time zones (TIMEZONE.md in OxideBSD-doc): the compiled IANA database for
    // /usr/share/zoneinfo, and zic/zdump for the target.
    let tz = build_tz(&musl_sysroot);
    let tzsetup_elf_path =
        build_std_oxidebsd_userland_crate("usr.sbin/tzsetup", "OXFS_TZSETUP_ELF_PATH", &musl_sysroot);

    // OpenSSL (`external/apache2/openssl`): libcrypto/libssl, the legacy provider module, and
    // /usr/bin/openssl, all dynamically linked, plus /etc/ssl/openssl.cnf.
    let openssl = build_openssl(&musl_sysroot);
    let openssl_smoke_elf_path = build_openssl_smoke(&musl_sysroot, &openssl);
    // The openssl crate against it: openssl-sys finds the install through OPENSSL_DIR and probes
    // its headers with the target's C compiler (cc-rs's CC_<target>). Both the static and the
    // shared libraries are there, so it links the shared ones, as everything else does.
    let openssl_usr = openssl.root.join("usr");
    let musl_gcc = musl_sysroot.join("bin/musl-gcc");
    let openssl_rs_smoke_elf_path = build_std_oxidebsd_userland_crate_with_env(
        "regress/std/openssl-rs-smoke",
        "OXFS_OPENSSL_RS_SMOKE_ELF_PATH",
        &musl_sysroot,
        &[("OPENSSL_DIR", &openssl_usr), ("CC_x86_64_unknown_oxidebsd", &musl_gcc)],
        StdLink::Dynamic,
    );
    // syslogd links OpenSSL for TCP and TLS (SYSLOG.md §8.3-8.4), so it's built after it, found as
    // openssl-rs-smoke finds it.
    let syslogd_elf_path = build_std_oxidebsd_userland_crate_with_env(
        "usr.sbin/syslogd",
        "OXFS_SYSLOGD_ELF_PATH",
        &musl_sysroot,
        &[("OPENSSL_DIR", &openssl_usr), ("CC_x86_64_unknown_oxidebsd", &musl_gcc)],
        StdLink::Dynamic,
    );
    // The loopback interface from a program (tests/loopback_syscall_smoke.rs).
    let loopback_smoke_elf_path = build_std_oxidebsd_userland_crate(
        "regress/std/loopback-smoke",
        "OXFS_LOOPBACK_SMOKE_ELF_PATH",
        &musl_sysroot,
    );
    // The trust store (/usr/share/certs, /etc/ssl/certs, /etc/ssl/cert.pem) and certctl(8).
    let certs_manifest_path = build_trust_store();
    let certctl_elf_path =
        build_std_oxidebsd_userland_crate("usr.sbin/certctl", "OXFS_CERTCTL_ELF_PATH", &musl_sysroot);

    // OpenVi (`/bin/vi`) and GNU nano (`/usr/bin/nano`) -- OxideBSD's two real editors, see
    // CLAUDE.md's ncurses/nano/nvi section for the placement/licensing reasoning.
    let vi_elf_path = build_nvi(&musl_sysroot, &ncurses_sysroot);
    let nano_elf_path = build_nano(&musl_sysroot, &ncurses_sysroot);
    let ncurses_progs = build_ncurses_progs(&musl_sysroot);
    let [clear_elf_path, tput_elf_path, tset_elf_path] = ["clear", "tput", "tset"].map(|p| ncurses_progs.join(p));
    // ninja (`usr.bin/ninja`, a fork of ninja-build/ninja) -- the first rung of the clang
    // self-hosting ladder that's pure C++; see `build_ninja`.
    let ninja_elf_path = build_ninja(&llvm_host_build, &musl_sysroot);
    let ninja_src_manifest_path = write_ninja_src_manifest();

    // A real, playable port of Doom (via doomgeneric) -- see `build_doomgeneric`'s own doc
    // comment for the source list, and `external/gpl2/doomgeneric/doomgeneric/doomgeneric_oxidebsd.c`
    // for the backend. `doom1.wad` (the freely-redistributable shareware IWAD) is vendored
    // directly, not built.
    let doom_elf_path = build_doomgeneric(&musl_sysroot);
    let doom1_wad_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("share/games/doom/doom1.wad");

    // A real POSIX conformance baseline: see `OxideBSD-doc/POSIX_COMPLIANCE_CHECKLIST.md`'s own
    // "Verification" section and `sys/modules/oxfs/src/posix_conformance.sh`'s doc comment.
    // Cross-compiled with `musl-gcc` on the host, not compiled on-target -- see
    // `write_posix_test_manifest`'s own doc comment for why.
    let posixtestsuite_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("external/gpl2/posixtestsuite");
    let posix_test_manifest_path = write_posix_test_manifest(&musl_sysroot, &posixtestsuite_dir);

    // Dynamic linking: `libc.so` (which doubles as `ld-musl-x86_64.so.1`, musl's convention)
    // comes from the same musl build as `libc.a`; `write_musl_runtime_manifest` seeds it. The
    // kernel picks the interpreter's runtime placement (`sys/process/lifecycle.rs`'s
    // `INTERP_LOAD_BASE`) at `execve` time. `regress/dynlink-smoke` is a fixed-address `ET_EXEC`
    // at `0x8d00000` (clear of `INTERP_LOAD_BASE`, since both images share one address space);
    // `regress/dynlink-pie-smoke` is a dynamically linked PIE.
    let dynlink_fixture_base: u64 = 0x8d00000;
    let dynlink_smoke_elf_path = build_dynlink_smoke(&musl_sysroot, dynlink_fixture_base);
    let dynlink_pie_smoke_elf_path = build_dynlink_pie_smoke(&musl_sysroot);

    // A real, no-`PT_INTERP` PIE main binary proving the PIE/ASLR loading model -- see
    // `sys/process/aslr.rs`'s own doc comment and `regress/pie-aslr-smoke/src/main.rs`'s module
    // doc comment for the full scenario. `build_pie_crate_at`, not `build_userland_crate`: this
    // one needs the real zero-relocation build gate, not the plain fixed-`ET_EXEC` path every
    // other `regress/*` crate here uses.
    let pie_aslr_probe_elf_path =
        build_pie_crate_at("regress/pie-aslr-smoke", "PIE_ASLR_SMOKE_ELF_PATH");

    let busybox_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("external/gpl2/busybox");
    println!("cargo:rerun-if-changed={}", busybox_dir.display());
    let busybox_source_mtime = latest_mtime(&busybox_dir);

    // One multi-call binary for the whole roster (`build_busybox`), installed as
    // `/usr/libexec/busybox` with a hard link per applet.
    let busybox_elf_path = build_busybox(&musl_sysroot, busybox_source_mtime);
    let mut oxfs_extra_env: Vec<(&str, &str)> = vec![
        (
            "OXFS_SMOKE_ELF_PATH",
            ring3_smoke_elf_path.to_str().unwrap(),
        ),
        ("OXFS_MUSL_ELF_PATH", musl_smoke_elf_path.to_str().unwrap()),
        (
            "OXFS_STD_HELLO_OXIDEBSD_ELF_PATH",
            std_hello_oxidebsd_elf_path.to_str().unwrap(),
        ),
        (
            "OXFS_STD_PROCESS_FS_OXIDEBSD_ELF_PATH",
            std_process_fs_oxidebsd_elf_path.to_str().unwrap(),
        ),
        (
            "OXFS_STD_THREAD_NET_SIGNAL_OXIDEBSD_ELF_PATH",
            std_thread_net_signal_oxidebsd_elf_path.to_str().unwrap(),
        ),
        ("OXFS_SH_ELF_PATH", sh_elf_path.to_str().unwrap()),
        ("OXFS_INIT_SH_ELF_PATH", init_sh_elf_path.to_str().unwrap()),
        ("OXFS_RCORDER_ELF_PATH", rcorder_elf_path.to_str().unwrap()),
        ("OXFS_DEVD_ELF_PATH", devd_elf_path.to_str().unwrap()),
        ("OXFS_INSTALLER_ELF_PATH", installer_elf_path.to_str().unwrap()),
        ("OXFS_RESCUE_ELF_PATH", rescue_elf_path.to_str().unwrap()),
        ("OXFS_WSCONSCTL_ELF_PATH", wsconsctl_elf_path.to_str().unwrap()),
        ("OXFS_GPART_ELF_PATH", gpart_elf_path.to_str().unwrap()),
        ("OXFS_REBOOT_ELF_PATH", reboot_elf_path.to_str().unwrap()),
        ("OXFS_SHUTDOWN_ELF_PATH", shutdown_elf_path.to_str().unwrap()),
        ("OXFS_SBIN_SYSCTL_ELF_PATH", sysctl_elf_path.to_str().unwrap()),
        ("OXFS_SBIN_DMESG_ELF_PATH", dmesg_elf_path.to_str().unwrap()),
        ("OXFS_UPDATE_ELF_PATH", update_elf_path.to_str().unwrap()),
        ("OXFS_FSCK_ELF_PATH", fsck_elf_path.to_str().unwrap()),
        ("OXFS_ADJKERNTZ_ELF_PATH", adjkerntz_elf_path.to_str().unwrap()),
        ("OXFS_FSCK_OXFS_ELF_PATH", fsck_oxfs_elf_path.to_str().unwrap()),
        ("OXFS_NEWFS_OXFS_ELF_PATH", newfs_oxfs_elf_path.to_str().unwrap()),
        ("OXFS_GROWFS_ELF_PATH", growfs_elf_path.to_str().unwrap()),
        ("OXFS_FSCK_MSDOSFS_ELF_PATH", fsck_msdosfs_elf_path.to_str().unwrap()),
        ("OXFS_NEWFS_MSDOS_ELF_PATH", newfs_msdos_elf_path.to_str().unwrap()),
        ("OXFS_SYSLOGD_ELF_PATH", syslogd_elf_path.to_str().unwrap()),
        ("OXFS_NEWSYSLOG_ELF_PATH", newsyslog_elf_path.to_str().unwrap()),
        ("OXFS_LOGGER_ELF_PATH", logger_elf_path.to_str().unwrap()),
        ("OXFS_PROTECT_ELF_PATH", protect_elf_path.to_str().unwrap()),
        ("OXFS_IPCS_ELF_PATH", ipcs_elf_path.to_str().unwrap()),
        ("OXFS_IPCRM_ELF_PATH", ipcrm_elf_path.to_str().unwrap()),
        ("OXFS_EMERGENCY_ELF_PATH", emergency_elf_path.to_str().unwrap()),
        ("OXFS_INIT_ELF_PATH", init_elf_path.to_str().unwrap()),
        ("OXFS_CRON_ELF_PATH", cron_elf_path.to_str().unwrap()),
        ("OXFS_NOLOGIN_ELF_PATH", nologin_elf_path.to_str().unwrap()),
        ("OXFS_GETTY_ELF_PATH", getty_elf_path.to_str().unwrap()),
        ("OXFS_LOGIN_ELF_PATH", login_elf_path.to_str().unwrap()),
        ("OXFS_PASSWD_ELF_PATH", passwd_elf_path.to_str().unwrap()),
        ("OXFS_SUDO_ELF_PATH", sudo_rs[0].to_str().unwrap()),
        ("OXFS_SUDO_RS_SU_ELF_PATH", sudo_rs[1].to_str().unwrap()),
        ("OXFS_VISUDO_ELF_PATH", sudo_rs[2].to_str().unwrap()),
        ("OXFS_PWD_MKDB_ELF_PATH", pwd_mkdb_elf_path.to_str().unwrap()),
        ("OXFS_PW_ELF_PATH", pw_elf_path.to_str().unwrap()),
        ("OXFS_VIPW_ELF_PATH", vipw_elf_path.to_str().unwrap()),
        ("OXFS_FSCONF_MKDB_ELF_PATH", fsconf_mkdb_elf_path.to_str().unwrap()),
        ("OXFS_EFIVAR_ELF_PATH", efivar_elf_path.to_str().unwrap()),
        ("OXFS_EFIBOOTMGR_ELF_PATH", efibootmgr_elf_path.to_str().unwrap()),
        ("OXFS_MAKEFS_ELF_PATH", makefs_elf_path.to_str().unwrap()),
        ("OXFS_MKIMG_ELF_PATH", mkimg_elf_path.to_str().unwrap()),
        ("OXFS_OXDOC_ELF_PATH", oxdoc_elf_path.to_str().unwrap()),
        ("OXFS_MAN_ELF_PATH", man_elf_path.to_str().unwrap()),
        ("OXFS_MORE_ELF_PATH", more_elf_path.to_str().unwrap()),
        ("OXFS_APROPOS_ELF_PATH", apropos_elf_path.to_str().unwrap()),
        ("OXFS_MAKEWHATIS_ELF_PATH", makewhatis_elf_path.to_str().unwrap()),
        ("OXFS_MAN_DB_PATH", man_db_path.to_str().unwrap()),
        (
            "OXFS_FLOAT_SMOKE_ELF_PATH",
            float_smoke_elf_path.to_str().unwrap(),
        ),
        (
            "OXFS_PTHREAD_SMOKE_ELF_PATH",
            pthread_smoke_elf_path.to_str().unwrap(),
        ),
        ("OXFS_AT_SMOKE_ELF_PATH", at_smoke_elf_path.to_str().unwrap()),
        ("OXFS_SOCKET_SMOKE_ELF_PATH", socket_smoke_elf_path.to_str().unwrap()),
        ("OXFS_SYSCTL_SMOKE_ELF_PATH", sysctl_smoke_elf_path.to_str().unwrap()),
        ("OXFS_PAGECACHE_SMOKE_ELF_PATH", pagecache_smoke_elf_path.to_str().unwrap()),
        ("OXFS_VFORK_SMOKE_ELF_PATH", vfork_smoke_elf_path.to_str().unwrap()),
        ("OXFS_IPC_TOOLS_SMOKE_ELF_PATH", ipc_tools_smoke_elf_path.to_str().unwrap()),
        ("OXFS_WX_NEEDED_ELF_PATH", wx_needed_elf_path.to_str().unwrap()),
        ("OXFS_WX_PLAIN_ELF_PATH", wx_plain_elf_path.to_str().unwrap()),
        ("OXFS_PPOLL_SMOKE_ELF_PATH", ppoll_smoke_elf_path.to_str().unwrap()),
        ("OXFS_FD_SMOKE_ELF_PATH", fd_smoke_elf_path.to_str().unwrap()),
        ("OXFS_TTY_SMOKE_ELF_PATH", tty_smoke_elf_path.to_str().unwrap()),
        (
            "OXFS_SEM_OPEN_SMOKE_ELF_PATH",
            sem_open_smoke_elf_path.to_str().unwrap(),
        ),
        (
            "OXFS_PTHREAD_CANCEL_CRASH_ELF_PATH",
            pthread_cancel_crash_elf_path.to_str().unwrap(),
        ),
        (
            "OXFS_PSHARED_COND_CRASH_ELF_PATH",
            pshared_cond_crash_elf_path.to_str().unwrap(),
        ),
        ("OXFS_LSOXMOD_ELF_PATH", lsoxmod_elf_path.to_str().unwrap()),
        ("OXFS_CLANG_ELF_PATH", clang_elf_path.to_str().unwrap()),
        ("OXFS_LLD_ELF_PATH", lld_elf_path.to_str().unwrap()),
        ("OXFS_BMAKE_ELF_PATH", bmake_elf_path.to_str().unwrap()),
        ("OXFS_ZSTD_ELF_PATH", zstd_elf_path.to_str().unwrap()),
        (
            "BMAKE_MK_MANIFEST_PATH",
            bmake_mk_manifest_path.to_str().unwrap(),
        ),
        (
            "NCURSES_RUNTIME_MANIFEST_PATH",
            ncurses_runtime_manifest_path.to_str().unwrap(),
        ),
        (
            "NCURSES_TERMINFO_MANIFEST_PATH",
            ncurses_terminfo_manifest_path.to_str().unwrap(),
        ),
        ("TZ_ZONEINFO_MANIFEST_PATH", tz.manifest.to_str().unwrap()),
        ("OPENSSL_MANIFEST_PATH", openssl.manifest.to_str().unwrap()),
        ("OXFS_OPENSSL_SMOKE_ELF_PATH", openssl_smoke_elf_path.to_str().unwrap()),
        ("OXFS_OPENSSL_RS_SMOKE_ELF_PATH", openssl_rs_smoke_elf_path.to_str().unwrap()),
        ("OXFS_LOOPBACK_SMOKE_ELF_PATH", loopback_smoke_elf_path.to_str().unwrap()),
        ("CERTS_MANIFEST_PATH", certs_manifest_path.to_str().unwrap()),
        ("OXFS_CERTCTL_ELF_PATH", certctl_elf_path.to_str().unwrap()),
        ("OXFS_ZIC_ELF_PATH", tz.zic.to_str().unwrap()),
        ("OXFS_ZDUMP_ELF_PATH", tz.zdump.to_str().unwrap()),
        ("OXFS_TZSETUP_ELF_PATH", tzsetup_elf_path.to_str().unwrap()),
        ("OXFS_TZ_SMOKE_ELF_PATH", tz_smoke_elf_path.to_str().unwrap()),
        ("OXFS_KERN_SMOKE_ELF_PATH", kern_smoke_elf_path.to_str().unwrap()),
        ("OXFS_LEAK_SMOKE_ELF_PATH", leak_smoke_elf_path.to_str().unwrap()),
        ("OXFS_INIT_SMOKE_ELF_PATH", init_smoke_elf_path.to_str().unwrap()),
        ("OXFS_INIT_RESPAWN_SMOKE_ELF_PATH", init_respawn_smoke_elf_path.to_str().unwrap()),
        ("OXFS_CRED_SMOKE_ELF_PATH", cred_smoke_elf_path.to_str().unwrap()),
        ("OXFS_VI_ELF_PATH", vi_elf_path.to_str().unwrap()),
        ("OXFS_NANO_ELF_PATH", nano_elf_path.to_str().unwrap()),
        ("OXFS_NCURSES_CLEAR_ELF_PATH", clear_elf_path.to_str().unwrap()),
        ("OXFS_NCURSES_TPUT_ELF_PATH", tput_elf_path.to_str().unwrap()),
        ("OXFS_NCURSES_TSET_ELF_PATH", tset_elf_path.to_str().unwrap()),
        ("OXFS_NINJA_ELF_PATH", ninja_elf_path.to_str().unwrap()),
        (
            "NINJA_SRC_MANIFEST_PATH",
            ninja_src_manifest_path.to_str().unwrap(),
        ),
        ("OXFS_DOOM_ELF_PATH", doom_elf_path.to_str().unwrap()),
        ("OXFS_DOOM1_WAD_PATH", doom1_wad_path.to_str().unwrap()),
        (
            "MUSL_RUNTIME_MANIFEST_PATH",
            musl_runtime_manifest_path.to_str().unwrap(),
        ),
        ("GCC_MANIFEST_PATH", gcc_manifest_path.to_str().unwrap()),
        (
            "CLANG_RUNTIME_MANIFEST_PATH",
            clang_runtime_manifest_path.to_str().unwrap(),
        ),
        (
            "LIBCXX_RUNTIME_MANIFEST_PATH",
            libcxx_runtime_manifest_path.to_str().unwrap(),
        ),
        (
            "POSIX_TEST_MANIFEST_PATH",
            posix_test_manifest_path.to_str().unwrap(),
        ),
        ("OXFS_LIBC_SO_PATH", libc_so_path.to_str().unwrap()),
        ("OXFS_LIBGCC_S_PATH", libgcc_s_path.to_str().unwrap()),
        (
            "OXFS_DYNLINK_SMOKE_ELF_PATH",
            dynlink_smoke_elf_path.to_str().unwrap(),
        ),
        (
            "OXFS_DYNLINK_PIE_SMOKE_ELF_PATH",
            dynlink_pie_smoke_elf_path.to_str().unwrap(),
        ),
        (
            "OXFS_PIE_ASLR_PROBE_ELF_PATH",
            pie_aslr_probe_elf_path.to_str().unwrap(),
        ),
    ];
    oxfs_extra_env.push(("OXFS_BUSYBOX_ELF_PATH", busybox_elf_path.to_str().unwrap()));
    oxfs_extra_env.push(("OXFS_CRONTAB_ELF_PATH", crontab_elf_path.to_str().unwrap()));
    oxfs_extra_env.push(("OXFS_MOUNT_ELF_PATH", mount_elf_path.to_str().unwrap()));
    oxfs_extra_env.push(("OXFS_UMOUNT_ELF_PATH", umount_elf_path.to_str().unwrap()));
    oxfs_extra_env.extend(std_bin_paths.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    oxfs_extra_env.push(("OXFS_MKNOD_ELF_PATH", mknod_elf_path.to_str().unwrap()));
    oxfs_extra_env.push(("OXFS_PING_ELF_PATH", ping_elf_path.to_str().unwrap()));
    oxfs_extra_env.extend(net_tool_paths.iter().map(|(k, v)| (*k, v.to_str().unwrap())));
    // Seeded by oxfs's include_bytes!, which cargo only re-reads if this script reruns.
    for seeded in [
        "etc",
        "share/man",
        "regress/rc-syscall-smoke/run.sh",
        "regress/syslog-syscall-smoke/run.sh",
        "regress/cron-syscall-smoke/run.sh",
        "regress/bin-syscall-smoke/run.sh",
        "regress/bin-syscall-smoke/bin1.sh",
        "regress/bin-syscall-smoke/bin2.sh",
        "regress/bin-syscall-smoke/bin3.sh",
        "regress/bin-syscall-smoke/bin4.sh",
        "regress/bin-syscall-smoke/bin5.sh",
        "regress/bin-syscall-smoke/net.sh",
        "usr.sbin/periodic",
        "regress/tz-syscall-smoke/run.sh",
        "regress/kern-syscall-smoke/run.sh",
        "regress/leak-check-syscall-smoke/run.sh",
        "regress/msdosfs-syscall-smoke/run.sh",
        "regress/fsfuzz-syscall-smoke/run.sh",
        "regress/cd9660-syscall-smoke/run.sh",
        "regress/openssl-syscall-smoke/run.sh",
        "regress/loopback-syscall-smoke/run.sh",
        "regress/devfs-syscall-smoke/run.sh",
        "regress/efirt-syscall-smoke/run.sh",
    ] {
        println!(
            "cargo:rerun-if-changed={}",
            Path::new(env!("CARGO_MANIFEST_DIR")).join(seeded).display()
        );
    }
    // oxfs embeds nothing (RAM_FLOOR.md §4.6.1): the system is installed into the images, from
    // these build products, by distrib/install.mtree.
    build_module_crate("oxfs", "OXFS", &[]);
    build_module_crate("procfs", "PROCFS", &[]);
    build_module_crate("tmpfs", "TMPFS", &[]);
    build_module_crate("devfs", "DEVFS", &[]);
    build_module_crate("nullfs", "NULLFS", &[]);
    build_module_crate("msdosfs", "MSDOSFS", &[]);
    build_module_crate("cd9660", "CD9660", &[]);
    build_sets_and_images(&oxfs_extra_env);

    // Multiboot2 boot path (see CLAUDE.md's Multiboot2 section): a genuinely separate final ELF,
    // linked against its own dedicated linker script and the `multiboot2` feature -- not another
    // `[[test]]`, since those all share the kernel's own rustflags/linker script. Not embedded
    // anywhere; its own QEMU boot is driven directly by `scripts/run_multiboot2_smoke.sh`.
    //
    // **Must stay gated by a reentrancy guard, not called unconditionally.** Unlike every other
    // `build_*_crate` call above, `regress/multiboot2-boot-smoke` depends on the real `oxidebsd` lib
    // itself (not just freestanding `core`/`alloc`) -- so building it re-triggers *this exact
    // build script* as a dependency build. An unconditional call here recurses forever: building
    // the smoke crate builds `oxidebsd`, whose build script tries to build the smoke crate again,
    // which builds `oxidebsd` again... each level spawning a nested `cargo` that deadlocks waiting
    // on the previous level's own target-dir lock. Found live testing Stage 0: three real nested
    // `cargo`/build-script processes deep before the innermost one blocked forever on `flock`.
    //
    // `CARGO_PRIMARY_PACKAGE` looks like the obvious fix (set only when `oxidebsd` is the package
    // actually selected for building, not when it's merely a path dependency) but does **not**
    // work here -- confirmed via `cargo check -vv`: Cargo sets it for the rustc invocations that
    // compile `build.rs` itself and the final crate, but strips it before actually *running* the
    // compiled `build-script-build` binary, i.e. exactly the point where this code executes. A
    // plain `std::env::var_os("CARGO_PRIMARY_PACKAGE")` check here is always `None`, primary
    // package or not. Use an explicit marker env var instead, set by
    // `build_multiboot2_boot_smoke_crate` itself on the nested `cargo` command it spawns --
    // ordinary env inheritance means the recursive inner build of `oxidebsd` (as the smoke
    // crate's own dependency) sees it and skips this call, terminating the recursion at depth 1.
    if std::env::var_os("OXIDEBSD_BUILDING_MULTIBOOT2_SMOKE").is_none() {
        build_multiboot2_boot_smoke_crate();
    }
}

/// A freshness input for a build whose sources don't change when its recipe does (the flags in
/// this file): `tag` names the recipe, recorded in `target/recipes/<name>`. A different tag is
/// recorded now and returns now, so the output is older and is rebuilt; the same one returns
/// when it was recorded. Change the tag with the recipe.
fn recipe_mtime(name: &str, tag: &str) -> std::time::SystemTime {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/recipes");
    let stamp = dir.join(name);
    if std::fs::read_to_string(&stamp).is_ok_and(|t| t == tag)
        && let Ok(m) = std::fs::metadata(&stamp).and_then(|m| m.modified())
    {
        return m;
    }
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(&stamp, tag);
    std::time::SystemTime::now()
}

fn oxfs_env_var_name(out_name: &str) -> String {
    // `run-parts` -> `OXFS_RUN_PARTS_ELF_PATH`.
    format!("OXFS_{}_ELF_PATH", out_name.to_uppercase().replace('-', "_"))
}

/// Configures, builds, and installs the vendored, OxideBSD-patched musl (`external/mit/musl` -- a
/// submodule pointing at a personal fork, patched on its own `oxidebsd` branch to speak this
/// kernel's native ABI directly -- see `CLAUDE.md`'s musl section) into the toolchain's sysroot,
/// `toolchain/x86_64-unknown-oxidebsd` (`toolchain_dir`),
/// producing a `musl-gcc`-style wrapper this build script can shell out to for
/// `regress/musl-smoke/`. Uses musl's own build system directly (`configure`/`make`/
/// `make install`) -- there's no Cargo/Rust involved at all, it's a plain C library. Skips
/// `./configure` if a `config.mak` already exists (configure itself takes several seconds
/// re-probing the host compiler on every run; `make`/`make install` are already fast, idempotent
/// no-ops when nothing changed, so only configure needs this guard).
fn build_musl_sysroot() -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let musl_dir = Path::new(manifest_dir).join("external/mit/musl");
    let sysroot = toolchain_dir().join("x86_64-unknown-oxidebsd");

    println!(
        "cargo:rerun-if-changed={}",
        musl_dir.join("arch/x86_64").display()
    );
    println!("cargo:rerun-if-changed={}", musl_dir.join("src").display());
    // musl-gcc.specs is generated from tools/musl-gcc.specs.sh.
    println!("cargo:rerun-if-changed={}", musl_dir.join("tools").display());

    // configure runs again, with a clean build after it, whenever its arguments here change (a
    // changed CFLAGS used to be ignored for as long as the old config.mak existed).
    let configure_args = [
        // libc.a and libc.so from one tree (shared objects get musl's own -fPIC on top of CFLAGS).
        // syslibdir is inside the sysroot so `make install` never writes the host's /lib; the
        // target path the dynamic linker has is set in the specs below.
        format!("--prefix={}", sysroot.display()),
        format!("--syslibdir={}", sysroot.join("lib").display()),
        // Position-independent, so C programs can be static PIE (`-static-pie`, which the fork's
        // musl-gcc specs understand): ASLR, and no fixed load address to pick. Explicit rather
        // than the host compiler's default. (Until 2026-09-30 this was `-fno-pie -fno-PIC`, for
        // TinyCC's linker, which couldn't relax the GOT-relative relocations PIC code has; GNU
        // ld and lld both do.)
        "CFLAGS=-fPIE".to_string(),
    ];
    let configure_key = configure_args.join(" ");
    let configure_stamp = toolchain_dir().join("build/musl-configure.stamp");
    let configured = musl_dir.join("config.mak").exists()
        && std::fs::read_to_string(&configure_stamp).ok().as_deref() == Some(configure_key.as_str());
    if !configured {
        // Run via its own path (not `sh configure`, and not a bare relative "configure"): the
        // script derives its own source directory from `${0%/configure}` (build.rs:201 in
        // musl's own configure) -- given anything that doesn't literally end in "/configure",
        // that substitution is a no-op and it tries to `cd` into a nonexistent directory named
        // after whatever `$0` was. `./configure` (a real, executable path ending in "/configure")
        // is the one invocation shape that satisfies its own self-location logic.
        let status = Command::new("./configure")
            .current_dir(&musl_dir)
            .args(&configure_args)
            .status()
            .unwrap_or_else(|e| panic!("failed to run musl's configure: {e}"));
        if !status.success() {
            panic!("musl configure failed: {status}");
        }
        let status = Command::new("make")
            .current_dir(&musl_dir)
            .arg("clean")
            .status()
            .unwrap_or_else(|e| panic!("failed to run make clean for musl: {e}"));
        if !status.success() {
            panic!("musl clean failed: {status}");
        }
        std::fs::create_dir_all(configure_stamp.parent().unwrap()).expect("creating toolchain/build");
        std::fs::write(&configure_stamp, &configure_key).expect("writing toolchain/build/musl-configure.stamp");
    }

    let jobs = build_jobs();
    let status = Command::new("make")
        .current_dir(&musl_dir)
        .args(["-j", &jobs.to_string()])
        .status()
        .unwrap_or_else(|e| panic!("failed to run make for musl: {e}"));
    if !status.success() {
        panic!("musl build failed: {status}");
    }

    let status = Command::new("make")
        .current_dir(&musl_dir)
        .arg("install")
        .status()
        .unwrap_or_else(|e| panic!("failed to run make install for musl: {e}"));
    if !status.success() {
        panic!("musl install failed: {status}");
    }

    // musl-gcc's specs name `$(syslibdir)/ld-musl-x86_64.so.1`, a host path, as the dynamic
    // linker. Regenerated with the target's path, where oxfs puts it; written only on a change,
    // so an unchanged musl leaves the file alone.
    let output = Command::new("sh")
        .arg(musl_dir.join("tools/musl-gcc.specs.sh"))
        .arg(sysroot.join("include"))
        .arg(sysroot.join("lib"))
        .arg("/lib/ld-musl-x86_64.so.1")
        .output()
        .unwrap_or_else(|e| panic!("failed to run musl-gcc.specs.sh: {e}"));
    assert!(output.status.success(), "musl-gcc.specs.sh failed: {}", output.status);
    let specs = sysroot.join("lib/musl-gcc.specs");
    // Every program musl-gcc builds maps this tree's path (`file_prefix_map`): the cc1 spec reaches
    // cc1plus too. The specs file is an input of what is built with it, so this also rebuilds them.
    let specs_text = String::from_utf8(output.stdout).expect("musl-gcc.specs is not UTF-8");
    let with_map = specs_text.replacen("*cc1:\n%(cc1_cpu)", &format!("*cc1:\n%(cc1_cpu) {}", file_prefix_map()), 1);
    assert_ne!(with_map, specs_text, "musl-gcc.specs has no *cc1 spec to add -ffile-prefix-map to");
    if std::fs::read(&specs).ok().as_deref() != Some(with_map.as_bytes()) {
        std::fs::write(&specs, with_map.as_bytes()).expect("writing musl-gcc.specs");
    }

    sysroot
}

/// Cross-builds `regress/musl-smoke/main.c` against `sysroot` (see `build_musl_sysroot` above),
/// at a load address (`0x80c0000`, was `0x40c0000` before the whole family's own `+0x4000000`
/// move -- see `module::MODULE_VA_BASE`'s own doc comment) clear of both the kernel's own image
/// (the actually-binding constraint today, not the bootloader's fixed ~6 MiB identity-mapped
/// low-memory region -- see `regress/ring3-smoke/linker.ld`'s own comment for the full story of
/// why this floor moves and how to re-derive it) and every other
/// userland crate's load base (`0x8000000`-`0x8080000`) -- confirmed empirically via `readelf -hl`
/// before this was written, the same discipline CLAUDE.md's own `ring3-smoke` load-address
/// collision story already established. Unlike every other `userland/*` crate this isn't a Rust
/// crate at all -- musl-smoke exists specifically to
/// exercise a real musl static binary, so it's built with `musl-gcc` directly, no cargo involved.
/// `/lib/libgcc_s.so.1`: the shared unwinder, as on FreeBSD built from LLVM's libunwind (ours,
/// from `build_llvm_target_runtimes`) under the name GCC's runtime has, since that's what a
/// dynamically linked Rust program (std's `unwind` crate: `-lgcc_s` without `crt-static`) and GCC-
/// style C++ link against. Only the unwinder: compiler-rt's builtins are hidden-visibility, and
/// every program links its own. Also installed into the musl sysroot as `libgcc_s.so`, so a link
/// finds it before the host compiler's own (glibc) `libgcc_s`. Rebuilt when libunwind or musl's
/// `libc.so` is newer.
fn build_libgcc_s(musl_sysroot: &Path, llvm_host_build: &Path) -> PathBuf {
    let libunwind = llvm_host_build.join(format!("lib/{CLANG_TARGET_TRIPLE}/libunwind.a"));
    let out = toolchain_dir().join("build/libgcc_s/libgcc_s.so.1");
    let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    // musl-gcc.specs too: it holds link flags (--eh-frame-hdr) that end up in the library.
    let newest_input = [&libunwind, &musl_sysroot.join("lib/libc.so"), &musl_sysroot.join("lib/musl-gcc.specs")]
        .into_iter()
        .filter_map(|p| mtime(p))
        .max();
    if mtime(&out).is_none() || mtime(&out) < newest_input {
        std::fs::create_dir_all(out.parent().unwrap()).unwrap();
        let status = Command::new(musl_sysroot.join("bin/musl-gcc"))
            .args(["-shared", "-Wl,-soname,libgcc_s.so.1", "-Wl,-z,defs", "-Wl,--whole-archive"])
            .arg(&libunwind)
            .arg("-Wl,--no-whole-archive")
            .arg("-o")
            .arg(&out)
            .status()
            .unwrap_or_else(|e| panic!("failed to run musl-gcc for libgcc_s.so.1: {e}"));
        assert!(status.success(), "linking libgcc_s.so.1 failed: {status}");
    }
    let installed = musl_sysroot.join("lib/libgcc_s.so");
    if std::fs::read(&installed).ok() != std::fs::read(&out).ok() {
        std::fs::copy(&out, &installed).expect("installing libgcc_s.so into the musl sysroot");
    }
    out
}

/// Installs `libunwind.a` in the musl sysroot: musl has no unwinder, and std's `unwind` crate
/// links `-lunwind` statically under `crt-static` (the static `/bin` and `/sbin` programs), even
/// with `panic=abort`. The same LLVM libunwind as `/lib/libgcc_s.so.1` (`build_libgcc_s`). Copied
/// in rather than found through an extra `-L`, because GCC's spec expansion puts every `-L` ahead
/// of `musl-gcc.specs`'s own, and a foreign directory there can win `-lc` too.
fn install_libunwind_in_sysroot(musl_sysroot: &Path, llvm_host_build: &Path) {
    let src = llvm_host_build.join(format!("lib/{CLANG_TARGET_TRIPLE}/libunwind.a"));
    let dest = musl_sysroot.join("lib/libunwind.a");
    if std::fs::read(&dest).ok() != std::fs::read(&src).ok() {
        std::fs::copy(&src, &dest).unwrap_or_else(|e| {
            panic!("failed to copy {} to {}: {e}", src.display(), dest.display())
        });
    }
}

/// Constructs (idempotently -- cheap, just symlinks, safe to call every build) a hybrid rustc
/// sysroot directory at a stable, repo-relative location so `-Z build-std` compiles against
/// *our own* forked `rust-lang/rust` (`external/mit/rust`, the `oxidebsd` branch) instead of the
/// pinned nightly's stock `rust-src` component.
///
/// **Why this specific shape, not something simpler** -- both gotchas below were found live,
/// each confirmed by direct experiment before trusting the fix (see the "Rust std target" plan
/// and its own `project_rust_fork_buildstd_mechanism` memory for the full investigation):
/// - `rustc --print sysroot` self-detection does **not** work off `current_exe()`/argv0 the way
///   `xargo`/`cargo-sysroot`-style tooling assumes -- neither a symlinked nor a hardlinked
///   `bin/rustc` at an alternate location changes what it reports (a distributed rustup rustc
///   binary appears to bake its install sysroot in at build time). The one thing that reliably
///   overrides it is the explicit `--sysroot=<path>` CLI flag -- but cargo's own internal
///   build-std source-discovery step calls `<rustc> --print sysroot` itself without forwarding
///   user `RUSTFLAGS`, so `build_std_oxidebsd_userland_crate` forces it via `RUSTC_WRAPPER`
///   instead (cargo's standard rustc-interception env var, the same one `sccache` uses -- wraps
///   *every* rustc invocation cargo makes, including that internal query).
/// - Pointing `lib/rustlib/src/rust` straight at the `external/mit/rust` checkout fails (`cannot
///   specify features for packages outside of workspace`) -- the real, rustup-shipped `rust-src`
///   component is *not* the whole monorepo, just bare `library/` + `src/` directories with **no
///   top-level `Cargo.toml`** above them; our full clone's own root `[workspace]` (which doesn't
///   list `library/` as a member) confuses cargo's workspace resolution once `library/std` is
///   reached through it. Fixed by mirroring just those two directories (no ancestor Cargo.toml)
///   and pointing `lib/rustlib/src/rust` at *that* instead.
///
/// Everything else in the hybrid sysroot is a plain symlink straight to the *real* pinned
/// toolchain's own directory (`bin/`, top-level `.so`s, `lib/rustlib/<host-target>`,
/// `lib/rustlib/<other-targets>` for prebuilt target libs/linking) -- only `lib/rustlib/src/rust`
/// differs. No `rustup toolchain link` needed; this is purely a `--sysroot` value.
fn build_oxidebsd_rust_sysroot() -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let rust_fork = Path::new(manifest_dir).join("external/mit/rust");
    let sysroot_dir = toolchain_dir().join("rust/sysroot");
    let src_mirror = toolchain_dir().join("rust/src");

    std::fs::create_dir_all(&src_mirror).expect("failed to create toolchain/rust/src");
    for name in ["library", "src"] {
        symlink_if_missing(&rust_fork.join(name), &src_mirror.join(name));
    }

    let toolchain_dir = PathBuf::from(rustc_output(manifest_dir, &["--print", "sysroot"]));

    std::fs::create_dir_all(sysroot_dir.join("lib/rustlib/src"))
        .expect("failed to create toolchain/rust/sysroot/lib/rustlib/src");
    for entry in dir_entry_names(&toolchain_dir) {
        if entry != "lib" {
            symlink_if_missing(&toolchain_dir.join(&entry), &sysroot_dir.join(&entry));
        }
    }
    for entry in dir_entry_names(&toolchain_dir.join("lib")) {
        if entry != "rustlib" {
            symlink_if_missing(
                &toolchain_dir.join("lib").join(&entry),
                &sysroot_dir.join("lib").join(&entry),
            );
        }
    }
    for entry in dir_entry_names(&toolchain_dir.join("lib/rustlib")) {
        if entry != "src" {
            symlink_if_missing(
                &toolchain_dir.join("lib/rustlib").join(&entry),
                &sysroot_dir.join("lib/rustlib").join(&entry),
            );
        }
    }
    symlink_if_missing(&src_mirror, &sysroot_dir.join("lib/rustlib/src/rust"));

    sysroot_dir
}

/// **Real, previously-latent bug, found live by this project's own BSD-style repo reorg**:
/// `link.exists()` follows symlinks, so it reports `false` for a *dangling* one (its target moved
/// or was renamed) exactly as readily as for "nothing here at all" -- indistinguishable from this
/// function's own point of view, so it fell through to `symlink()`, which fails with a real
/// `EEXIST` since the dangling link itself is still a real directory entry needing removal first,
/// not creation. Confirmed live: moving `third_party/rust` -> `external/mit/rust` left exactly
/// this stale symlink behind in the source mirror (then `target/oxidebsd-rust-src-mirror/`). Fixed: `symlink_metadata`
/// (does *not* follow symlinks) tells this function whether *any* entry sits at `link` -- if it's
/// already a symlink pointing at the current `target`, done; if it's a symlink pointing anywhere
/// else (stale), remove it and recreate; anything else already there is a genuine, unexpected
/// conflict worth still panicking on.
fn symlink_if_missing(target: &Path, link: &Path) {
    match std::fs::symlink_metadata(link) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if matches!(std::fs::read_link(link), Ok(existing) if existing == target) {
                return;
            }
            std::fs::remove_file(link).unwrap_or_else(|e| {
                panic!("failed to remove stale symlink {}: {e}", link.display())
            });
        }
        Ok(_) => return,
        Err(_) => {}
    }
    std::os::unix::fs::symlink(target, link).unwrap_or_else(|e| {
        panic!(
            "failed to symlink {} -> {}: {e}",
            link.display(),
            target.display()
        )
    });
}

fn dir_entry_names(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read dir {}: {e}", dir.display()))
        .map(|entry| {
            entry
                .unwrap_or_else(|e| panic!("failed to read a dir entry in {}: {e}", dir.display()))
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

/// Writes (always -- cheap, keeps it correct across a changed sysroot path) the small
/// `RUSTC_WRAPPER` script `build_std_oxidebsd_userland_crate` uses to force every rustc
/// invocation cargo makes onto our hybrid sysroot. `RUSTC_WRAPPER` is invoked as
/// `$RUSTC_WRAPPER $RUSTC <args...>` -- `$1` is the real (stock) rustc path cargo resolved.
fn write_oxidebsd_rustc_wrapper(sysroot: &Path) -> PathBuf {
    let path = toolchain_dir().join("bin/oxidebsd-rustc-wrapper");
    std::fs::create_dir_all(path.parent().unwrap()).expect("failed to create toolchain/bin");
    // `scripts/rustc-wrapper.sh <rustc> <args>` maps the build machine's paths (and takes the real
    // rustc first, as this script's caller passes it).
    let script = format!(
        "#!/bin/sh\nreal_rustc=\"$1\"\nshift\nexec \"{}/scripts/rustc-wrapper.sh\" \"$real_rustc\" --sysroot=\"{}\" \"$@\"\n",
        env!("CARGO_MANIFEST_DIR"),
        sysroot.display()
    );
    std::fs::write(&path, script).expect("failed to write toolchain/bin/oxidebsd-rustc-wrapper");
    let mut perms = std::fs::metadata(&path)
        .expect("failed to stat toolchain/bin/oxidebsd-rustc-wrapper")
        .permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
    std::fs::set_permissions(&path, perms)
        .expect("failed to chmod toolchain/bin/oxidebsd-rustc-wrapper");
    path
}

/// Builds a real userland crate against OxideBSD's own `x86_64-unknown-oxidebsd` target (see
/// `x86_64-unknown-oxidebsd.json` and `external/mit/rust`'s `oxidebsd` branch) -- the genuine
/// target-identity path. **Real, permanent, disclosed cost**: every build here
/// genuinely recompiles `std`/`core`/`alloc`/`panic_abort` from source via `-Z
/// build-std=std,core,alloc,panic_abort,panic_unwind` (~40s observed) -- there is no prebuilt `std` for a
/// brand-new custom target the way there is for a real Tier-1/2 one. `crate_name` must name a
/// real crate directory under `regress/std/` with its own empty `[workspace]` table (see
/// `regress/std/std-hello-oxidebsd/Cargo.toml`). No `#![feature(restricted_std)]` needed --
/// `library/std/build.rs` lists `target_os = "oxidebsd"` in its supported-platform allowlist, and
/// `library/Cargo.toml`'s `[patch.crates-io]` routes `libc` at our own `libc-crate-oxidebsd` fork
/// (its `oxidebsd` branch reuses the real `linux`/musl cfg-gated code paths throughout, since our
/// musl fork's public C ABI is unchanged from stock).
fn build_std_oxidebsd_userland_crate(
    crate_path: &str,
    env_var: &str,
    musl_sysroot: &Path,
) -> PathBuf {
    build_std_oxidebsd_userland_crate_with_env(crate_path, env_var, musl_sysroot, &[], StdLink::Dynamic)
}

/// A std program for `/bin` or `/sbin`: statically linked, as on OpenBSD (hier(7)), so that the
/// tools for repairing a system keep working when `/lib` doesn't.
fn build_static_std_crate(crate_path: &str, env_var: &str, musl_sysroot: &Path) -> PathBuf {
    build_std_oxidebsd_userland_crate_with_env(crate_path, env_var, musl_sysroot, &[], StdLink::StaticPie)
}

/// How a std program for OxideBSD is linked.
#[derive(Clone, Copy, PartialEq)]
enum StdLink {
    /// A dynamically linked PIE on `/lib/libc.so` and `/lib/libgcc_s.so.1`: every program outside
    /// `/bin` and `/sbin`.
    Dynamic,
    /// A static PIE (`crt-static`), for `/bin` and `/sbin` (as OpenBSD links them) and above all
    /// pid 1, which have to work even if the dynamic linker or a shared library is broken.
    StaticPie,
}

/// [`build_std_oxidebsd_userland_crate`], with extra environment variables for the nested cargo:
/// how a dependency's own build script learns where a C library built here lives
/// (`OXIDEBSD_LIBPAM_DIR`, read by `lib/libpam/build.rs`).
fn build_std_oxidebsd_userland_crate_with_env(
    crate_path: &str,
    env_var: &str,
    musl_sysroot: &Path,
    extra_env: &[(&str, &Path)],
    link: StdLink,
) -> PathBuf {
    // The package and binary name: the crate directory's last component (`regress/std/foo`,
    // `bin/sh`).
    let crate_name = Path::new(crate_path).file_name().unwrap().to_str().unwrap().to_string();
    build_std_oxidebsd_userland_bins(crate_path, &[(&crate_name, env_var)], musl_sysroot, extra_env, link)
        .remove(0)
}

/// `build_std_oxidebsd_userland_crate_with_env` for a package with several binaries (sudo-rs's
/// `sudo`, `su` and `visudo`): `bins` pairs each binary's name with the variable its path goes
/// to. Binary names must be unique across the shared target dir.
fn build_std_oxidebsd_userland_bins(
    crate_path: &str,
    bins: &[(&str, &str)],
    musl_sysroot: &Path,
    extra_env: &[(&str, &Path)],
    link: StdLink,
) -> Vec<PathBuf> {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let crate_dir = Path::new(manifest_dir).join(crate_path);
    let crate_name = crate_dir.file_name().unwrap().to_str().unwrap();
    let target_spec = Path::new(manifest_dir).join("x86_64-unknown-oxidebsd.json");
    // One target dir for every std program: `-Z build-std` then compiles std/core/alloc once and
    // every later program reuses it, instead of each program rebuilding std in a dir of its own
    // (~30 s apiece). Each crate is its own workspace, but cargo shares units across workspaces
    // in one target dir whenever their fingerprints match, as std's do: same target, profile and
    // RUSTFLAGS for all of them. Binary names must stay unique (they're the crate dir's name).
    // Static programs get a target dir of their own: `crt-static` is a target feature, so std is
    // compiled differently for them.
    let target_dir = Path::new(manifest_dir).join(match link {
        StdLink::Dynamic => "target/std-oxidebsd",
        StdLink::StaticPie => "target/std-oxidebsd-static",
    });

    println!("cargo:rerun-if-changed={}", crate_dir.join("src").display());
    println!(
        "cargo:rerun-if-changed={}",
        crate_dir.join("Cargo.toml").display()
    );
    println!("cargo:rerun-if-changed={}", target_spec.display());
    // Once *any* rerun-if-changed is emitted, cargo stops implicitly watching the whole package
    // directory -- without watching `external/mit/rust` too, a patch to our own forked
    // `library/std` source doesn't trigger a rebuild here at all. **Found live, a real, not
    // fully root-caused gotcha**: watching the `library` directory alone was NOT reliable --
    // confirmed via direct experiment, `std::env::consts::OS` kept reporting an empty string
    // after a real fix landed in `external/mit/rust`, across multiple plain `cargo test` reruns,
    // until `target/x86_64-oxidebsd/debug/build/oxidebsd-*` (cargo's own build-script fingerprint
    // cache) was deleted by hand to force a genuinely fresh build.rs invocation. Suspected but
    // unconfirmed cause: `external/mit/rust/library` contains a *nested* submodule
    // (`library/backtrace`, its own separate `.git` boundary) that may confuse cargo's recursive
    // directory-change scan. Watching the submodule's own git state too (`submodule_head_files`)
    // is a more reliable second signal, kept alongside the directory watch rather than replacing
    // it.
    println!(
        "cargo:rerun-if-changed={}",
        Path::new(manifest_dir)
            .join("external/mit/rust/library")
            .display()
    );
    for path in submodule_head_files(&Path::new(manifest_dir).join("external/mit/rust")) {
        println!("cargo:rerun-if-changed={}", path.display());
    }

    let rust_sysroot = build_oxidebsd_rust_sysroot();
    let wrapper = write_oxidebsd_rustc_wrapper(&rust_sysroot);

    // The program links musl's libc (libc.a, or libc.so and libgcc_s.so), but only through the
    // `-C linker=` flag below, which cargo doesn't track: after a musl change it would keep the
    // executable linked against the old libc (after the socket-ABI change, calling retired
    // syscalls). For an executable older than any of them, the crate's own fingerprints
    // (`build/<crate>/<hash>/fingerprint`) are removed, so cargo compiles and links just that crate
    // again. Removing the executable alone isn't enough: it's a hard link to
    // `build/<crate>/<hash>/out/<crate>`, which cargo re-links when fresh.
    let release_dir = target_dir.join("x86_64-unknown-oxidebsd/release");
    let elf_paths: Vec<PathBuf> = bins.iter().map(|(bin, _)| release_dir.join(bin)).collect();
    let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    let newest_lib = ["lib/libc.a", "lib/libc.so", "lib/libgcc_s.so", "lib/musl-gcc.specs"]
        .iter()
        .filter_map(|l| mtime(&musl_sysroot.join(l)))
        .max();
    for elf_path in &elf_paths {
        if let (Some(exe), Some(libc)) = (mtime(elf_path), newest_lib)
            && exe < libc
        {
            let _ = std::fs::remove_file(elf_path);
            let units = std::fs::read_dir(release_dir.join("build").join(crate_name));
            for unit in units.into_iter().flatten().flatten() {
                let _ = std::fs::remove_dir_all(unit.path().join("fingerprint"));
            }
        }
    }

    let cargo = cargo_bin();
    let status = Command::new(&cargo)
        .current_dir(manifest_dir)
        .args([
            "build",
            "--release",
            "-Z",
            // panic_unwind + its std feature: since nightly-2026-09 std can't be built for an
            // unwinding target without it, and unwinding is what Rust programs do on a real OS.
            "build-std=std,core,alloc,panic_abort,panic_unwind",
            "-Z",
            "build-std-features=panic-unwind",
            "-Z",
            "json-target-spec",
            "--manifest-path",
            crate_dir.join("Cargo.toml").to_str().unwrap(),
            "--target",
            target_spec.to_str().unwrap(),
            "--target-dir",
            target_dir.to_str().unwrap(),
        ])
        // Same discipline as build_userland_crate -- see that function's own doc comment for
        // why CARGO_ENCODED_RUSTFLAGS must be cleared before setting our own RUSTFLAGS.
        .env_remove("CARGO_MANIFEST_DIR")
        .env_remove("CARGO_PKG_NAME")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .envs(extra_env.iter().copied())
        .env("RUSTC_WRAPPER", &wrapper)
        .env(
            "RUSTFLAGS",
            // A PIE either way (the target spec); `crt-static` makes it a static one.
            format!(
                "-C link-self-contained=no -C linker={}/bin/musl-gcc{}",
                musl_sysroot.display(),
                if link == StdLink::StaticPie { " -C target-feature=+crt-static" } else { "" }
            ),
        )
        .status()
        .unwrap_or_else(|e| panic!("failed to run cargo for {crate_name} (oxidebsd target): {e}"));

    if !status.success() {
        panic!("building the {crate_name} oxidebsd-target binary failed: {status}");
    }

    for (elf_path, (_, env_var)) in elf_paths.iter().zip(bins) {
        assert!(
            elf_path.exists(),
            "{crate_name} (oxidebsd target) build reported success but {} doesn't exist",
            elf_path.display()
        );
        println!("cargo:rustc-env={env_var}={}", elf_path.display());
    }
    elf_paths
}

/// The real id Software Doom engine sources this build compiles, matching
/// `external/gpl2/doomgeneric/doomgeneric/Makefile.linuxvt`'s own `SRC_DOOM` list -- the closest existing
/// upstream Makefile to this port (no SDL/X11, real framebuffer + input) -- **minus** `i_video`/
/// `i_input`/`doomgeneric_linuxvt` (real Linux fbdev/evdev-specific; `i_video.c` doesn't even
/// compile against this musl fork's sysroot, which vendors no `<linux/fb.h>`), **plus** this
/// port's own `doomgeneric_oxidebsd`/`i_video_oxidebsd` (see those two files' own doc comments).
const DOOMGENERIC_SOURCES: &[&str] = &[
    "dummy",
    "am_map",
    "doomdef",
    "doomstat",
    "dstrings",
    "d_event",
    "d_items",
    "d_iwad",
    "d_loop",
    "d_main",
    "d_mode",
    "d_net",
    "f_finale",
    "f_wipe",
    "g_game",
    "hu_lib",
    "hu_stuff",
    "info",
    "i_cdmus",
    "i_endoom",
    "i_joystick",
    "i_scale",
    "i_sound",
    "i_system",
    "i_timer",
    "memio",
    "m_argv",
    "m_bbox",
    "m_cheat",
    "m_config",
    "m_controls",
    "m_fixed",
    "m_menu",
    "m_misc",
    "m_random",
    "p_ceilng",
    "p_doors",
    "p_enemy",
    "p_floor",
    "p_inter",
    "p_lights",
    "p_map",
    "p_maputl",
    "p_mobj",
    "p_plats",
    "p_pspr",
    "p_saveg",
    "p_setup",
    "p_sight",
    "p_spec",
    "p_switch",
    "p_telept",
    "p_tick",
    "p_user",
    "r_bsp",
    "r_data",
    "r_draw",
    "r_main",
    "r_plane",
    "r_segs",
    "r_sky",
    "r_things",
    "sha1",
    "sounds",
    "statdump",
    "st_lib",
    "st_stuff",
    "s_sound",
    "tables",
    "v_video",
    "wi_stuff",
    "w_checksum",
    "w_file",
    "w_main",
    "w_wad",
    "z_zone",
    "w_file_stdc",
    "mus2mid",
    "doomgeneric",
    "doomgeneric_oxidebsd",
    "i_video_oxidebsd",
];

/// A three-way staleness check (`build.rs`'s own mtime, `musl_sysroot/lib/libc.a`'s mtime, a
/// recursive source-tree walk) -- reuses `latest_mtime` directly rather than a bespoke walker,
/// since this tree has no generated build artifacts of its own to skip (compiled straight into
/// `target/doomgeneric/`, never in-tree).
fn build_doomgeneric(musl_sysroot: &Path) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let doomgeneric_dir = Path::new(manifest_dir).join("external/gpl2/doomgeneric/doomgeneric");
    // Found live fixing the Space-doesn't-open-doors bug: this function's own `already_fresh`
    // mtime check is dead code without this -- cargo only reruns build.rs at all for paths it's
    // explicitly told to watch (once any `cargo:rerun-if-changed` is emitted anywhere, cargo's
    // default "watch the whole package" behavior is disabled), and nothing registered this
    // directory. A source-only edit here silently never rebuilt `doom` until something unrelated
    // (e.g. editing `build.rs` itself) happened to invalidate the build-script cache too. Same
    // whole-directory registration precedent `busybox_dir`/`musl_dir` already use elsewhere in
    // this file.
    println!("cargo:rerun-if-changed={}", doomgeneric_dir.display());
    let target_dir = Path::new(manifest_dir).join("target/doomgeneric");
    std::fs::create_dir_all(&target_dir).expect("failed to create target/doomgeneric");
    let out = target_dir.join("doom");

    let build_rs_mtime = std::fs::metadata(Path::new(manifest_dir).join("build.rs"))
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::now());
    let musl_mtime = std::fs::metadata(musl_sysroot.join("lib/libc.a"))
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::now());
    let freshness_floor = build_rs_mtime
        .max(musl_mtime)
        .max(latest_mtime(&doomgeneric_dir));
    let already_fresh = std::fs::metadata(&out)
        .and_then(|m| m.modified())
        .map(|m| m >= freshness_floor)
        .unwrap_or(false);
    if already_fresh {
        return out;
    }

    let sources: Vec<std::path::PathBuf> = DOOMGENERIC_SOURCES
        .iter()
        .map(|name| doomgeneric_dir.join(format!("{name}.c")))
        .collect();

    let musl_gcc = musl_sysroot.join("bin/musl-gcc");
    let invocation = compiler_invocation(&musl_gcc);
    let mut cmd = Command::new(&invocation[0]);
    cmd.args(&invocation[1..]);
    cmd.arg("-pie")
        .arg("-O2")
        .arg("-DNORMALUNIX")
        .arg("-DLINUX") // Real upstream's own portable-POSIX-behavior guard, not Linux-specific.
        .arg("-D_DEFAULT_SOURCE")
        .arg("-Wno-implicit-function-declaration")
        .arg("-o")
        .arg(&out);
    for src in &sources {
        cmd.arg(src);
    }
    cmd.arg("-lm");
    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("failed to run musl-gcc for doomgeneric: {e}"));
    if !status.success() {
        panic!("building doomgeneric failed: {status}");
    }
    out
}

/// A one-file musl C fixture, `regress/<name>/main.c`, built as a static PIE into
/// `target/<name>/<name>`: loaded wherever the kernel puts it, so it needs no address of its own.
fn build_c_pie(sysroot: &Path, name: &str) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest_dir).join(format!("regress/{name}/main.c"));
    let target_dir = Path::new(manifest_dir).join(format!("target/{name}"));
    std::fs::create_dir_all(&target_dir).unwrap_or_else(|e| panic!("creating target/{name}: {e}"));
    let out = target_dir.join(name);
    // The directory, not just main.c: a fixture may `#include` sections of its own.
    println!("cargo:rerun-if-changed={}", src.parent().unwrap().display());
    let status = Command::new(sysroot.join("bin/musl-gcc"))
        .args(["-static-pie", "-pthread", "-O2", "-o"])
        .arg(&out)
        .arg(&src)
        .status()
        .unwrap_or_else(|e| panic!("failed to run musl-gcc for {name}: {e}"));
    if !status.success() {
        panic!("building {name} failed: {status}");
    }
    out
}

/// Cross-builds `regress/{name}/main.c` as a static PIE named `out_name` with the cross Clang
/// (`toolchain/bin`) and so our LLD, for what `musl-gcc`'s host linker can't do: `-z wxneeded`
/// emits OxideBSD's `PT_OXIDEBSD_WXNEEDED` only from LLD's OxideBSD emulation.
fn build_clang_pie(name: &str, out_name: &str, extra_args: &[&str]) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest_dir).join(format!("regress/{name}/main.c"));
    let target_dir = Path::new(manifest_dir).join(format!("target/{name}"));
    std::fs::create_dir_all(&target_dir).unwrap_or_else(|e| panic!("creating target/{name}: {e}"));
    let out = target_dir.join(out_name);
    println!("cargo:rerun-if-changed={}", src.display());
    let status = Command::new(toolchain_dir().join("bin/x86_64-unknown-oxidebsd-clang"))
        .args(["-static-pie", "-O2"])
        .args(extra_args)
        .arg("-o")
        .arg(&out)
        .arg(&src)
        .status()
        .unwrap_or_else(|e| panic!("failed to run the cross clang for {name}: {e}"));
    if !status.success() {
        panic!("building {out_name} failed: {status}");
    }
    out
}

/// Cross-builds `regress/dynlink-smoke/main.c` (one `write()` call) as a dynamically linked
/// `ET_EXEC` binary: `-no-pie` (the main binary isn't itself `ET_DYN`, only its interpreter is),
/// fixed at `fixture_base`, which must stay clear of `sys/process/lifecycle.rs`'s
/// `INTERP_LOAD_BASE` since both images load into the same address space. The `PT_INTERP` is
/// musl-gcc's default, `/lib/ld-musl-x86_64.so.1` (`build_musl_sysroot`).
fn build_dynlink_smoke(sysroot: &Path, fixture_base: u64) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest_dir).join("regress/dynlink-smoke/main.c");
    let target_dir = Path::new(manifest_dir).join("target/dynlink-smoke");
    std::fs::create_dir_all(&target_dir).expect("failed to create target/dynlink-smoke");
    let out = target_dir.join("dynlink-smoke");

    println!("cargo:rerun-if-changed={}", src.display());

    let musl_gcc = sysroot.join("bin/musl-gcc");
    let status = Command::new(&musl_gcc)
        .arg("-no-pie")
        .arg(format!("-Wl,-Ttext-segment={fixture_base:#x}"))
        .arg("-O2")
        .arg("-o")
        .arg(&out)
        .arg(&src)
        .status()
        .unwrap_or_else(|e| panic!("failed to run musl-gcc for dynlink-smoke: {e}"));
    if !status.success() {
        panic!("building dynlink-smoke failed: {status}");
    }
    out
}

/// Cross-builds `regress/dynlink-pie-smoke/main.c` against the musl `sysroot` as a
/// dynamically linked PIE: `ET_DYN` with a `PT_INTERP`, linked at 0, so the kernel has to pick
/// its load bias (`do_execve`) while `ld.so` relocates it.
fn build_dynlink_pie_smoke(sysroot: &Path) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest_dir).join("regress/dynlink-pie-smoke/main.c");
    let target_dir = Path::new(manifest_dir).join("target/dynlink-pie-smoke");
    std::fs::create_dir_all(&target_dir).expect("failed to create target/dynlink-pie-smoke");
    let out = target_dir.join("dynlink-pie-smoke");
    println!("cargo:rerun-if-changed={}", src.display());

    let status = Command::new(sysroot.join("bin/musl-gcc"))
        .args(["-fPIE", "-pie", "-O2"])
        .arg("-o")
        .arg(&out)
        .arg(&src)
        .status()
        .unwrap_or_else(|e| panic!("failed to run musl-gcc for dynlink-pie-smoke: {e}"));
    assert!(status.success(), "building dynlink-pie-smoke failed: {status}");
    out
}

/// Latest mtime across every real source file under `dir`, skipping VCS metadata (any directory
/// starting with `.`) -- computed once per `cargo build` invocation. A
/// plain recursive walk rather than a crate dependency: this only runs when build.rs's own
/// `cargo:rerun-if-changed` gate already decided `external/gpl2/busybox` changed, so it's a rare,
/// not hot-path, cost -- not worth a `walkdir`-style dependency for.
fn latest_mtime(dir: &Path) -> std::time::SystemTime {
    let mut latest = std::time::UNIX_EPOCH;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if entry
                .file_name()
                .to_str()
                .is_some_and(|s| s.starts_with('.'))
            {
                continue;
            }
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if let Ok(modified) = entry.metadata().and_then(|m| m.modified()) {
                latest = latest.max(modified);
            }
        }
    }
    latest
}

/// Recursively collects every real file under `dir`, returning `(relative_path, absolute_path)`
/// pairs with `/`-separated relative paths (not platform-`PathBuf`-component-dependent) -- used to
/// enumerate `musl_sysroot/include`/`musl_sysroot/lib` for `write_musl_runtime_manifest` below.
/// Shares `latest_mtime`'s own stack-based walk shape and dotfile-skipping, but returns paths
/// instead of a single max mtime.
fn collect_dir_files(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel_dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(dir.join(&rel_dir)) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name();
            if name.to_str().is_some_and(|s| s.starts_with('.')) {
                continue;
            }
            let rel_path = rel_dir.join(&name);
            if file_type.is_dir() {
                stack.push(rel_path);
            } else {
                let rel_str = rel_path
                    .components()
                    .filter_map(|c| c.as_os_str().to_str())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((rel_str, entry.path()));
            }
        }
    }
    out
}

/// Generates a single Rust source file declaring `MUSL_INCLUDE_FILES`/`MUSL_LIB_FILES` --
/// `&[(&str, &[u8])]` arrays of (path relative to their own eventual `/usr/...` destination,
/// embedded content) -- consumed by `sys/modules/oxfs/src/lib.rs`'s `format_fresh_filesystem` via a
/// single `include!(env!("MUSL_RUNTIME_MANIFEST_PATH"))`, feeding its own `seed_tree` helper. This
/// is real, on-target runtime content a real on-target compile needs (musl's headers/crt/
/// `libc.a`), not just a compiler binary itself -- originally built for TinyCC (this project's
/// first on-target C compiler, since removed once Clang/LLVM superseded it), now also what
/// Clang/LLVM's own on-target `clang`/`ld.lld` link against (see CLAUDE.md's Clang/LLVM port
/// section).
///
/// Written as a real generated file with literal absolute `include_bytes!` paths, not the
/// `env!()`-indirected `cargo:rustc-env`-per-file pattern every other embedded ELF in this build
/// script uses -- deliberately: this is ~230 individual files (217 musl headers alone), not a
/// handful of named applets each already needing its own unique identifier for other reasons (a
/// Kconfig symbol, a load address). Inventing and sanitizing ~230 one-off env var names for data
/// that has no other reason to need a name would be pure ceremony. The generated file is itself a
/// build artifact -- never checked in, already host-specific -- so embedding this host's own
/// absolute paths directly is no less portable than the indirection used elsewhere.
fn write_musl_runtime_manifest(musl_sysroot: &Path) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let out_dir = Path::new(manifest_dir).join("target/generated");
    std::fs::create_dir_all(&out_dir).expect("failed to create target/generated");
    let out_path = out_dir.join("musl_runtime_manifest.rs");

    let mut src = String::new();
    let write_array = |src: &mut String, array_name: &str, files: &[(String, PathBuf)]| {
        src.push_str(&format!("pub static {array_name}: &[(&str, &[u8])] = &[\n"));
        for (rel, abs) in files {
            src.push_str(&format!(
                "    ({rel:?}, include_bytes!({:?})),\n",
                abs.display()
            ));
        }
        src.push_str("];\n\n");
    };

    // /usr/include -- musl's own real header tree, embedded whole (not a hand-curated subset --
    // even a trivial `printf` pulls in a nontrivial closure of internal `bits/*.h`/`features.h`
    // headers, and the full tree is already sitting here post-`make install` at zero extra build
    // cost).
    let mut headers = collect_dir_files(&musl_sysroot.join("include"));
    headers.sort();
    write_array(&mut src, "MUSL_INCLUDE_FILES", &headers);

    // /usr/lib -- crt objects (PIE and static-PIE ones included) and every musl-produced `.a`
    // (libc.a plus its small stub archives, for `-lm`/`-lpthread` link-line compatibility even
    // though musl merges everything into libc.a). Skipped: the shared libraries `libc.so` (with its
    // `ld-musl-x86_64.so.1` link) and `libgcc_s.so`, which oxfs puts in `/lib` with `/usr/lib`
    // symlinks to them, `musl-gcc.specs`, a host build tool file, and `libunwind.a`, LLVM's,
    // which the libc++ list installs (it sits in this sysroot too, and both lists naming it gave
    // `/usr/lib` two records of that name).
    let mut lib_files: Vec<(String, PathBuf)> = collect_dir_files(&musl_sysroot.join("lib"))
        .into_iter()
        .filter(|(rel, _)| {
            !matches!(
                rel.as_str(),
                "libc.so" | "ld-musl-x86_64.so.1" | "libgcc_s.so" | "musl-gcc.specs" | "libunwind.a"
            )
        })
        .collect();
    lib_files.sort();
    write_array(&mut src, "MUSL_LIB_FILES", &lib_files);

    std::fs::write(&out_path, src)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", out_path.display()));
    out_path
}

/// The triple this project's real on-target Clang/LLVM port builds for -- genuine `Triple::
/// OxideBSD` OS identity (see `external/apache2/llvm`'s `oxidebsd` branch), `musl` environment
/// so LLVM/Clang's existing `Triple::isMusl()`-gated behavior (dynamic-linker naming, static/PIE
/// defaults, CRT object selection in `Gnu.cpp`) applies for free, matching real musl-linux
/// conventions the project's musl fork already provides on disk.
const CLANG_TARGET_TRIPLE: &str = "x86_64-unknown-oxidebsd-musl";

/// Recursively copies `src` into `dest`, creating directories as needed. Only used by
/// `vendor_linux_uapi_headers` below, which needs a plain directory copy from a location outside
/// this repo (the host's own `/usr/include`) -- `collect_dir_files` isn't a fit since that returns
/// `include_bytes!`-ready paths for a generated Rust source, not a real filesystem copy.
fn copy_dir_recursive(src: &Path, dest: &Path) {
    std::fs::create_dir_all(dest)
        .unwrap_or_else(|e| panic!("failed to create {}: {e}", dest.display()));
    let Ok(entries) = std::fs::read_dir(src) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let dest_path = dest.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&entry.path(), &dest_path);
        } else if file_type.is_file() {
            std::fs::copy(entry.path(), &dest_path)
                .unwrap_or_else(|e| panic!("failed to copy {}: {e}", entry.path().display()));
        }
    }
}

/// Idempotently vendors a handful of real Linux kernel uapi headers (`linux/`, `asm/`,
/// `asm-generic/`) from the *host's* own `/usr/include` into the musl sysroot. Needed only by
/// libc++'s own `src/atomic.cpp` (`#ifdef __linux__ #include <linux/futex.h>`, unconditional in
/// this LLVM version) -- musl itself needs none of this. Safe to vendor verbatim:
/// `linux/futex.h`'s `FUTEX_WAIT=0`/`FUTEX_WAKE=1`/`FUTEX_PRIVATE=128` are confirmed to exactly
/// match this kernel's own real `do_futex` opcode numbering (`sys/process/limits.rs`), and the
/// whole directory is GPL-2.0-with-Linux-syscall-note licensed specifically to permit this exact
/// kind of userspace consumption (same exception real libc's like musl/glibc themselves rely on).
/// A one-time copy (checked via `linux/futex.h`'s own presence) -- these never change once copied.
fn vendor_linux_uapi_headers(musl_sysroot: &Path) {
    if musl_sysroot.join("include/linux/futex.h").exists() {
        return;
    }
    for name in ["linux", "asm", "asm-generic"] {
        let src = Path::new("/usr/include").join(name);
        if src.exists() {
            copy_dir_recursive(&src, &musl_sysroot.join("include").join(name));
        }
    }
}

/// Builds a *host-executable* Clang+LLD cross compiler (`--target=x86_64-unknown-oxidebsd-musl`)
/// from `external/apache2/llvm` -- see CLAUDE.md's Clang/LLVM port section. First stage of a
/// two-stage bootstrap: this compiler runs on the build host but targets OxideBSD, and exists only
/// to build the target's own C++ runtime (`build_llvm_target_runtimes`) and the *real*,
/// on-target-executable clang+lld (`build_llvm_target_toolchain`) below.
///
/// X86-only, clang+lld only (no clang-tools-extra/lldb/mlir/polly), no tests/docs/examples --
/// this is a build tool, not a product install. `LLVM_ENABLE_EH`/`RTTI=OFF` matches LLVM's own
/// upstream default. Real, multi-hour-on-a-clean-checkout cost -- staleness-gated, but **not** a
/// full recursive walk of `external/apache2/llvm` (600+MB, tens of thousands of files):
/// `cargo:rerun-if-changed` is scoped to just the directories this project actually patches,
/// matching `build_musl_sysroot`'s own directory-level (not per-file) scoping.
fn build_llvm_host_toolchain() -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let llvm_root = Path::new(manifest_dir).join("external/apache2/llvm");
    let build_dir = toolchain_dir().join("build/llvm-host");
    let clang_bin = build_dir.join("bin/clang-23");
    let lld_bin = build_dir.join("bin/lld");

    for dir in [
        "clang/lib/Driver",
        "clang/lib/Basic",
        "llvm/include/llvm/TargetParser",
        "lld/ELF",
    ] {
        println!("cargo:rerun-if-changed={}", llvm_root.join(dir).display());
    }
    // An update of the vendored tree changes its version, whichever directories it touched: an
    // update confined to `llvm/lib` once left the old compiler in place.
    let llvm_version_file = llvm_root.join("cmake/Modules/LLVMVersion.cmake");
    println!("cargo:rerun-if-changed={}", llvm_version_file.display());

    let build_rs_mtime = std::fs::metadata(Path::new(manifest_dir).join("build.rs"))
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::now());
    let freshness_floor = build_rs_mtime
        .max(latest_mtime(&llvm_root.join("clang/lib/Driver")))
        .max(latest_mtime(&llvm_root.join("lld/ELF")))
        .max(
            std::fs::metadata(&llvm_version_file)
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH),
        );
    let already_fresh = [&clang_bin, &lld_bin].into_iter().all(|p| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .map(|m| m >= freshness_floor)
            .unwrap_or(false)
    });
    if already_fresh {
        return build_dir;
    }

    // Same configure-args stamp as `build_llvm_target_toolchain` (see there): a flag added to this
    // list must actually reach an existing build dir.
    let mut configure_args: Vec<String> = vec![
        "-G".into(),
        "Ninja".into(),
        "-S".into(),
        llvm_root.join("llvm").display().to_string(),
        "-B".into(),
        build_dir.display().to_string(),
    ];
    configure_args.extend(
        [
            // Keeps a commit to the LLVM fork from changing the host compiler's identity. clang
            // embeds the repo revision in its version string, and a precompiled header built by
            // a different revision is rejected outright -- found live: committing the fork's own
            // driver change broke the next target-clang rebuild with "PCH file ... built from a
            // different branch ... than the compiler". See also the stale-PCH sweep in
            // `build_llvm_target_toolchain`, for real compiler changes.
            "-DLLVM_APPEND_VC_REV=OFF",
            "-DLLVM_ENABLE_PROJECTS=clang;lld",
                "-DLLVM_TARGETS_TO_BUILD=X86",
                "-DCMAKE_BUILD_TYPE=Release",
                "-DLLVM_ENABLE_EH=OFF",
                "-DLLVM_ENABLE_RTTI=OFF",
                "-DLLVM_INCLUDE_TESTS=OFF",
                "-DLLVM_INCLUDE_EXAMPLES=OFF",
                "-DLLVM_INCLUDE_BENCHMARKS=OFF",
                "-DLLVM_INCLUDE_DOCS=OFF",
                "-DLLVM_BUILD_TOOLS=ON",
                "-DCLANG_INCLUDE_TESTS=OFF",
                "-DCLANG_ENABLE_ARCMT=OFF",
                "-DCLANG_ENABLE_STATIC_ANALYZER=OFF",
                "-DCLANG_BUILD_TOOLS=ON",
                "-DLLVM_ENABLE_ZLIB=OFF",
                "-DLLVM_ENABLE_ZSTD=OFF",
                "-DLLVM_ENABLE_LIBXML2=OFF",
                "-DLLVM_ENABLE_TERMINFO=OFF",
                "-DLLVM_ENABLE_LIBPFM=OFF",
                "-DLLVM_ENABLE_LIBEDIT=OFF",
            "-DLLVM_CCACHE_BUILD=ON",
            "-DLLVM_PARALLEL_LINK_JOBS=2",
        ]
        .map(String::from),
    );
    let configure_stamp = build_dir.join("oxidebsd-configure-args.stamp");
    let configure_args_text = configure_args.join("\n");
    let configure_changed = std::fs::read_to_string(&configure_stamp)
        .map(|old| old != configure_args_text)
        .unwrap_or(true);
    if configure_changed || !build_dir.join("build.ninja").exists() {
        std::fs::create_dir_all(&build_dir).expect("failed to create toolchain/build/llvm-host");
        let status = Command::new("cmake")
            .args(&configure_args)
            .status()
            .unwrap_or_else(|e| panic!("failed to run cmake for toolchain/build/llvm-host: {e}"));
        if !status.success() {
            panic!("cmake configure for toolchain/build/llvm-host failed: {status}");
        }
        std::fs::write(&configure_stamp, &configure_args_text)
            .expect("failed to write toolchain/build/llvm-host configure stamp");
    }

    let status = Command::new("ninja")
        .current_dir(&build_dir)
        .args(["clang", "lld"])
        .status()
        .unwrap_or_else(|e| panic!("failed to run ninja for toolchain/build/llvm-host: {e}"));
    if !status.success() {
        panic!("building toolchain/build/llvm-host (host clang+lld) failed: {status}");
    }

    build_dir
}

/// Builds the target's fully statically self-contained C++ runtime (libc++/libc++abi/libunwind)
/// and compiler-rt's builtins library, both using `build_llvm_host_toolchain`'s cross compiler --
/// LLVM/Clang's own source is C++ and needs a real *target* C++ standard library to compile
/// against, so this must happen before `build_llvm_target_toolchain` below, not after.
///
/// **Both `LIBCXX_STATICALLY_LINK_ABI_IN_STATIC_LIBRARY` and its libunwind-side counterpart
/// (`LIBCXXABI_STATICALLY_LINK_UNWINDER_IN_STATIC_LIBRARY`) are real, independent, non-cascading
/// flags** -- found live: setting only `LIBCXX_ENABLE_STATIC_ABI_LIBRARY` (whose doc text implies
/// it controls this) merges libc++abi's own symbols into `libc++.a` but leaves libunwind's
/// (`_Unwind_Resume`, etc.) undefined at final link time. Without both, a real link against
/// `libc++.a` alone (what the OxideBSD driver's inherited generic `-lc++` link line does)
/// fails with undefined `__cxa_throw`/`_Unwind_Resume`/exception-class vtable symbols.
fn build_llvm_target_runtimes(host_build: &Path, musl_sysroot: &Path) {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let llvm_root = Path::new(manifest_dir).join("external/apache2/llvm");
    let libcxx_out = host_build.join(format!("lib/{CLANG_TARGET_TRIPLE}/libc++.a"));
    let compiler_rt_build = toolchain_dir().join("build/compiler-rt");
    let builtins_dest = host_build.join(format!(
        "lib/clang/23/lib/{CLANG_TARGET_TRIPLE}/libclang_rt.builtins.a"
    ));

    let freshness_floor = std::fs::metadata(host_build.join("bin/clang-23"))
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::now());
    let already_fresh = [&libcxx_out, &builtins_dest].into_iter().all(|p| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .map(|m| m >= freshness_floor)
            .unwrap_or(false)
    });
    if already_fresh {
        return;
    }

    // compiler-rt builtins: a standalone, bare-metal-style configure with no OS-specific detection
    // at all -- these are freestanding numeric helpers with no syscalls of their own.
    if !compiler_rt_build.join("build.ninja").exists() {
        std::fs::create_dir_all(&compiler_rt_build)
            .expect("failed to create toolchain/build/compiler-rt");
        let host_clang = host_build.join("bin/clang");
        let status = Command::new("cmake")
            .args(["-G", "Ninja", "-S"])
            .arg(llvm_root.join("compiler-rt"))
            .arg("-B")
            .arg(&compiler_rt_build)
            .arg(format!(
                "-DLLVM_CMAKE_DIR={}",
                host_build.join("lib/cmake/llvm").display()
            ))
            .arg(format!("-DCMAKE_C_COMPILER={}", host_clang.display()))
            .arg(format!("-DCMAKE_ASM_COMPILER={}", host_clang.display()))
            .arg(format!("-DCMAKE_C_COMPILER_TARGET={CLANG_TARGET_TRIPLE}"))
            .arg(format!("-DCMAKE_ASM_COMPILER_TARGET={CLANG_TARGET_TRIPLE}"))
            .arg(format!("-DCMAKE_SYSROOT={}", musl_sysroot.display()))
            .args([
                format!("-DCMAKE_C_FLAGS=-static {}", file_prefix_map()).as_str(),
                "-DCOMPILER_RT_BUILD_BUILTINS=ON",
                "-DCOMPILER_RT_BUILD_SANITIZERS=OFF",
                "-DCOMPILER_RT_BUILD_XRAY=OFF",
                "-DCOMPILER_RT_BUILD_LIBFUZZER=OFF",
                "-DCOMPILER_RT_BUILD_PROFILE=OFF",
                "-DCOMPILER_RT_BUILD_MEMPROF=OFF",
                "-DCOMPILER_RT_BUILD_ORC=OFF",
                "-DCOMPILER_RT_BUILD_CTX_PROFILE=OFF",
                "-DCOMPILER_RT_BAREMETAL_BUILD=ON",
                "-DCOMPILER_RT_DEFAULT_TARGET_ONLY=ON",
                "-DCMAKE_SYSTEM_NAME=Generic",
                "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
            ])
            .status()
            .unwrap_or_else(|e| panic!("failed to run cmake for toolchain/build/compiler-rt: {e}"));
        if !status.success() {
            panic!("cmake configure for toolchain/build/compiler-rt failed: {status}");
        }
    }
    let status = Command::new("ninja")
        .current_dir(&compiler_rt_build)
        .arg("clang_rt.builtins-x86_64")
        .status()
        .unwrap_or_else(|e| panic!("failed to build compiler-rt builtins: {e}"));
    if !status.success() {
        panic!("building compiler-rt builtins failed: {status}");
    }
    std::fs::create_dir_all(builtins_dest.parent().unwrap())
        .expect("failed to create compiler-rt builtins install dir");
    std::fs::copy(
        compiler_rt_build.join("lib/generic/libclang_rt.builtins-x86_64.a"),
        &builtins_dest,
    )
    .unwrap_or_else(|e| panic!("failed to install compiler-rt builtins: {e}"));

    // libc++/libc++abi/libunwind: reconfigures host_build in place to add LLVM's multi-target
    // "runtimes" mechanism -- the officially supported way to build these three interdependent
    // runtimes against a fresh Clang for an arbitrary target. `RUNTIMES_<target>_FOO` cache
    // variables are forwarded generically as `-DFOO=...` to the nested configure (`llvm/runtimes/
    // CMakeLists.txt`'s `append_passthrough_options`) -- not a fixed allowlist, so every flag
    // needed for full static self-containment can be set directly on this first configure.
    let p = format!("RUNTIMES_{CLANG_TARGET_TRIPLE}_");
    let status = Command::new("cmake")
        .current_dir(host_build)
        .arg("-DLLVM_ENABLE_RUNTIMES=libcxx;libcxxabi;libunwind")
        .arg(format!("-DLLVM_RUNTIME_TARGETS={CLANG_TARGET_TRIPLE}"))
        .arg(format!("-D{p}CMAKE_SYSROOT={}", musl_sysroot.display()))
        .arg(format!("-D{p}CMAKE_BUILD_TYPE=MinSizeRel"))
        .arg(format!("-D{p}CMAKE_C_FLAGS=-static {}", file_prefix_map()))
        .arg(format!("-D{p}CMAKE_CXX_FLAGS=-static {}", file_prefix_map()))
        .arg(format!("-D{p}LIBCXX_ENABLE_SHARED=OFF"))
        .arg(format!("-D{p}LIBCXX_ENABLE_STATIC=ON"))
        .arg(format!("-D{p}LIBCXX_ENABLE_FILESYSTEM=ON"))
        .arg(format!("-D{p}LIBCXX_ENABLE_THREADS=ON"))
        .arg(format!("-D{p}LIBCXX_HAS_MUSL_LIBC=ON"))
        .arg(format!("-D{p}LIBCXX_ENABLE_STATIC_ABI_LIBRARY=ON"))
        .arg(format!(
            "-D{p}LIBCXX_STATICALLY_LINK_ABI_IN_STATIC_LIBRARY=ON"
        ))
        .arg(format!("-D{p}LIBCXXABI_ENABLE_SHARED=OFF"))
        .arg(format!("-D{p}LIBCXXABI_ENABLE_STATIC=ON"))
        .arg(format!("-D{p}LIBCXXABI_USE_LLVM_UNWINDER=ON"))
        .arg(format!("-D{p}LIBCXXABI_ENABLE_STATIC_UNWINDER=ON"))
        .arg(format!(
            "-D{p}LIBCXXABI_STATICALLY_LINK_UNWINDER_IN_STATIC_LIBRARY=ON"
        ))
        .arg(format!("-D{p}LIBUNWIND_ENABLE_SHARED=OFF"))
        .arg(format!("-D{p}LIBUNWIND_ENABLE_STATIC=ON"))
        .arg(".")
        .status()
        .unwrap_or_else(|e| panic!("failed to reconfigure toolchain/build/llvm-host for runtimes: {e}"));
    if !status.success() {
        panic!("cmake reconfigure for target runtimes failed: {status}");
    }
    let status = Command::new("ninja")
        .current_dir(host_build)
        .arg(format!("runtimes-{CLANG_TARGET_TRIPLE}"))
        .status()
        .unwrap_or_else(|e| panic!("failed to build target runtimes: {e}"));
    if !status.success() {
        panic!("building target runtimes (libc++/libc++abi/libunwind) failed: {status}");
    }
    // ninja leaves `libc++.a` untouched when nothing it depends on changed (e.g. a driver-only
    // edit relinked the host clang) -- but the freshness check above compares it against the
    // host clang's mtime, so without this it reads "stale" forever and every build re-runs the
    // runtimes reconfigure. It *is* up to date as of right now.
    std::fs::File::options()
        .write(true)
        .open(&libcxx_out)
        .and_then(|f| f.set_modified(std::time::SystemTime::now()))
        .unwrap_or_else(|e| panic!("failed to bump {} mtime: {e}", libcxx_out.display()));
}

/// Builds the real, on-target-executable clang+lld (this port's actual deliverable) using
/// `build_llvm_host_toolchain`'s cross compiler as `CMAKE_C_COMPILER`/`CMAKE_CXX_COMPILER` --
/// build=host, host=target=OxideBSD (an ordinary two-stage cross-compile, not a true three-system
/// "Canadian Cross" -- see CLAUDE.md's Clang/LLVM port section). Reuses the host build's own
/// already-built `llvm-tblgen`/`clang-tblgen` via `LLVM_NATIVE_BUILD`/`CLANG_NATIVE_BUILD` (target
/// binaries can't run on this host during a `cmake`/`try_compile` step). `CMAKE_FIND_ROOT_PATH*`
/// is load-bearing, not boilerplate: without it, CMake's own `find_package(Backtrace)` (and
/// similar) search the *host's* `/usr/include` and incorrectly find host-only glibc headers musl
/// doesn't provide (`execinfo.h` is the real one that broke this live). `-DDEFAULT_SYSROOT=/usr`
/// bakes in oxfs's real on-target musl layout (`/usr/include`, `/usr/lib` -- see
/// `format_fresh_filesystem`'s own seeding) so on-target invocations need no extra `--sysroot`
/// flag. **It was `-DCLANG_DEFAULT_SYSROOT` for the whole original port -- not a real cmake
/// variable** (cached as `UNINITIALIZED`, `config.h` got `DEFAULT_SYSROOT ""`), so the on-target
/// sysroot was silently empty. C compiles hid it: cc1's own `InitHeaderSearch` falls back to
/// `/usr/include` for triples the driver doesn't claim, and `OxideBSD::OxideBSD` registers
/// `/usr/lib` explicitly. libc++ headers have no such fallback -- found by the first on-target
/// `clang++` run.
fn build_llvm_target_toolchain(host_build: &Path, musl_sysroot: &Path) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let llvm_src = Path::new(manifest_dir).join("external/apache2/llvm/llvm");
    let build_dir = Path::new(manifest_dir).join("target/llvm-target-build");
    let clang_bin = build_dir.join("bin/clang-23");
    let lld_bin = build_dir.join("bin/lld");

    // Real, previously-live build-caching gotcha, the same class CLAUDE.md's std-target section
    // already documents for `build_std_oxidebsd_userland_crate`/`sys/modules/oxfs`, hit here too:
    // this staleness check only ever compared against the *host* build's own `libc++.a` mtime,
    // never `musl_sysroot`'s -- so patching musl and rebuilding it (this function's own caller
    // already does that unconditionally) left `clang_bin`/`lld_bin` looking perfectly "fresh"
    // and skipped `ninja` entirely, silently keeping the on-target `clang`/`lld` binaries linked
    // against the *old* musl. Found live: a real musl `execve.c` fix (a stale
    // `MAX_EXECVE_ENTRIES` truncating a real `clang -cc1` subprocess's own argv) never actually
    // took effect in the seeded `/bin/clang` until this was fixed, even though the fresh musl
    // source was rebuilt correctly every time.
    let host_clang = host_build.join("bin/clang");
    let host_clangxx = host_build.join("bin/clang++");
    let mut configure_args: Vec<String> = vec![
        "-G".into(),
        "Ninja".into(),
        "-S".into(),
        llvm_src.display().to_string(),
        "-B".into(),
        build_dir.display().to_string(),
        "-DCMAKE_SYSTEM_NAME=Linux".into(),
        "-DCMAKE_SYSTEM_PROCESSOR=x86_64".into(),
        format!("-DCMAKE_C_COMPILER={}", host_clang.display()),
        format!("-DCMAKE_CXX_COMPILER={}", host_clangxx.display()),
        format!("-DCMAKE_ASM_COMPILER={}", host_clang.display()),
        format!("-DCMAKE_C_COMPILER_TARGET={CLANG_TARGET_TRIPLE}"),
        format!("-DCMAKE_CXX_COMPILER_TARGET={CLANG_TARGET_TRIPLE}"),
        format!("-DCMAKE_ASM_COMPILER_TARGET={CLANG_TARGET_TRIPLE}"),
        format!("-DCMAKE_SYSROOT={}", musl_sysroot.display()),
        format!("-DCMAKE_C_FLAGS=-static -fuse-ld=lld {}", file_prefix_map()),
        format!("-DCMAKE_CXX_FLAGS=-static -fuse-ld=lld {}", file_prefix_map()),
        "-DCMAKE_EXE_LINKER_FLAGS=-static -fuse-ld=lld".into(),
        "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY".into(),
        "-DCMAKE_CROSSCOMPILING=TRUE".into(),
        format!("-DCMAKE_FIND_ROOT_PATH={}", musl_sysroot.display()),
        format!("-DLLVM_NATIVE_BUILD={}", host_build.display()),
        format!("-DCLANG_NATIVE_BUILD={}", host_build.display()),
        // Without this the on-target clang bakes in the build's own guessed host triple
        // (`x86_64-unknown-linux-gnu`), so every on-target invocation needed an explicit
        // `--target=`. Touches `llvm-config.h` -- changing it is a near-full rebuild.
        format!("-DLLVM_DEFAULT_TARGET_TRIPLE={CLANG_TARGET_TRIPLE}"),
    ];
    configure_args.extend(
        [
            "-DCMAKE_FIND_ROOT_PATH_MODE_PROGRAM=NEVER",
            "-DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY",
            "-DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY",
            "-DCMAKE_FIND_ROOT_PATH_MODE_PACKAGE=ONLY",
            "-DLLVM_ENABLE_PROJECTS=clang;lld",
            "-DLLVM_TARGETS_TO_BUILD=X86",
            "-DCMAKE_BUILD_TYPE=MinSizeRel",
            "-DLLVM_ENABLE_EH=OFF",
            "-DLLVM_ENABLE_RTTI=OFF",
            "-DLLVM_ENABLE_THREADS=OFF",
            "-DLLVM_INCLUDE_TESTS=OFF",
            "-DLLVM_INCLUDE_EXAMPLES=OFF",
            "-DLLVM_INCLUDE_BENCHMARKS=OFF",
            "-DLLVM_INCLUDE_DOCS=OFF",
            "-DLLVM_BUILD_TOOLS=ON",
            "-DCLANG_INCLUDE_TESTS=OFF",
            "-DCLANG_ENABLE_ARCMT=OFF",
            "-DCLANG_ENABLE_STATIC_ANALYZER=OFF",
            "-DCLANG_BUILD_TOOLS=ON",
            "-DDEFAULT_SYSROOT=/usr",
            "-DLLVM_ENABLE_ZLIB=OFF",
            "-DLLVM_ENABLE_ZSTD=OFF",
            "-DLLVM_ENABLE_LIBXML2=OFF",
            "-DLLVM_ENABLE_TERMINFO=OFF",
            "-DLLVM_ENABLE_LIBPFM=OFF",
            "-DLLVM_ENABLE_LIBEDIT=OFF",
            "-DLLVM_CCACHE_BUILD=ON",
            "-DLLVM_PARALLEL_LINK_JOBS=2",
        ]
        .map(String::from),
    );
    // The configure args themselves are a staleness input: a cmake cache variable added to the
    // list above must force a reconfigure + rebuild. Found live -- `LLVM_DEFAULT_TARGET_TRIPLE`
    // was added here and silently never applied (the build dir was only ever configured once,
    // and mtimes alone called the binaries fresh).
    let configure_stamp = build_dir.join("oxidebsd-configure-args.stamp");
    let configure_args_text = configure_args.join("\n");
    let configure_changed = std::fs::read_to_string(&configure_stamp)
        .map(|old| old != configure_args_text)
        .unwrap_or(true);

    let musl_libc_mtime = std::fs::metadata(musl_sysroot.join("lib/libc.a"))
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
    // The patched driver sources compile into this clang too, not just the host one. Depending
    // on them only transitively (host clang -> runtimes -> libc++.a) was a real gap, found live:
    // a driver edit relinks the host clang, but libc++ doesn't depend on the driver, so the
    // no-op runtimes rebuild never moved libc++.a's mtime and this binary was judged fresh.
    // lld's sources the same way: OxideBSD patches them too (`-m elf_x86_64_oxidebsd`).
    let driver_mtime =
        latest_mtime(&Path::new(manifest_dir).join("external/apache2/llvm/clang/lib/Driver"))
            .max(latest_mtime(&Path::new(manifest_dir).join("external/apache2/llvm/lld/ELF")));
    let freshness_floor =
        std::fs::metadata(host_build.join(format!("lib/{CLANG_TARGET_TRIPLE}/libc++.a")))
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::now())
            .max(musl_libc_mtime)
            .max(driver_mtime);
    let already_fresh = !configure_changed
        && [&clang_bin, &lld_bin].into_iter().all(|p| {
            std::fs::metadata(p)
                .and_then(|m| m.modified())
                .map(|m| m >= freshness_floor)
                .unwrap_or(false)
        });
    if already_fresh {
        return build_dir;
    }

    // `ninja` has no dependency edge from `musl_sysroot`'s own libraries to this build's *link*
    // steps (they're resolved by the linker via `-DCMAKE_SYSROOT=`, never recorded as
    // ninja-tracked inputs) -- so if `clang_bin`/`lld_bin` are merely musl-stale (already
    // compiled, just linked against an old `libc.a`), plain `ninja clang lld` below would see its
    // own build graph as fully satisfied and do nothing at all. Deleting just the final output
    // binaries forces ninja to consider those two link edges outstanding and redo them -- a real
    // relink using already-compiled object files, not a full rebuild.
    for bin in [&clang_bin, &lld_bin] {
        let _ = std::fs::remove_file(bin);
    }
    if configure_changed || !build_dir.join("build.ninja").exists() {
        std::fs::create_dir_all(&build_dir).expect("failed to create target/llvm-target-build");
        // Changed arguments start from an empty cache. Given a different compiler (the host
        // Clang moved to `toolchain/`), CMake deletes its own cache and configures again without
        // any of these -D options, and this source tree has no tests, examples or docs for its
        // defaults to find.
        if configure_changed {
            let _ = std::fs::remove_file(build_dir.join("CMakeCache.txt"));
            let _ = std::fs::remove_dir_all(build_dir.join("CMakeFiles"));
        }
        let status = Command::new("cmake")
            .args(&configure_args)
            .status()
            .unwrap_or_else(|e| panic!("failed to run cmake for llvm-target-build: {e}"));
        if !status.success() {
            panic!("cmake configure for llvm-target-build failed: {status}");
        }
        std::fs::write(&configure_stamp, &configure_args_text)
            .expect("failed to write llvm-target-build configure stamp");
    }

    // Precompiled headers are only valid for the exact compiler that built them (clang rejects a
    // PCH from a different compiler revision outright), but ninja has no edge from the host
    // compiler binary to them. Any PCH older than the current host clang is swept so ninja
    // regenerates it -- found live, see `build_llvm_host_toolchain`'s `LLVM_APPEND_VC_REV`.
    let host_clang_mtime = std::fs::metadata(host_build.join("bin/clang-23"))
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
    for (_, pch) in collect_dir_files(&build_dir) {
        let is_stale_pch = pch.extension().is_some_and(|e| e == "pch")
            && std::fs::metadata(&pch)
                .and_then(|m| m.modified())
                .is_ok_and(|m| m < host_clang_mtime);
        if is_stale_pch {
            let _ = std::fs::remove_file(&pch);
        }
    }

    let status = Command::new("ninja")
        .current_dir(&build_dir)
        .args(["clang", "lld"])
        .status()
        .unwrap_or_else(|e| panic!("failed to run ninja for llvm-target-build: {e}"));
    if !status.success() {
        panic!("building llvm-target-build (on-target clang+lld) failed: {status}");
    }

    // This build's own resource dir needs the compiler-rt builtins archive too, not just the
    // host build's (`build_llvm_target_runtimes` only installed it into `host_build`'s resource
    // dir, used by the *host* cross compiler during bootstrap) -- `write_clang_runtime_manifest`
    // below embeds whatever's actually present here, and the on-target clang's own binary-
    // relative resource-dir lookup needs to find it at this exact path. Found live: a real,
    // on-target `ld.lld` invocation failed with a silent exit 1 (see this port's own diagnostic
    // history) tracing back to a raw `open("/lib/clang/23/lib/.../libclang_rt.builtins.a")`
    // returning `ENOENT` -- every *other* runtime file opened fine.
    let target_builtins_dest = build_dir.join(format!(
        "lib/clang/23/lib/{CLANG_TARGET_TRIPLE}/libclang_rt.builtins.a"
    ));
    std::fs::create_dir_all(target_builtins_dest.parent().unwrap())
        .expect("failed to create target build's own compiler-rt builtins install dir");
    std::fs::copy(
        host_build.join(format!(
            "lib/clang/23/lib/{CLANG_TARGET_TRIPLE}/libclang_rt.builtins.a"
        )),
        &target_builtins_dest,
    )
    .expect("failed to install compiler-rt builtins into the target build's own resource dir");

    // Strip before embedding -- real ~30% size reduction, pure symbol/debug-info removal.
    for bin in [&clang_bin, &lld_bin] {
        let status = Command::new(host_build.join("bin/llvm-strip"))
            .arg(bin)
            .status()
            .unwrap_or_else(|e| panic!("failed to strip {}: {e}", bin.display()));
        if !status.success() {
            panic!("stripping {} failed: {status}", bin.display());
        }
    }

    build_dir
}

/// Generates `CLANG_RESOURCE_FILES` (mirrors `write_musl_runtime_manifest`'s own pattern): clang's
/// own resource-dir intrinsic headers (`stddef.h`/`stdarg.h`/x86 intrinsics/...) plus the
/// compiler-rt builtins archive `build_llvm_target_runtimes` installs, seeded on-target under
/// `/lib/clang/23` -- clang's own binary-relative default resource-dir location (`<bindir>/../lib/
/// clang/<ver>`), distinct from `--sysroot`/`DEFAULT_SYSROOT` (which only governs
/// `/usr/include`+`/usr/lib`).
fn write_clang_runtime_manifest(target_build: &Path) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let out_dir = Path::new(manifest_dir).join("target/generated");
    std::fs::create_dir_all(&out_dir).expect("failed to create target/generated");
    let out_path = out_dir.join("clang_runtime_manifest.rs");

    let mut files = collect_dir_files(&target_build.join("lib/clang/23"));
    files.sort();

    let mut src = String::from("pub static CLANG_RESOURCE_FILES: &[(&str, &[u8])] = &[\n");
    for (rel, abs) in &files {
        src.push_str(&format!(
            "    ({rel:?}, include_bytes!({:?})),\n",
            abs.display()
        ));
    }
    src.push_str("];\n");

    std::fs::write(&out_path, src)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", out_path.display()));
    out_path
}

/// Generates `LIBCXX_INCLUDE_FILES`/`LIBCXX_TARGET_INCLUDE_FILES`/`LIBCXX_LIB_FILES` (same idiom as
/// `write_musl_runtime_manifest`): the C++ runtime `build_llvm_target_runtimes` already builds for
/// the target clang's *own* link, now seeded on-target too so `clang++` can use it. FreeBSD's
/// layout: generic headers at `/usr/include/c++/v1`, the per-triple `__config_site` at
/// `/usr/include/<triple>/c++/v1` (where the fork's `OxideBSD::addLibCxxIncludePaths` looks), and
/// the archives in `/usr/lib` beside `libc.a`. `libc++.a` already has libc++abi+libunwind merged
/// in (see `build_llvm_target_runtimes`); the standalone archives ride along for anyone linking
/// `-lc++abi`/`-lunwind` explicitly. `libc++.modules.json` (C++20 `import std;` metadata, whose
/// module sources were never installed) is skipped.
fn write_libcxx_runtime_manifest(host_build: &Path) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let out_dir = Path::new(manifest_dir).join("target/generated");
    std::fs::create_dir_all(&out_dir).expect("failed to create target/generated");
    let out_path = out_dir.join("libcxx_runtime_manifest.rs");

    let mut src = String::new();
    let mut write_array = |array_name: &str, mut files: Vec<(String, PathBuf)>| {
        files.sort();
        src.push_str(&format!("pub static {array_name}: &[(&str, &[u8])] = &[\n"));
        for (rel, abs) in &files {
            src.push_str(&format!(
                "    ({rel:?}, include_bytes!({:?})),\n",
                abs.display()
            ));
        }
        src.push_str("];\n\n");
    };

    write_array(
        "LIBCXX_INCLUDE_FILES",
        collect_dir_files(&host_build.join("include/c++/v1")),
    );
    write_array(
        "LIBCXX_TARGET_INCLUDE_FILES",
        collect_dir_files(&host_build.join(format!("include/{CLANG_TARGET_TRIPLE}/c++/v1"))),
    );
    let lib_dir = host_build.join(format!("lib/{CLANG_TARGET_TRIPLE}"));
    write_array(
        "LIBCXX_LIB_FILES",
        ["libc++.a", "libc++abi.a", "libc++experimental.a", "libunwind.a"]
            .into_iter()
            .map(|name| (name.to_string(), lib_dir.join(name)))
            .collect(),
    );

    std::fs::write(&out_path, src)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", out_path.display()));
    out_path
}

/// Cross-builds `usr.bin/make` (Simon Gerraty's portable bmake, vendored as a plain committed
/// tree, not a submodule) into a static `ET_EXEC` against `musl_sysroot`. Not built through
/// `configure`'s own `make` step: `make-bootstrap.sh` (which `configure` emits) needs no working
/// `make` on the build machine and produces the same binary. `configure` itself is fine
/// cross-compiling -- `--host=` makes it skip every run-test, which matters since this musl fork's
/// output can't execute on the build host (native OxideBSD syscall ABI). A dynamic PIE, as
/// `/usr/bin` programs are.
fn build_bmake(musl_sysroot: &Path) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest_dir).join("usr.bin/make");
    let out_dir = Path::new(manifest_dir).join("target/bmake");
    let bin = out_dir.join("bmake");
    println!("cargo:rerun-if-changed={}", src.display());

    let musl_mtime = std::fs::metadata(musl_sysroot.join("lib/libc.a"))
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::now());
    let src_mtime = collect_dir_files(&src)
        .into_iter()
        .filter_map(|(_, abs)| std::fs::metadata(abs).and_then(|m| m.modified()).ok())
        .max()
        .unwrap_or(std::time::SystemTime::now());
    let floor = musl_mtime.max(src_mtime).max(recipe_mtime("bmake", "dynamic-pie-file-prefix-map"));
    if std::fs::metadata(&bin)
        .and_then(|m| m.modified())
        .is_ok_and(|m| m >= floor)
    {
        return bin;
    }

    // Same reasoning as `build_busybox`: a musl header change isn't tracked by the
    // object files' own dependency info, so rebuild from scratch rather than trust incremental.
    let _ = std::fs::remove_dir_all(&out_dir);
    std::fs::create_dir_all(&out_dir).expect("failed to create target/bmake");
    let cc = musl_sysroot.join("bin/musl-gcc");
    let ldflags = "-pie";
    // MACHINE/MACHINE_ARCH forced: bmake's own probe would otherwise `uname -m` the *build host*.
    let status = Command::new(src.join("configure"))
        .current_dir(&out_dir)
        .env("CC", &cc)
        .env("LDFLAGS", &ldflags)
        .args([
            "--prefix=/usr",
            "--host=x86_64-unknown-linux-musl",
            "--with-default-sys-path=/usr/share/mk",
            "--without-makefile",
            "--with-machine=x86_64",
            "--with-machine_arch=x86_64",
            "--with-force-machine=x86_64",
            "--with-force-machine_arch=x86_64",
        ])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("failed to run bmake configure: {e}"));
    assert!(status.success(), "bmake configure failed: {status}");
    let status = Command::new("sh")
        .current_dir(&out_dir)
        .arg("./make-bootstrap.sh")
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("failed to run bmake make-bootstrap.sh: {e}"));
    assert!(status.success(), "bmake make-bootstrap.sh failed: {status}");
    assert!(bin.exists(), "bmake build produced no binary");
    bin
}

/// Builds the `zstd(1)` program from `external/bsd/zstd` (upstream, unpatched) into `out` with
/// the C compiler `cc` and `link_args`, in one compiler run over the library and the program
/// sources: no build directory inside the submodule, and none of the Makefile's probes of the
/// build host. Multithreaded compression (`-T`), no legacy formats, no zlib/lzma/lz4. Rebuilt
/// when a source or `extra_input` (musl's `libc.a`, for the target build) is newer than `out`.
fn build_zstd(cc: &Path, link_args: &[&str], out: &Path, extra_input: Option<&Path>) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest_dir).join("external/bsd/zstd");
    println!("cargo:rerun-if-changed={}", src.join("lib").display());
    println!("cargo:rerun-if-changed={}", src.join("programs").display());
    let mut sources: Vec<PathBuf> = Vec::new();
    for dir in ["lib/common", "lib/compress", "lib/decompress", "lib/dictBuilder", "programs"] {
        for entry in std::fs::read_dir(src.join(dir)).unwrap_or_else(|e| panic!("{dir}: {e}")) {
            let path = entry.unwrap().path();
            if matches!(path.extension().and_then(|e| e.to_str()), Some("c") | Some("S")) {
                sources.push(path);
            }
        }
    }
    sources.sort();
    let newest = sources
        .iter()
        .map(|p| p.as_path())
        .chain(extra_input)
        .filter_map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok())
        .max()
        .unwrap()
        .max(recipe_mtime("zstd", "file-prefix-map"));
    if std::fs::metadata(out).and_then(|m| m.modified()).is_ok_and(|m| m >= newest) {
        return out.to_path_buf();
    }
    std::fs::create_dir_all(out.parent().unwrap()).unwrap();
    let status = Command::new(cc)
        .args(["-O2", "-pthread", "-DZSTD_MULTITHREAD", "-DZSTD_LEGACY_SUPPORT=0", "-DBACKTRACE_ENABLE=0"])
        .arg("-I")
        .arg(src.join("lib"))
        .arg("-I")
        .arg(src.join("lib/common"))
        .args(link_args)
        .arg("-o")
        .arg(out)
        .args(&sources)
        .status()
        .unwrap_or_else(|e| panic!("failed to run {} for zstd: {e}", cc.display()));
    assert!(status.success(), "building zstd with {} failed: {status}", cc.display());
    out.to_path_buf()
}

/// Generates `BMAKE_MK_FILES` (every `*.mk` under `usr.bin/make/mk`, including `sys/*.mk`),
/// seeded by `sys/modules/oxfs` at `/usr/share/mk` -- same generated-`include!` idiom as
/// `write_clang_runtime_manifest`.
fn write_bmake_mk_manifest() -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let out_dir = Path::new(manifest_dir).join("target/generated");
    std::fs::create_dir_all(&out_dir).expect("failed to create target/generated");
    let out_path = out_dir.join("bmake_mk_manifest.rs");

    let mut files = collect_dir_files(&Path::new(manifest_dir).join("usr.bin/make/mk"));
    files.retain(|(rel, _)| rel.ends_with(".mk"));
    files.sort();

    let mut src = String::from("pub static BMAKE_MK_FILES: &[(&str, &[u8])] = &[\n");
    for (rel, abs) in &files {
        src.push_str(&format!(
            "    ({rel:?}, include_bytes!({:?})),\n",
            abs.display()
        ));
    }
    src.push_str("];\n");

    std::fs::write(&out_path, src)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", out_path.display()));
    out_path
}

/// Cross-builds `lib/ncurses` (vendored as a plain committed tree, not a submodule -- same
/// reasoning as `build_bmake`'s own doc comment: no single canonical upstream git repo to fork,
/// just versioned tarball releases from invisible-island.net -- into `lib/ncurses` rather than
/// `external/mit/`, deliberately matching FreeBSD's own base `lib/ncurses` layout, see CLAUDE.md's
/// ncurses/nano/nvi section) into a static `libncursesw.a`/`libpanelw.a`/`libmenuw.a`/`libformw.a`
/// + headers against `musl_sysroot`, installed to its own `target/ncurses-sysroot` (kept separate
/// from `musl_sysroot` itself -- ncurses is a real optional base component layered on musl, not
/// part of musl's own libc).
///
/// **Library + headers only, deliberately** -- `--without-progs` skips `tic`/`tset`/`tput`/
/// `clear`/`infocmp`/`toe`/`tabs`/`captoinfo`. Each of those would need its own fixed load
/// address, same discipline as every other `ET_EXEC` this build produces (see
/// `build_busybox`'s doc comment) -- and nothing needs a target-side `tic` yet: the one
/// terminfo-compile step this build does (`write_ncurses_terminfo_manifest`, below) uses the
/// *host's* own `tic` against this exact vendored `terminfo.src`, confirmed byte-version-identical
/// (host `tic -V` reports `ncurses 6.6.20251230`, matching this vendored release exactly, so the
/// compiled binary terminfo format is guaranteed to match what this library's own `libtinfo` calls
/// expect). Revisit once on-target self-hosting of ncurses itself is attempted (see CLAUDE.md's
/// bmake self-hosting section for the shape that took).
///
/// Position-independent (the host compiler's default `-fPIE`, and `LDFLAGS=-pie` for configure's
/// test programs): the static library (`--without-shared`) goes into nano and nvi, which are PIEs.
///
/// Auto-detected wide-char (`ncursesw`, UTF-8-capable) support and built it rather than fighting
/// configure back to narrow `ncurses` -- matches how most modern distros package it today, and
/// there's no reason a real editor here should be UTF-8-illiterate. `--enable-overwrite` installs
/// headers straight into `$prefix/include` (`curses.h` directly, not `include/ncurses/curses.h`)
/// since this is the only curses this kernel will ever have -- no risk of colliding with a system
/// one the way a Linux distro package has to guard against.
/// OpenPAM (`external/bsd/openpam`, LOGIN.md §6 in OxideBSD-doc) as a static `libpam.a`, built
/// with musl-gcc from the sources its own `lib/libpam/Makefile.am` lists -- no autotools;
/// `oxidebsd/config.h` stands in for `configure`'s. Returns the directory holding `libpam.a`.
/// OxideBSD's PAM modules are Rust (`lib/libpam`) and link into each program alongside it.
fn build_openpam(musl_sysroot: &Path) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest_dir).join("external/bsd/openpam");
    let out = Path::new(manifest_dir).join("target/openpam");
    let lib = out.join("libpam.a");
    for dir in ["lib/libpam", "include", "oxidebsd"] {
        println!("cargo:rerun-if-changed={}", src.join(dir).display());
    }

    let am = std::fs::read_to_string(src.join("lib/libpam/Makefile.am"))
        .expect("failed to read OpenPAM's lib/libpam/Makefile.am");
    let mut sources = Vec::new();
    let mut in_list = false;
    for line in am.lines() {
        if line.starts_with("libpam_la_SOURCES") {
            in_list = true;
            continue;
        }
        if in_list {
            sources.extend(
                line.split_whitespace()
                    .filter(|w| w.ends_with(".c"))
                    .map(|w| src.join("lib/libpam").join(w)),
            );
            if !line.trim_end().ends_with('\\') {
                break;
            }
        }
    }
    assert!(!sources.is_empty(), "no libpam_la_SOURCES in OpenPAM's Makefile.am");

    let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    let floor = collect_dir_files(&src)
        .into_iter()
        .filter_map(|(_, abs)| mtime(&abs))
        .chain(mtime(&musl_sysroot.join("lib/libc.a")))
        .max()
        .unwrap_or(std::time::SystemTime::now());
    if mtime(&lib).is_some_and(|m| m >= floor) {
        return out;
    }

    std::fs::create_dir_all(&out).expect("failed to create target/openpam");
    let musl_gcc = musl_sysroot.join("bin/musl-gcc");
    let mut objects = Vec::new();
    for c in &sources {
        let obj = out.join(c.file_stem().unwrap()).with_extension("o");
        let status = Command::new(&musl_gcc)
            .args(["-O2", "-static", "-DHAVE_CONFIG_H"])
            .arg("-I")
            .arg(src.join("oxidebsd"))
            .arg("-I")
            .arg(src.join("include"))
            .arg("-I")
            .arg(src.join("lib/libpam"))
            .arg("-c")
            .arg(c)
            .arg("-o")
            .arg(&obj)
            .status()
            .unwrap_or_else(|e| panic!("failed to run musl-gcc for {}: {e}", c.display()));
        if !status.success() {
            panic!("compiling OpenPAM's {} failed: {status}", c.display());
        }
        objects.push(obj);
    }
    let _ = std::fs::remove_file(&lib);
    let status = Command::new("ar")
        .arg("rcs")
        .arg(&lib)
        .args(&objects)
        .status()
        .unwrap_or_else(|e| panic!("failed to run ar for libpam.a: {e}"));
    if !status.success() {
        panic!("archiving libpam.a failed: {status}");
    }
    out
}

fn build_ncurses(musl_sysroot: &Path) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest_dir).join("lib/ncurses");
    let sysroot = Path::new(manifest_dir).join("target/ncurses-sysroot");
    let lib = sysroot.join("lib/libncursesw.a");
    println!("cargo:rerun-if-changed={}", src.join("ncurses").display());
    println!("cargo:rerun-if-changed={}", src.join("include").display());
    println!("cargo:rerun-if-changed={}", src.join("panel").display());
    println!("cargo:rerun-if-changed={}", src.join("menu").display());
    println!("cargo:rerun-if-changed={}", src.join("form").display());

    let musl_mtime = std::fs::metadata(musl_sysroot.join("lib/libc.a"))
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::now());
    let src_mtime = collect_dir_files(&src)
        .into_iter()
        .filter_map(|(_, abs)| std::fs::metadata(abs).and_then(|m| m.modified()).ok())
        .max()
        .unwrap_or(std::time::SystemTime::now());
    let floor = musl_mtime.max(src_mtime).max(recipe_mtime("ncurses", "pie-file-prefix-map"));
    if std::fs::metadata(&lib)
        .and_then(|m| m.modified())
        .is_ok_and(|m| m >= floor)
    {
        return sysroot;
    }

    // Same reasoning as `build_musl_sysroot`/`build_bmake`: ncurses' own `config.cache`/generated
    // `Makefile`s don't reliably notice a target sysroot change -- rebuild from scratch rather
    // than trust incremental.
    let build_dir = Path::new(manifest_dir).join("target/ncurses");
    let _ = std::fs::remove_dir_all(&build_dir);
    let _ = std::fs::remove_dir_all(&sysroot);
    std::fs::create_dir_all(&build_dir).expect("failed to create target/ncurses");
    let musl_gcc = musl_sysroot.join("bin/musl-gcc");

    let status = Command::new(src.join("configure"))
        .current_dir(&build_dir)
        .env("CC", &musl_gcc)
        .env("CFLAGS", "-Os")
        .env("LDFLAGS", "-pie")
        .args([
            &format!("--prefix={}", sysroot.display()),
            "--host=x86_64-unknown-linux-musl",
            "--with-build-cc=cc",
            "--without-shared",
            "--with-normal",
            "--without-debug",
            "--without-cxx",
            "--without-cxx-binding",
            "--without-ada",
            "--without-manpages",
            "--without-tests",
            "--without-progs",
            "--disable-db-install",
            "--disable-stripping",
            "--enable-overwrite",
            "--with-terminfo-dirs=/usr/share/terminfo",
            "--with-default-terminfo-dir=/usr/share/terminfo",
        ])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("failed to run ncurses configure: {e}"));
    assert!(status.success(), "ncurses configure failed: {status}");

    let jobs = build_jobs();
    let status = Command::new("make")
        .current_dir(&build_dir)
        .args(["-j", &jobs.to_string()])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("failed to run make for ncurses: {e}"));
    assert!(status.success(), "ncurses build failed: {status}");

    let status = Command::new("make")
        .current_dir(&build_dir)
        .arg("install")
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("failed to run make install for ncurses: {e}"));
    assert!(status.success(), "ncurses install failed: {status}");

    // The headers say in a comment which paths MKkey_defs.sh was given: the build machine's.
    for header in ["include/curses.h", "include/ncurses.h"] {
        let path = sysroot.join(header);
        if let Ok(text) = std::fs::read_to_string(&path) {
            let fixed = text.replace(manifest_dir, SOURCE_DIR_IN_IMAGE);
            if fixed != text {
                std::fs::write(&path, fixed).unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
            }
        }
    }

    assert!(lib.exists(), "ncurses build produced no libncursesw.a");
    sysroot
}

/// ncurses' `clear`, `tput` and `tset` (`reset` is a link to it), the BSDs' own, for `/usr/bin`:
/// dynamic PIEs on `/lib/libc.so` like the rest of `/usr`, with ncurses linked in statically. A
/// second configure of `lib/ncurses` in its own directory, `-fPIE` with the programs on, so
/// `build_ncurses`'s library (which nano and nvi link) is built without them. Returns the
/// directory holding the three.
fn build_ncurses_progs(musl_sysroot: &Path) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest_dir).join("lib/ncurses");
    let build_dir = Path::new(manifest_dir).join("target/ncurses-progs");
    let progs = build_dir.join("progs");
    println!("cargo:rerun-if-changed={}", src.join("progs").display());

    let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    let floor = collect_dir_files(&src)
        .into_iter()
        .filter_map(|(_, abs)| mtime(&abs))
        .chain(mtime(&musl_sysroot.join("lib/libc.a")))
        .max()
        .unwrap_or(std::time::SystemTime::now());
    if ["clear", "tput", "tset"].iter().all(|p| mtime(&progs.join(p)).is_some_and(|m| m >= floor)) {
        return progs;
    }

    // From scratch, as `build_ncurses` does.
    let _ = std::fs::remove_dir_all(&build_dir);
    std::fs::create_dir_all(&build_dir).expect("failed to create target/ncurses-progs");
    let status = Command::new(src.join("configure"))
        .current_dir(&build_dir)
        .env("CC", musl_sysroot.join("bin/musl-gcc"))
        .env("CFLAGS", "-Os -fPIE")
        .env("LDFLAGS", "-pie")
        .args([
            "--prefix=/usr",
            "--host=x86_64-unknown-linux-musl",
            "--with-build-cc=cc",
            "--without-shared",
            "--with-normal",
            "--without-debug",
            "--without-cxx",
            "--without-cxx-binding",
            "--without-ada",
            "--without-manpages",
            "--without-tests",
            "--with-progs",
            "--disable-db-install",
            "--disable-stripping",
            "--with-terminfo-dirs=/usr/share/terminfo",
            "--with-default-terminfo-dir=/usr/share/terminfo",
        ])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("failed to run ncurses configure (programs): {e}"));
    assert!(status.success(), "ncurses configure (programs) failed: {status}");
    let jobs = build_jobs().to_string();
    for (dir, targets) in [("include", &[][..]), ("ncurses", &[][..]), ("progs", &["clear", "tput", "tset"][..])] {
        let status = Command::new("make")
            .current_dir(build_dir.join(dir))
            .args(["-j", &jobs])
            .args(targets)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap_or_else(|e| panic!("failed to run make in ncurses {dir}: {e}"));
        assert!(status.success(), "ncurses {dir} build failed: {status}");
    }
    progs
}

/// Generates `NCURSES_INCLUDE_FILES`/`NCURSES_LIB_FILES` -- same generated-`include!` idiom as
/// `write_musl_runtime_manifest`, seeded on top of the same `/usr/include`/`/usr/lib` musl already
/// populates (`format_fresh_filesystem`'s own `seed_tree` calls just run twice against the same
/// directory inodes). Real on-target content: once a target-side ncurses/nano/nvi self-hosting
/// attempt exists (see CLAUDE.md's bmake self-hosting section for the shape that took), it needs
/// these headers/archives resident the same way musl's own runtime tree already is.
fn write_ncurses_runtime_manifest(ncurses_sysroot: &Path) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let out_dir = Path::new(manifest_dir).join("target/generated");
    std::fs::create_dir_all(&out_dir).expect("failed to create target/generated");
    let out_path = out_dir.join("ncurses_runtime_manifest.rs");

    let mut src = String::new();
    let write_array = |src: &mut String, array_name: &str, files: &[(String, PathBuf)]| {
        src.push_str(&format!("pub static {array_name}: &[(&str, &[u8])] = &[\n"));
        for (rel, abs) in files {
            src.push_str(&format!(
                "    ({rel:?}, include_bytes!({:?})),\n",
                abs.display()
            ));
        }
        src.push_str("];\n\n");
    };

    let mut headers = collect_dir_files(&ncurses_sysroot.join("include"));
    headers.sort();
    write_array(&mut src, "NCURSES_INCLUDE_FILES", &headers);

    let mut lib_files: Vec<(String, PathBuf)> = collect_dir_files(&ncurses_sysroot.join("lib"));
    lib_files.sort();
    write_array(&mut src, "NCURSES_LIB_FILES", &lib_files);

    std::fs::write(&out_path, src)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", out_path.display()));
    out_path
}

/// Compiles a deliberately minimal terminfo database (`linux`/`vt100`/`vt100-am`/`dumb` --
/// see CLAUDE.md's ncurses/nano/nvi section) out of `lib/ncurses/misc/terminfo.src` using the
/// *host's* own `tic`, generating `NCURSES_TERMINFO_FILES` for `format_fresh_filesystem`'s
/// `seed_tree` to seed at `/usr/share/terminfo`. Just `linux` and `dumb` would cover what this
/// kernel's own console ever reports (`TERM=linux`, see CLAUDE.md's "Real job control" section) --
/// `vt100`/`vt100-am` are included too since they're the universal fallback almost every curses
/// program's own terminfo-lookup chain assumes exists, at a cost of a few hundred more bytes.
/// Deliberately not the full ~700-entry database: oxfs's own block/inode pools and format/flush
/// time both scale with seeded content (see CLAUDE.md's `NAME_MAX` bump for a real example of that
/// cost), and nothing on this kernel will ever report a `TERM` value outside this set.
///
/// `tic`'s own stderr (a long list of `unknown capability` warnings) is real but harmless noise --
/// `tic` parses `terminfo.src` in full regardless of `-e`'s output filter, since entries reference
/// each other via `use=` chains it has to resolve; the warnings are pre-existing quirks in
/// upstream's own source entries unrelated to the four names actually selected here (confirmed via
/// `infocmp` against the real compiled output, exit 0, exactly the expected entries).
fn write_ncurses_terminfo_manifest() -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest_dir).join("lib/ncurses/misc/terminfo.src");
    let out_dir = Path::new(manifest_dir).join("target/generated");
    std::fs::create_dir_all(&out_dir).expect("failed to create target/generated");
    let compiled_dir = Path::new(manifest_dir).join("target/ncurses-terminfo");
    let out_path = out_dir.join("ncurses_terminfo_manifest.rs");

    let src_mtime = std::fs::metadata(&src)
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::now());
    if !std::fs::metadata(&out_path)
        .and_then(|m| m.modified())
        .is_ok_and(|m| m >= src_mtime)
    {
        let _ = std::fs::remove_dir_all(&compiled_dir);
        std::fs::create_dir_all(&compiled_dir).expect("failed to create target/ncurses-terminfo");
        let status = Command::new("tic")
            .args([
                "-e",
                "linux,vt100,vt100-am,dumb",
                "-o",
                compiled_dir.to_str().unwrap(),
                src.to_str().unwrap(),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap_or_else(|e| {
                panic!(
                    "failed to run host `tic` to compile the minimal terminfo db \
                     (install ncurses-bin/ncurses-utils on the build host): {e}"
                )
            });
        assert!(status.success(), "host tic failed: {status}");

        let mut files = collect_dir_files(&compiled_dir);
        files.sort();
        let mut src_out =
            String::from("pub static NCURSES_TERMINFO_FILES: &[(&str, &[u8])] = &[\n");
        for (rel, abs) in &files {
            src_out.push_str(&format!(
                "    ({rel:?}, include_bytes!({:?})),\n",
                abs.display()
            ));
        }
        src_out.push_str("];\n");
        std::fs::write(&out_path, src_out)
            .unwrap_or_else(|e| panic!("failed to write {}: {e}", out_path.display()));
    }
    out_path
}

/// What `build_tz` produces.
struct TzBuild {
    /// The generated `TZ_ZONEINFO_FILES`/`TZ_ZONEINFO_LINKS` for oxfs.
    manifest: PathBuf,
    zic: PathBuf,
    zdump: PathBuf,
}

/// The IANA time zone database (`external/public-domain/tz`, see its `VENDOR_NOTES.md`):
/// compiles the zones with a host build of the vendored `zic` (not the host's own, so the output
/// doesn't depend on the build machine; `TIMEZONE.md` §3.2) into `target/tz/zoneinfo`, writes the
/// manifest oxfs seeds `/usr/share/zoneinfo` from, and builds `zic` and `zdump` for OxideBSD
/// (static PIE).
///
/// Everything runs in a copy (`target/tz/src`): tzcode's Makefile rewrites the tracked `version`
/// file and writes its generated headers next to the sources. `VERSION` is given on make's
/// command line so the output is stamped with the release, not `-dirty`. Rebuilt when a file in
/// the vendored tree, or musl's `libc.a`, is newer than the outputs.
fn build_tz(musl_sysroot: &Path) -> TzBuild {
    /// `TDATA` in tzcode's Makefile, `backward` (the aliases) included.
    const ZONE_SOURCES: &[&str] = &[
        "africa", "antarctica", "asia", "australasia", "europe", "northamerica", "southamerica",
        "etcetera", "backward", "factory",
    ];
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let vendored = manifest_dir.join("external/public-domain/tz");
    let work = manifest_dir.join("target/tz");
    let src = work.join("src");
    let zoneinfo = work.join("zoneinfo");
    let manifest = manifest_dir.join("target/generated/tz_zoneinfo_manifest.rs");
    let out = TzBuild { manifest: manifest.clone(), zic: work.join("zic"), zdump: work.join("zdump") };
    println!("cargo:rerun-if-changed={}", vendored.display());

    let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    // The vendored tree, and musl's libc.a (zic and zdump link it; cargo can't see that).
    let newest_source = std::fs::read_dir(&vendored)
        .expect("external/public-domain/tz is missing")
        .flatten()
        .filter_map(|e| mtime(&e.path()))
        .chain(mtime(&musl_sysroot.join("lib/libc.a")))
        .max();
    let built = [&out.manifest, &out.zic, &out.zdump].iter().map(|p| mtime(p)).min().flatten();
    if built.is_some() && built >= newest_source {
        return out;
    }

    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&src).expect("failed to create target/tz/src");
    for entry in std::fs::read_dir(&vendored).unwrap().flatten() {
        if entry.file_type().is_ok_and(|t| t.is_file()) {
            std::fs::copy(entry.path(), src.join(entry.file_name())).unwrap();
        }
    }
    let version = std::fs::read_to_string(src.join("version")).unwrap().trim().to_string();
    let make = |targets: &[&str]| {
        let status = Command::new("make")
            .current_dir(&src)
            .arg(format!("VERSION={version}"))
            .arg("CC=cc")
            .arg("TZDIR=/usr/share/zoneinfo")
            .args(targets)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap_or_else(|e| panic!("failed to run make in {}: {e}", src.display()));
        assert!(status.success(), "tzcode `make {}` failed: {status}", targets.join(" "));
    };
    // The host zic, the generated headers the target build needs too, and tzdata.zi.
    make(&["zic", "version.h", "tzdir.h", "tzdata.zi"]);

    std::fs::create_dir_all(&zoneinfo).unwrap();
    let status = Command::new(src.join("zic"))
        .current_dir(&src)
        .args(["-b", "slim", "-d"])
        .arg(&zoneinfo)
        .args(ZONE_SOURCES)
        .status()
        .expect("failed to run the host zic");
    assert!(status.success(), "zic failed: {status}");
    for f in ["zone1970.tab", "zone.tab", "iso3166.tab", "tzdata.zi"] {
        std::fs::copy(src.join(f), zoneinfo.join(f)).unwrap();
    }

    // zic makes each alias a hard link to its zone: the first name of each inode is the file,
    // the rest are links to it.
    use std::os::unix::fs::MetadataExt;
    let mut files = collect_dir_files(&zoneinfo);
    files.sort();
    let mut first_name: std::collections::BTreeMap<(u64, u64), String> = Default::default();
    let mut src_out = String::from("pub static TZ_ZONEINFO_FILES: &[(&str, &[u8])] = &[\n");
    let mut links = String::from("pub static TZ_ZONEINFO_LINKS: &[(&str, &str)] = &[\n");
    for (rel, abs) in &files {
        let meta = std::fs::metadata(abs).unwrap();
        match first_name.get(&(meta.dev(), meta.ino())) {
            Some(target) => links.push_str(&format!("    ({rel:?}, {target:?}),\n")),
            None => {
                first_name.insert((meta.dev(), meta.ino()), rel.clone());
                src_out.push_str(&format!("    ({rel:?}, include_bytes!({:?})),\n", abs.display()));
            }
        }
    }
    src_out.push_str("];\n");
    links.push_str("];\n");
    src_out.push_str(&links);

    // zic and zdump for OxideBSD, with the same generated headers. zdump uses NetBSD's
    // tzalloc/localtime_rz, which musl lacks, so it links tzcode's own localtime as the Makefile's
    // TZDOBJS do.
    let musl_gcc = musl_sysroot.join("bin/musl-gcc");
    let programs: [(&str, &PathBuf, &[&str]); 2] = [
        ("zic", &out.zic, &["zic.c"]),
        ("zdump", &out.zdump, &["zdump.c", "localtime.c", "strftime.c"]),
    ];
    for (name, out_path, sources) in programs {
        let status = Command::new(&musl_gcc)
            .current_dir(&src)
            .args(["-static-pie", "-O2", "-DHAVE_GETTEXT=0", "-I."])
            .arg("-o")
            .arg(out_path)
            .args(sources)
            .status()
            .unwrap_or_else(|e| panic!("failed to run musl-gcc for {name}: {e}"));
        assert!(status.success(), "building {name} for OxideBSD failed: {status}");
    }

    std::fs::create_dir_all(manifest.parent().unwrap()).unwrap();
    std::fs::write(&manifest, src_out).unwrap();
    out
}

/// What `build_openssl` produces.
struct OpensslBuild {
    /// The install's `DESTDIR`: `usr/include/openssl`, `usr/lib` (shared and static libraries,
    /// `ossl-modules`, `engines-3`, `pkgconfig`), `usr/bin/openssl`, `etc/ssl`. Also what a host-side
    /// consumer building against OpenSSL for OxideBSD points at.
    root: PathBuf,
    /// The generated `OPENSSL_FILES`/`OPENSSL_SYMLINKS` oxfs seeds from `/`.
    manifest: PathBuf,
}

/// OpenSSL 3.5 LTS (`external/apache2/openssl`, unpatched) for OxideBSD: `Configure` with our own
/// `oxidebsd-x86_64` target (`secure/lib/libcrypto/oxidebsd.conf`, which says why each setting is
/// what it is) against the musl sysroot, built out of tree in `target/openssl/build` and installed
/// with `DESTDIR` into `target/openssl/root`.
///
/// Dynamically linked: `libcrypto.so.3`, `libssl.so.3`, the legacy provider as a `dlopen`ed module,
/// and a PIE `openssl`; the static archives are installed as well. `OPENSSLDIR` is `/etc/ssl`, as on
/// FreeBSD. Not seeded: `c_rehash` and `etc/ssl/misc` (Perl scripts; there's no Perl on OxideBSD,
/// and `certctl(8)` does `c_rehash`'s job) and the `*.dist` copies of the config files.
///
/// Configure reruns, in a fresh build directory, when its arguments, the target file or musl-gcc's
/// specs change (the stamp holds all three); otherwise OpenSSL's own `make` rebuilds incrementally. The whole step is
/// skipped while the manifest is newer than the source tree, the target file and musl's libraries.
fn build_openssl(musl_sysroot: &Path) -> OpensslBuild {
    const CONFIGURE_ARGS: &[&str] = &[
        "--prefix=/usr",
        "--openssldir=/etc/ssl",
        "--libdir=lib",
        // AF_ALG sockets and kernel TLS are Linux kernel interfaces; musl-gcc defines __linux__,
        // so OpenSSL would otherwise try to build them.
        "no-afalgeng",
        "no-ktls",
        "no-tests",
        "no-docs",
    ];
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src = manifest_dir.join("external/apache2/openssl");
    let target_conf = manifest_dir.join("secure/lib/libcrypto/oxidebsd.conf");
    let work = manifest_dir.join("target/openssl");
    let build = work.join("build");
    let root = work.join("root");
    let manifest = manifest_dir.join("target/generated/openssl_manifest.rs");
    let out = OpensslBuild { root: root.clone(), manifest: manifest.clone() };
    println!("cargo:rerun-if-changed={}", src.display());
    println!("cargo:rerun-if-changed={}", target_conf.display());

    let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    let newest_input = [
        Some(latest_mtime(&src)),
        mtime(&target_conf),
        mtime(&musl_sysroot.join("lib/libc.a")),
        mtime(&musl_sysroot.join("lib/libc.so")),
        mtime(&musl_sysroot.join("lib/musl-gcc.specs")),
        // The recipe: `CC` below names the compiler without its path.
        Some(recipe_mtime("openssl", "cc-by-name")),
    ]
    .into_iter()
    .flatten()
    .max();
    if mtime(&manifest).is_some() && mtime(&manifest) >= newest_input {
        return out;
    }

    // The link flags musl-gcc adds (its specs) are part of the toolchain too: OpenSSL's make
    // wouldn't relink for a change in them.
    // The source's own version is part of it as well: after an update, an old build directory's
    // `make` reruns its own `configdata.pm -r` (without the `CC` set below) and fails.
    // `CC` names the compiler without its directory (found through `PATH`): OpenSSL records the
    // compiler command in libcrypto (`OpenSSL_version(OPENSSL_CFLAGS)`), and a path there is the
    // build machine's.
    let mut cc_words = compiler_invocation(&musl_sysroot.join("bin/musl-gcc"));
    *cc_words.last_mut().unwrap() = "musl-gcc".to_string();
    let cc = cc_words.join(" ");
    let path_env = format!(
        "{}:{}",
        musl_sysroot.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let stamp_contents = format!(
        "{}\n{}\n{}\n{}\nCC={cc}",
        CONFIGURE_ARGS.join(" "),
        std::fs::read_to_string(&target_conf).expect("reading secure/lib/libcrypto/oxidebsd.conf"),
        std::fs::read_to_string(musl_sysroot.join("lib/musl-gcc.specs")).unwrap_or_default(),
        std::fs::read_to_string(src.join("VERSION.dat")).unwrap_or_default()
    );
    let stamp = build.join("oxidebsd-configure.stamp");
    if std::fs::read_to_string(&stamp).ok().as_deref() != Some(stamp_contents.as_str()) {
        let _ = std::fs::remove_dir_all(&build);
        std::fs::create_dir_all(&build).expect("failed to create target/openssl/build");
        let status = Command::new("perl")
            .current_dir(&build)
            .arg(src.join("Configure"))
            .arg("oxidebsd-x86_64")
            .arg(format!("--config={}", target_conf.display()))
            .args(CONFIGURE_ARGS)
            .env("CC", &cc)
            .env("PATH", &path_env)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap_or_else(|e| panic!("failed to run OpenSSL's Configure (is perl installed?): {e}"));
        assert!(status.success(), "OpenSSL Configure failed: {status}");
        std::fs::write(&stamp, &stamp_contents).expect("writing the OpenSSL configure stamp");
    }

    let status = Command::new("make")
        .current_dir(&build)
        .env("PATH", &path_env)
        .args(["-j", &build_jobs().to_string()])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("failed to run make for OpenSSL: {e}"));
    assert!(status.success(), "OpenSSL build failed: {status}");

    let _ = std::fs::remove_dir_all(&root);
    let status = Command::new("make")
        .current_dir(&build)
        .args(["install_sw", "install_ssldirs"])
        .arg(format!("DESTDIR={}", root.display()))
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("failed to run make install for OpenSSL: {e}"));
    assert!(status.success(), "OpenSSL install failed: {status}");

    // The manifest: regular files by content, symlinks (`libcrypto.so -> libcrypto.so.3`) as
    // symlinks rather than a second copy.
    let mut files = String::from("pub static OPENSSL_FILES: &[(&str, &[u8])] = &[\n");
    let mut symlinks = String::from("pub static OPENSSL_SYMLINKS: &[(&str, &str)] = &[\n");
    let mut entries = collect_dir_files(&root);
    entries.sort();
    for (rel, abs) in &entries {
        if rel == "usr/bin/c_rehash" || rel.starts_with("etc/ssl/misc/") || rel.ends_with(".dist") {
            continue;
        }
        let meta = std::fs::symlink_metadata(abs).unwrap();
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(abs).unwrap();
            symlinks.push_str(&format!("    ({rel:?}, {:?}),\n", target.display().to_string()));
        } else {
            files.push_str(&format!("    ({rel:?}, include_bytes!({:?})),\n", abs.display()));
        }
    }
    files.push_str("];\n");
    symlinks.push_str("];\n");
    files.push_str(&symlinks);
    std::fs::create_dir_all(manifest.parent().unwrap()).unwrap();
    std::fs::write(&manifest, files).unwrap();
    out
}

/// The system trust store, from Mozilla's root list (`external/mpl2/nss/certdata.txt`, see its
/// `VENDOR_NOTES.md`), laid out as FreeBSD's: each root trusted for TLS servers as a PEM file in
/// `/usr/share/certs/trusted`, each explicitly distrusted one in `/usr/share/certs/untrusted`
/// (roots with no TLS server trust, such as e-mail-only ones, left out), then
/// `libcertstore::ctl::rehash` -- the same code as `certctl rehash` -- makes the `<hash>.<n>` links
/// in `/etc/ssl/certs` and `/etc/ssl/untrusted` and the bundle `/etc/ssl/cert.pem`. Staged in
/// `target/certs/root`; returns the generated manifest oxfs seeds from `/`.
///
/// Regenerated when `certdata.txt` or this build script (so libcertstore) is newer than the
/// manifest; otherwise left alone, so oxfs doesn't re-embed an unchanged store.
fn build_trust_store() -> PathBuf {
    use libcertstore::certdata::{self, ServerTrust};
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let certdata_txt = manifest_dir.join("external/mpl2/nss/certdata.txt");
    let root = manifest_dir.join("target/certs/root");
    let manifest = manifest_dir.join("target/generated/certs_manifest.rs");
    println!("cargo:rerun-if-changed={}", certdata_txt.display());

    let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    let newest_input = mtime(&certdata_txt).max(std::env::current_exe().ok().and_then(|e| mtime(&e)));
    if mtime(&manifest).is_some() && mtime(&manifest) >= newest_input {
        return manifest;
    }

    let text = std::fs::read_to_string(&certdata_txt).expect("reading certdata.txt");
    let roots = certdata::parse(&text).unwrap_or_else(|e| panic!("certdata.txt: {e}"));
    let _ = std::fs::remove_dir_all(&root);
    let mut names = std::collections::HashSet::new();
    for (sub, trust) in [("trusted", ServerTrust::Trusted), ("untrusted", ServerTrust::Distrusted)] {
        let dir = root.join("usr/share/certs").join(sub);
        std::fs::create_dir_all(&dir).unwrap();
        for r in roots.iter().filter(|r| r.server_trust == trust) {
            let name = certdata::file_name(&r.label);
            assert!(names.insert(name.clone()), "two roots named {name}");
            let pem = format!(
                "##\n##  {}\n##\n##  From Mozilla's NSS certdata.txt (external/mpl2/nss).\n##\n{}",
                r.label,
                libcertstore::pem::encode(&r.der)
            );
            std::fs::write(dir.join(name), pem).unwrap();
        }
    }
    let cfg = libcertstore::ctl::Config::standard(root.to_str().unwrap(), "", "/usr/local");
    let trusted = libcertstore::ctl::rehash(&cfg).expect("rehashing the trust store");
    assert!(trusted > 100, "only {trusted} trusted roots");

    let mut files = String::from("pub static CERTS_FILES: &[(&str, &[u8])] = &[\n");
    let mut symlinks = String::from("pub static CERTS_SYMLINKS: &[(&str, &str)] = &[\n");
    let mut entries = collect_dir_files(&root);
    entries.sort();
    for (rel, abs) in &entries {
        if std::fs::symlink_metadata(abs).unwrap().file_type().is_symlink() {
            let target = std::fs::read_link(abs).unwrap();
            symlinks.push_str(&format!("    ({rel:?}, {:?}),\n", target.display().to_string()));
        } else {
            files.push_str(&format!("    ({rel:?}, include_bytes!({:?})),\n", abs.display()));
        }
    }
    files.push_str("];\n");
    symlinks.push_str("];\n");
    files.push_str(&symlinks);
    // Directories that may be empty: certctl untrust writes to /etc/ssl/untrusted.
    files.push_str(
        "pub static CERTS_DIRS: &[&str] = &[\"usr/share/certs/untrusted\", \"etc/ssl/untrusted\"];\n",
    );
    std::fs::create_dir_all(manifest.parent().unwrap()).unwrap();
    std::fs::write(&manifest, files).unwrap();
    manifest
}

/// Cross-builds `regress/openssl-smoke/main.c` as a dynamically linked PIE against the OpenSSL
/// install (`build_openssl`), for `/usr/tests/openssl/openssl-smoke`.
fn build_openssl_smoke(musl_sysroot: &Path, openssl: &OpensslBuild) -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src = manifest_dir.join("regress/openssl-smoke/main.c");
    let out = manifest_dir.join("target/openssl/openssl-smoke");
    println!("cargo:rerun-if-changed={}", src.display());
    let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    if mtime(&out).is_some() && mtime(&out) >= mtime(&src).max(mtime(&openssl.manifest)) {
        return out;
    }
    let status = Command::new(musl_sysroot.join("bin/musl-gcc"))
        .args(["-fPIE", "-pie", "-O2", "-Wall"])
        .arg(format!("-I{}", openssl.root.join("usr/include").display()))
        .arg("-o")
        .arg(&out)
        .arg(&src)
        .arg(format!("-L{}", openssl.root.join("usr/lib").display()))
        .args(["-lssl", "-lcrypto"])
        .status()
        .unwrap_or_else(|e| panic!("failed to run musl-gcc for openssl-smoke: {e}"));
    assert!(status.success(), "building openssl-smoke failed: {status}");
    out
}

/// Cross-builds OpenVi (vendored as `bin/vi`, a submodule -- see CLAUDE.md's ncurses/nano/nvi
/// section) into a static `bin/vi` against `musl_sysroot` + `ncurses_sysroot`. Uses OpenVi's own
/// plain `GNUmakefile` directly (no autotools) -- already a genuinely portable, cross-platform
/// build (its own `openbsd/` directory ships BSD-compat shims -- `strlcpy`/`getopt_long`/
/// `reallocarray`/... -- for exactly this kind of non-glibc/non-BSD target). `-static` links
/// against a matching real `sys/queue.h`/`sys/cdefs.h`/`bitstring.h` this project's own musl fork
/// gained specifically for this port (see that fork's own commit history) -- musl ships none of
/// the three (all real BSD-isms, not POSIX).
///
/// **Two real invocation gotchas, both about GNU Make variable precedence, not this Makefile's own
/// bugs:**
/// - `CURSESLIB`/`OS` are passed as `make` command-line args (highest precedence) *deliberately*
///   -- the Makefile's own `ifndef CURSESLIB` pkg-config-autodetect block, and its `ifeq ($(OS),
///   ...)` platform branches, both need a command-line-origin value to reliably short-circuit (an
///   environment-origin value doesn't count as "defined" for `ifndef` purposes the same way).
///   `OS=oxidebsd` matches none of the Makefile's special-cased platforms (`netbsd`/`aix`/
///   `solaris`/`illumos`/`sunos`), so it safely falls through to the same generic-Unix flag set
///   `linux` would.
/// - `CFLAGS`/`LDFLAGS` are passed as **environment** variables instead, the opposite precedence
///   choice, for the opposite reason: this Makefile's own `CFLAGS += $(CSTD) $(INCLDS)` (needed
///   for `-Iinclude`, home to the `bsd_stdlib.h`/`bsd_string.h`/... headers OpenVi ships itself)
///   is a plain in-makefile `+=`, which a command-line-origin `CFLAGS` value would silently block
///   entirely (GNU Make blocks *any* makefile-side assignment to a command-line-overridden
///   variable, `+=` included, unless the makefile itself uses `override`) -- found live: passing
///   `CFLAGS=` on the `make` command line made every `cl/*.c`/`common/*.c` file fail with `fatal
///   error: bsd_stdlib.h: No such file or directory` despite that header genuinely existing right
///   there in `include/`. An environment-origin value doesn't have this problem; the makefile's
///   own `+=` sees and extends it normally.
///
/// `-lncursesw`, not `-lncurses` -- this project's own ncurses build is wide-char-only (see
/// `build_ncurses`'s own doc comment), and there is no `libncurses.a` to fall back to.
fn build_nvi(musl_sysroot: &Path, ncurses_sysroot: &Path) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest_dir).join("bin/vi");
    let bin = src.join("bin/vi");
    println!("cargo:rerun-if-changed={}", src.display());

    let musl_mtime = std::fs::metadata(musl_sysroot.join("lib/libc.a"))
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::now());
    let ncurses_mtime = std::fs::metadata(ncurses_sysroot.join("lib/libncursesw.a"))
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::now());
    let src_mtime = collect_dir_files(&src)
        .into_iter()
        .filter_map(|(_, abs)| std::fs::metadata(abs).and_then(|m| m.modified()).ok())
        .max()
        .unwrap_or(std::time::SystemTime::now());
    let floor = musl_mtime.max(ncurses_mtime).max(src_mtime).max(recipe_mtime("vi", "static-pie-file-prefix-map"));
    if std::fs::metadata(&bin)
        .and_then(|m| m.modified())
        .is_ok_and(|m| m >= floor)
    {
        return bin;
    }

    let _ = std::fs::remove_file(&bin);
    let musl_gcc = musl_sysroot.join("bin/musl-gcc");
    let jobs = build_jobs();
    // Builds in its source tree: an old object file keeps the flags it was compiled with.
    let _ = Command::new("make")
        .current_dir(&src)
        .arg("clean")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    let status = Command::new("make")
        .current_dir(&src)
        .env(
            "CFLAGS",
            format!("-I{} -Os", ncurses_sysroot.join("include").display()),
        )
        .env(
            "LDFLAGS",
            format!(
                "-static-pie -L{}",
                ncurses_sysroot.join("lib").display()
            ),
        )
        .args([
            "-j",
            &jobs.to_string(),
            "bin/vi",
            &format!("CC={}", musl_gcc.display()),
            "OS=oxidebsd",
            "CURSESLIB=-lncursesw",
        ])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("failed to run make for OpenVi: {e}"));
    assert!(status.success(), "OpenVi build failed: {status}");
    assert!(bin.exists(), "OpenVi build produced no bin/vi");
    bin
}

/// Cross-builds GNU nano (vendored as `usr.bin/nano`, a submodule -- see CLAUDE.md's
/// ncurses/nano/nvi section) into a static `src/nano` against `musl_sysroot` + `ncurses_sysroot`.
///
/// **The submodule's `oxidebsd` branch carries one real addition on top of the bare upstream git
/// checkout**: the official v9.2 release tarball's own generated build files (`configure`,
/// `config.h.in`, `m4/*`, the whole gnulib-derived `lib/` shim directory) overlaid on top -- the
/// bare git checkout deliberately doesn't ship any of that (upstream's own `autogen.sh` clones a
/// separate `gnulib` git repo at `--depth=2222` and runs `gnulib-tool`+`autoreconf` to produce it
/// fresh), and replicating that heavy chain in this project's own build pipeline wasn't worth it
/// when the exact same generated output already ships in every tagged release.
///
/// **Real, wide-char (`ncursesw`) build, deliberately not `--enable-tiny`** -- this project's own
/// ncurses build has no narrow `libncurses.a` to fall back to (see `build_ncurses`'s own doc
/// comment), and `--enable-tiny` strips real features from what's meant to be this kernel's
/// primary, fully-featured editor.
///
/// **`LDFLAGS` is a `make` *command-line* argument at the final build step, the opposite
/// precedence choice from `build_nvi`'s hand-written `GNUmakefile`, for a real, distinct reason**:
/// automake substitutes `@LDFLAGS@` into the generated `src/Makefile` *at configure time*,
/// producing a hardcoded plain `LDFLAGS = ...` assignment -- a plain makefile-side `=` always
/// overrides an environment-origin value (unlike a command-line-origin one), so an environment
/// `LDFLAGS` at `make` time is silently ignored entirely. Found live, and yes, this earned a real
/// "you have got to be fucking kidding me" out loud: the resulting `nano` linked with a default,
/// unfixed entry point (`0x402554`) inside this kernel's own reserved low-memory region *despite*
/// a real `-Wl,-Ttext-segment=` having been set via the environment at `make` time -- the exact
/// same flag, the exact same mechanism, that worked one function up for `build_nvi`.
/// `CFLAGS`/`CC` go through `./configure` itself (environment, standard autoconf convention) --
/// that value does need to survive into the generated Makefile's own further `+=`-extended uses
/// (`CFLAGS` also picks up nano's own warning/optimization flags this way), unlike `LDFLAGS`,
/// which `configure` never touches again after baking its own copy in.
/// Cross-builds ninja (`usr.bin/ninja`, the `OxideBSD/ninja-oxidebsd` fork's `oxidebsd` branch)
/// into a C++ dynamic PIE (libc++ linked in statically: the sysroot has no `libc++.so`), installed
/// as `/usr/bin/ninja`. Driven by the fork's own `Makefile.oxidebsd` -- plain POSIX make, no Python
/// (`configure.py --bootstrap`) or CMake -- which is also what the on-target self-hosted build
/// runs under bmake, so both builds share one source list. The tree is copied into `target/ninja`
/// first: POSIX suffix rules put each `.o` next to its `.cc`, which would dirty the submodule.
fn build_ninja(host_build: &Path, musl_sysroot: &Path) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest_dir).join("usr.bin/ninja");
    let build_dir = Path::new(manifest_dir).join("target/ninja");
    let bin = build_dir.join("ninja");
    println!("cargo:rerun-if-changed={}", src.display());

    let mtime = |p: &Path| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::now())
    };
    let floor = mtime(&musl_sysroot.join("lib/libc.a"))
        .max(mtime(&host_build.join(format!("lib/{CLANG_TARGET_TRIPLE}/libc++.a"))))
        .max(latest_mtime(&src))
        .max(recipe_mtime("ninja", "dynamic-pie"));
    if std::fs::metadata(&bin)
        .and_then(|m| m.modified())
        .is_ok_and(|m| m >= floor)
    {
        return bin;
    }

    let _ = std::fs::remove_dir_all(&build_dir);
    copy_dir_recursive(&src.join("src"), &build_dir.join("src"));
    std::fs::copy(src.join("Makefile.oxidebsd"), build_dir.join("Makefile.oxidebsd"))
        .expect("failed to copy usr.bin/ninja/Makefile.oxidebsd");
    let cxx = format!(
        "{} --target={CLANG_TARGET_TRIPLE} --sysroot={} -fPIE {}",
        host_build.join("bin/clang++").display(),
        musl_sysroot.display(),
        file_prefix_map()
    );
    let status = Command::new("make")
        .current_dir(&build_dir)
        .args(["-f", "Makefile.oxidebsd", &format!("-j{}", build_jobs())])
        .arg(format!("CXX={cxx}"))
        .arg(format!(
            "LDFLAGS=-pie -fuse-ld=lld"
        ))
        .status()
        .unwrap_or_else(|e| panic!("failed to run make for ninja: {e}"));
    if !status.success() {
        panic!("building ninja failed: {status}");
    }
    bin
}

/// `NINJA_SRC_FILES` (same idiom as `write_musl_runtime_manifest`): ninja's own source, seeded at
/// `/usr/src/ninja` for the on-target self-hosted build (`bmake -f Makefile.oxidebsd`). Only what
/// that build reads -- `src/*.{cc,h,c}` minus the re2c inputs (`*.in.cc`, their generated `.cc`
/// ships), `src/third_party/` (header-only deps), the Makefile and license.
fn write_ninja_src_manifest() -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest_dir).join("usr.bin/ninja");
    let out_dir = Path::new(manifest_dir).join("target/generated");
    std::fs::create_dir_all(&out_dir).expect("failed to create target/generated");
    let out_path = out_dir.join("ninja_src_manifest.rs");

    let mut files: Vec<(String, PathBuf)> = collect_dir_files(&src.join("src"))
        .into_iter()
        .filter(|(rel, _)| {
            // `third_party/` holds header-only deps ninja's own sources include (emhash's
            // hash_table8.hpp, rapidhash.h) -- found missing on the first on-target build.
            rel.starts_with("third_party/")
                || (!rel.contains('/')
                    && !rel.ends_with(".in.cc")
                    && [".cc", ".h", ".c"].iter().any(|ext| rel.ends_with(ext)))
        })
        .map(|(rel, abs)| (format!("src/{rel}"), abs))
        .collect();
    for top in ["Makefile.oxidebsd", "COPYING"] {
        files.push((top.to_string(), src.join(top)));
    }
    files.sort();

    let mut out = String::from("pub static NINJA_SRC_FILES: &[(&str, &[u8])] = &[\n");
    for (rel, abs) in &files {
        out.push_str(&format!("    ({rel:?}, include_bytes!({:?})),\n", abs.display()));
    }
    out.push_str("];\n");
    std::fs::write(&out_path, out)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", out_path.display()));
    out_path
}

fn build_nano(musl_sysroot: &Path, ncurses_sysroot: &Path) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let src = Path::new(manifest_dir).join("usr.bin/nano");
    let build_dir = Path::new(manifest_dir).join("target/nano");
    let bin = build_dir.join("src/nano");
    println!("cargo:rerun-if-changed={}", src.display());

    let musl_mtime = std::fs::metadata(musl_sysroot.join("lib/libc.a"))
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::now());
    let ncurses_mtime = std::fs::metadata(ncurses_sysroot.join("lib/libncursesw.a"))
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::now());
    let src_mtime = collect_dir_files(&src)
        .into_iter()
        .filter_map(|(_, abs)| std::fs::metadata(abs).and_then(|m| m.modified()).ok())
        .max()
        .unwrap_or(std::time::SystemTime::now());
    let floor = musl_mtime.max(ncurses_mtime).max(src_mtime).max(recipe_mtime("nano", "dynamic-pie"));
    if std::fs::metadata(&bin)
        .and_then(|m| m.modified())
        .is_ok_and(|m| m >= floor)
    {
        return bin;
    }

    let _ = std::fs::remove_dir_all(&build_dir);
    std::fs::create_dir_all(&build_dir).expect("failed to create target/nano");
    let musl_gcc = musl_sysroot.join("bin/musl-gcc");

    let status = Command::new(src.join("configure"))
        .current_dir(&build_dir)
        .env("CC", &musl_gcc)
        .env(
            "CFLAGS",
            format!("-I{} -Os", ncurses_sysroot.join("include").display()),
        )
        .env(
            "LDFLAGS",
            format!("-pie -L{}", ncurses_sysroot.join("lib").display()),
        )
        // Maintainer mode (on by default in nano's configure.ac) regenerates aclocal.m4/configure
        // whenever a checkout leaves them older than configure.ac or m4/*: git doesn't keep mtimes.
        .args(["--host=x86_64-unknown-linux-musl", "--disable-nls", "--disable-maintainer-mode"])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("failed to run nano configure: {e}"));
    assert!(status.success(), "nano configure failed: {status}");

    let jobs = build_jobs();
    let status = Command::new("make")
        .current_dir(&build_dir)
        .args([
            "-j",
            &jobs.to_string(),
            &format!(
                "LDFLAGS=-pie -L{}",
                ncurses_sysroot.join("lib").display()
            ),
        ])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("failed to run make for nano: {e}"));
    assert!(status.success(), "nano build failed: {status}");
    assert!(bin.exists(), "nano build produced no src/nano");
    bin
}

/// Two files, both under `sigwait`/`timer_settime`, **confirmed by direct testing** to hang
/// permanently against `t0`'s own `alarm(40)` rescue rather than merely run long: each blocks
/// `SIGALRM` in-process (`sigprocmask(SIG_BLOCK, ...)`) before its own real, potentially-unbounded
/// wait -- since `t0 execvp`s straight into the test binary, the alarm and the test share one
/// process/signal mask, so the pending rescue alarm never actually gets delivered.
/// `timer_settime/2-1.c` alone was confirmed hanging past a real 9+ minute ceiling before this was
/// understood. Excluded here rather than left for `discover_posix_test_files` to find blind --
/// this is hard-won, specific knowledge from prior runs, not a guess. Every *other* file also
/// matching this same `SIG_BLOCK`+`SIGALRM` shape (`pthread_sigmask`/`sigprocmask`'s own 4/7/8/12-1
/// variants, `pthread_spin_lock/1-1.c`, `timer_settime/9-2.c`, `clock_settime/4-1.c` -- the last
/// already confirmed *not* to hang, see CLAUDE.md's "real timer-signal wake bug" section) is
/// **not** pre-excluded -- untested against the now-full corpus, and blocking `SIGALRM` alone isn't
/// sufficient to hang (only blocking it *and then never reaching an unblock or a bounded wait*
/// is). If a real full run finds one of these genuinely wedged, add it here the same way these two
/// were added, then re-run -- the same "found live, fixed forward" discipline every other exclusion
/// in this codebase's history follows, not something to pre-solve by static reading alone.
// `fork/11-1.c`: **FIXED**, confirmed PASS via an isolated canary run -- root cause was two real,
// independent musl bugs, not a kernel bug at all (patched on `external/mit/musl`'s `oxidebsd`
// branch, `src/process/_Fork.c` and `src/stdio/ftrylockfile.c` -- both musl's own internal source
// layout, unrelated to this kernel's own `sys/` tree):
// (1) `_Fork()`'s `__post_Fork` correctly resets the surviving thread's own `tid` and
//     `__thread_list_lock` in the child, but never touched any `FILE`'s own `.lock` word -- a
//     `flockfile(stdout)` held by the parent before `fork()` left `stdout`'s lock word holding a
//     "ghost" tid in the child's eager-copied memory, one that no longer refers to any live thread
//     in that address space, so any later `ftrylockfile()`/`flockfile()` call in the child --
//     regardless of which thread -- permanently failed or deadlocked. Real glibc avoids this via
//     its own `pthread_atfork`-registered stdio-lock-reset handler (`_IO_list_resetlock`); stock
//     musl has no equivalent. Fixed by resetting every known `FILE`'s lock (`stdin`/`stdout`/
//     `stderr` plus the open-file list) to unlocked in `__post_Fork`'s child branch, matching
//     glibc's real behavior.
// (2) Once (1) let the test's new thread successfully lock `stdout`, a second, genuinely
//     fork-independent musl bug surfaced: that thread exits without ever calling `funlockfile()`
//     (legal -- POSIX doesn't require balancing flockfile/funlockfile before thread exit), and
//     musl's own `__do_orphaned_stdio_locks()` marked the lock with a poison bit (`MAYBE_WAITERS`,
//     owner bits cleared) instead of actually releasing it -- permanently unrecoverable, since
//     nothing ever calls `__wake()` on that address afterward. The process's own later `exit()`-
//     time stdio flush then deadlocked trying to re-lock `stdout` for good. Fixed by making the
//     orphan handler do a real release-and-wake, matching `__unlockfile()`'s own established
//     pattern.
// Both confirmed via an isolated canary run (`POSIX_PILOT_CANARY_ONLY=1`): clean `PASS`, clean
// QEMU exit -- not just "no longer hangs."
const POSIX_KNOWN_HANGS: &[&str] = &[
    // `sigwait/4-1.c`/`timer_settime/{2-1,6-1,9-1}.c`: **FIXED**, all four confirmed PASS via an
    // isolated canary run -- same staleness class as `pthread_atfork/3-3.c`/
    // `pthread_attr_destroy/1-1.c` just below: added to this array before the real
    // `wake_if_sigwaiting`-on-timer-expiry fix (CLAUDE.md's "A real timer-signal wake bug"
    // section) landed, never revisited since. All four share one shape (`sigprocmask(SIG_BLOCK,
    // SIGALRM)`, arm a real timer via `alarm()`/`timer_settime()`, then `sigwait()` for it) --
    // exactly the delivery path that fix closed. Removed from this list entirely.
    //
    // `fork/8-1.c`: **FIXED**, removed from this list entirely. The real busy loop wasn't the
    // parent's own `do { cur = times(&t); } while (cur - start < sysconf(_SC_CLK_TCK))` (its
    // return value, `crate::cpu::interrupts::ticks()`, was always real) -- it was the *child*'s
    // own `while ((child_tms.tms_utime + child_tms.tms_stime) <= 0)`, which an unconditionally
    // all-zero `tms` struct (`sys_times`'s own doc comment in `sys/syscall/ffi.rs` explains why --
    // that call site predated `Process::cpu_ticks`, added later purely for `clock_gettime`, and
    // was never revisited) could never satisfy. Root cause found by tracing the test's own actual
    // blocking primitive, same as the `pthread_cond_timedwait` fixes above -- not the live
    // dispatch trace this entry previously called for. Fixed by wiring real `cpu_ticks`/a new
    // `Process::child_cpu_ticks` accumulator (folded in by `do_wait4` at reap time, for real
    // `tms_cutime`/`tms_cstime`) into `sys_times`. Confirmed via an isolated canary run: `PASS`,
    // full 74-file standing canary suite otherwise unchanged.
    // `pthread_atfork/3-3.c`/`pthread_attr_destroy/1-1.c`: both **FIXED** (root causes: real
    // thread-group-wide `kill(getpid(), sig)` delivery for the former, the `SYS_EXIT_GROUP`/
    // `pthread_attr_init/2-1.c` fix for the latter -- see git history for the full write-up this
    // array used to carry inline). **Actually removed from the array now**, correcting a real
    // staleness bug: both used to say "kept only as a historical marker, still excluded in effect
    // by the wholesale `pthread_*`/`aio_*`/`lio_listio*` prefix filter below regardless" -- true
    // when written, but that filter's own code was deleted on 2026-09-02 (see
    // `discover_posix_test_files`'s own doc comment/history just below), and these two entries
    // were never revisited afterward. They were quietly live-excluding two already-fixed,
    // passing files for no real reason since that date. **Any future "kept as a historical
    // marker, a filter below still catches it" entry needs to be re-verified against the filter
    // it names actually still existing, not trusted at face value.**
    //
    // `sched_yield/1-1.c`: **FIXED, or rather, never actually needed SMP at all** -- a real,
    // long-standing staleness bug in this exclusion's own reasoning, caught by simply re-reading
    // the test's own source before repeating the old claim. The test forks `ncpu-1` CPU-blocking
    // children specifically to *reserve* every core but one -- on a genuinely single-core report
    // (`ncpu == 1`, which `sysconf(_SC_NPROCESSORS_ONLN)` already correctly derives from
    // `sched_getaffinity`'s real single-bit mask), that loop forks *zero* children. What's left is
    // two equal-priority (`SCHED_FIFO`) threads round-robining via `sched_yield()` against each
    // other -- a real, single-core-achievable scheduling property, not an SMP one at all. Confirmed
    // via an isolated canary run: clean `PASS` (a harmless `unrecognized syscall number 203` --
    // `sched_setaffinity`, which the test's own affinity helper only `perror()`s on failure and
    // continues past -- doesn't affect the outcome). The original "hung with ~41% CPU usage"
    // observation this entry used to cite was never re-verified after later scheduler/threading
    // fixes landed; it's removed from this list entirely rather than left as a stale claim.
    // Real, multi-*process* named-semaphore coordination (`sem_open` + real `fork()`), **FIXED**:
    // `sem_unlink/{2-2,3-1}.c`/`sem_wait/7-1.c` all confirmed PASS via an isolated canary run
    // (`POSIX_PILOT_CANARY_ONLY=1`); `sem_post/8-1.c` confirmed clean `UNTESTED` (it early-returns
    // on `#ifndef _POSIX_PRIORITY_SCHEDULING` before ever touching a semaphore or forking at all --
    // it was swept into this list by a proactive `grep -l sem_open sem_*/*.c | xargs grep -l
    // 'fork('` pattern match, not an individually confirmed hang, and never actually needed this
    // fix). Root cause was `process::limits::do_futex`'s own `FUTEX_WAIT`/`FUTEX_WAKE` keying every
    // wait/wake pair on `(tgid, addr)` alone -- correct for a *private* futex, but a real
    // `sem_open()` semaphore is `pshared` (real, unmodified musl clears `FUTEX_PRIVATE` for it),
    // and its backing `/dev/shm`-mapped `MAP_SHARED` page generally lands at a *different* virtual
    // address in each of two independent `fork()`ed processes (`NEXT_MMAP_PAGE`, `sys/process/
    // mm.rs`'s own bump allocator, is one global counter shared across every process, never reset
    // per caller) -- so a waiter's own `FUTEX_WAIT` and a waker's own `FUTEX_WAKE` almost never
    // agreed on the same key. Fixed via `process::limits::futex_key` (`sys/process/limits.rs`): a
    // *shared* futex now resolves `addr` through the caller's own address space to the real
    // physical address backing it instead, identical across every process mapping the same
    // physical frame regardless of virtual address; a private futex is unaffected, still keyed by
    // `(tgid, addr)` exactly as before. Also verified end to end via `tests/
    // sem_open_syscall_smoke.rs` (a genuinely unmodified `sem_open()`+`fork()`+`sem_post()`/
    // `sem_wait()` C fixture, `regress/sem-open-smoke/main.c`). Removed from this list entirely,
    // same as `sigwait/6-1.c`/`6-2.c`/`fork/11-1.c` below -- none of these four live under a
    // `pthread_*`/`aio_*`/`lio_listio*` prefix, so removing them here is what actually re-includes
    // them in a real full-corpus run.
    //
    // `sigwait/6-1.c`/`6-2.c`: **FIXED**, both confirmed PASS via isolated canary runs -- two real,
    // independent bugs in `process::signals::resolve_signal_recipient` (a real thread-group-wide
    // `kill(getpid(), sig)`/`sigqueue` re-router added to fix `pthread_atfork/3-3.c` above), not a
    // "broken real-threading" gap at all:
    // (1) its fallback preferred the literal thread-group *leader* when no sibling had reached its
    //     own `sigwait()` call yet (a real, unavoidable race any of these tests can hit -- create
    //     several threads, then immediately signal, with no synchronization guaranteeing any of
    //     them have actually run) -- since the leader itself never calls `sigwait()`, the signal
    //     sat pending-but-blocked on it forever. Fixed by preferring any *other* live group member
    //     as the fallback instead, relying on `do_sigtimedwait`'s own real check-before-block loop
    //     to consume it correctly once that sibling actually reaches `sigwait()` (`6-1.c`, which
    //     uses `kill(getpid(), SIGUSR1)`).
    // (2) the re-router applied unconditionally to *every* `kill`/`sigqueue` call, including a real
    //     `pthread_kill(exact_thread, sig)` -- this ABI has no separate `tkill`/`tgkill` number, so
    //     that call reaches the exact same code as a real process-directed `kill()`, but must
    //     target *precisely* the named thread, never substituted. Fixed via `route_signal_target`,
    //     gating the whole-group reroute to only fire when the literal target names its own
    //     group's leader (real `kill(pid,...)`'s `pid` always does; a `pthread_kill`-shaped target
    //     naming a non-leader thread never should be rerouted) (`6-2.c`, which uses
    //     `pthread_kill(ch[0], SIGUSR1)`).
    // Removed from this list entirely (unlike `pthread_atfork/3-3.c` just above, which stays as a
    // historical marker only because the wholesale prefix filter below still catches it
    // regardless) -- neither file lives under a `pthread_*`/`aio_*`/`lio_listio*` prefix, so
    // removing them here is what actually re-includes them in a real full-corpus run. `fork/11-1.c`
    // (see this array's own doc comment above) is the same story -- also removed entirely, also
    // outside that prefix filter.
    //
    // `shm_open/23-1.c`: **FIXED, removed from this list entirely (2026-09-05)** -- was never a
    // real hang (it correctly `TIMEOUT`s at `t0`'s own 40s bound), but the fd leak it caused used
    // to cascade into misclassifying hundreds of unrelated later files as FAIL (a full pilot run
    // once reported 210 of 268 FAILs as `sigaction/1-N.c`, individually confirmed `PASS` in
    // isolation -- root-caused to this file, not `sigaction` at all). It forks `NPROCESS=1000`
    // children, each looping `NLOOP=1000` times calling `shm_open(name, O_RDONLY|O_CREAT|O_EXCL,
    // ...)` with **no `close(fd)` anywhere in the loop** -- a real bug in the test's own
    // `child_func` on any system, but harmless on real POSIX platforms since fd exhaustion there is
    // scoped *per-process* (bounded by that process's own `RLIMIT_NOFILE`). `sys/modules/oxfs`'s
    // `OPEN_FILES` table (`MAX_OPEN_FILES`) was **global**, not per-process, and every slot paid a
    // full `MAX_WRITE_BUFFER` (128 KiB) regardless of use -- so even a generous static bump (8 ->
    // 256) only delayed exhaustion, it couldn't survive this test's up-to-1000-simultaneous-real-
    // objects peak without an unaffordable memory cost.
    //
    // **The real fix**: `OpenFile::Write`'s own content buffer moved out of the `OPEN_FILES` enum
    // entirely into a separate, smaller `WRITE_BUFFERS` pool, claimed lazily only by a fd that
    // actually calls `write()` (see that pool's own doc comment in `sys/modules/oxfs/src/lib.rs`) --
    // most concurrently-open fds across this whole corpus, including every one of this test's own
    // 1000 objects (`O_RDONLY`, never written to), never touch it at all. This let `MAX_OPEN_FILES`
    // scale 256 -> 2048 while *lowering* total static memory cost (~8 MiB vs. the old ~32 MiB for
    // 256 slots) -- see `MAX_OPEN_FILES`'s own doc comment for the concrete numbers.
    //
    // **Confirmed via an isolated canary run** (`POSIX_PILOT_CANARY_ONLY=1`, this file included
    // alongside every other `shm_open`/`shm_unlink` file and `sigaction/1-{1,2}.c` -- the exact
    // combination that originally exposed the cascade): `shm_open/23-1.c` itself still `TIMEOUT`s
    // (confirmed genuine and not just "needs a bit more time" -- re-run with `t0`'s own alarm
    // manually raised to 180s, 4.5x its normal 40s bound, and it *still* timed out; the real
    // remaining bottleneck is raw scheduling throughput for 1000 concurrent forked processes under
    // this kernel's single-core, TCG-emulated execution, a separate, much deeper problem this fix
    // was never going to solve), but every file after it -- `shm_open/24-1.c` through
    // `shm_unlink/*.c` and, critically, `sigaction/1-1.c`/`1-2.c` themselves -- gets its own
    // correct, individual classification again, with zero cascade. Full 78-file tally
    // (`55P/2F/1U/14UT/5TO/1CR`) matches the pre-existing 77-file baseline exactly plus this file's
    // own legitimate `TIMEOUT`. Kept in the `POSIX_PILOT_CANARY_ONLY` standing regression suite
    // below as `shm_open/23-1.c` itself, no longer needing a `POSIX_KNOWN_HANGS` entry at all --
    // it's now safe to include in a normal full-corpus run, contributing one bounded `TIMEOUT`
    // like any other heavy stress test rather than corrupting everything that runs after it.
    // `pthread_attr_setstacksize/2-1.c`/`pthread_cancel/5-2.c`: **neither was ever a real permanent
    // hang** -- both removed from this list entirely. The original full-corpus supervised run's own
    // "exclude whatever file happened to be running when a stall was detected" heuristic
    // misattributed some *other* file's real stall to these two, the same failure mode
    // `pthread_atfork/3-3.c` suffered before it (see this array's own doc comment on that historical
    // pattern). Confirmed by testing each in genuine, complete isolation (`POSIX_PILOT_CANARY_ONLY`
    // narrowed to just the one file): both run to completion in seconds/within `t0`'s own bound.
    // `pthread_attr_setstacksize/2-1.c` reported a real, narrow `FAIL`: real, unmodified musl's own
    // `pthread_create.c` rounds a requested stack size up to a page boundary plus TLS/TSD overhead
    // before storing it, so `pthread_getattr_np()` never round-tripped the *exact* raw
    // `PTHREAD_STACK_MIN` this test requested. **Since fixed on the `oxidebsd` musl branch**
    // (confirmed live against the host's own real glibc first: this test genuinely passes there,
    // so it wasn't a bogus test) -- `struct pthread` gained a `requested_stack_size` field, set
    // once at creation to the real logical size the caller asked for, independent of the actual
    // allocator-padded extent; `pthread_getattr_np()` reports that instead of deriving it from
    // `stack - stack_limit`. Now `PASS`. `pthread_cancel/5-2.c` surfaced two real, since-fixed
    // kernel bugs along the way (see `process::do_kill`'s own doc comment for the real `SIGCANCEL`
    // signal-range fix and `ThreadGroupShared::sigactions`'s own doc comment for the real
    // cross-thread signal-disposition-sharing fix this exposed) before settling on a clean, bounded
    // `TIMEOUT` -- one thread genuinely livelocks in musl's own real `SIGCANCEL`-resend-via-`tkill`
    // retry loop (intentional musl behavior for a target that never reaches an actual POSIX
    // cancellation point), a separate, deep single-core scheduling question not chased further here,
    // but a bounded `TIMEOUT` doesn't threaten to cascade into the rest of a full-corpus run the way
    // an actual unbounded hang does. Both kept in the `POSIX_PILOT_CANARY_ONLY` standing regression
    // suite below.
    // `pthread_cond_timedwait/{2-5,4-1}.c`: both were real, genuine, permanent hangs -- `t0`'s own
    // 40s rescue alarm never fired for either, unlike the `pthread_cond_broadcast`/
    // `pthread_cond_destroy` files this session's scheduler/signal-termination fix already closed.
    // Both now fixed, removed from this list entirely (unlike `pthread_atfork/3-3.c` above, which
    // stays as a historical marker) -- two real, independent bugs, found by tracing each file's own
    // actual blocking primitive rather than more source-reading:
    //
    // (1) `4-1.c` (a plain single `pthread_create`, no `PTHREAD_PROCESS_SHARED` involved): the
    //     worker thread calls a real `exit()` (== `exit_group`) after its own timed condvar wait,
    //     while the main thread (the real thread-group *leader*) sits blocked in `pthread_join()`'s
    //     own futex wait. `terminate_thread_group`'s loop used to kill every "sibling" (everyone but
    //     the caller) first, then the caller itself last -- correct only when the caller happens to
    //     *be* the leader. Here the caller is the non-leader worker and the leader is one of the
    //     "siblings", so the leader got processed while the worker (the caller, not yet reached in
    //     the loop) was still alive -- `terminate_process`'s own `other_thread_alive` check saw that
    //     and wrongly treated the *leader* as a disposable non-leader thread, silently stranding it
    //     with no parent notification. Fixed in `sys/process/lifecycle.rs::terminate_thread_group`:
    //     every non-leader group member is terminated first, the leader (`pid == tgid`) always last,
    //     regardless of whether it's the original caller or one of its "siblings".
    // (2) `2-5.c` (100 threads, two mutexes, real contended condvar hand-off): musl's own
    //     `pthread_cond_timedwait.c::unlock_requeue` moves a waiting thread from the condvar's
    //     internal barrier word onto the mutex's futex word via real `FUTEX_REQUEUE` whenever more
    //     than one waiter is queued -- this kernel's `do_futex` treated that op (and
    //     `FUTEX_CMP_REQUEUE`) as a silent no-op, so a thread already blocked in a real kernel
    //     `FUTEX_WAIT` on the old address had nothing left to ever wake it. Real `FUTEX_REQUEUE`
    //     doesn't fit this ABI's plain 4-register `SYS_FUTEX` wire format (real `futex(2)` needs 6
    //     args for this op), so a dedicated `SYS_FUTEX_REQUEUE=557` was added instead, and the one
    //     real call site (`unlock_requeue`) patched on the `oxidebsd` musl branch to call it
    //     directly -- see `sys/process/limits.rs::do_futex_requeue`'s own doc comment. This alone
    //     doesn't make `2-5.c` fully `PASS` (it now reaches a real `UNRESOLVED` from something else
    //     in its own giant pshared/altclock scenario matrix, not a hang), but it's no longer a
    //     permanent hang, and its previously-unreachable neighbors `4-2.c`/`4-3.c` -- blocked from
    //     ever running by whichever of `2-5.c`/`4-1.c` hung first -- both now cleanly `PASS`.
    //
    // `pthread_kill/6-1.c`: **FIXED, removed from this list entirely.** Was a real, unbounded-
    // VM-halting `EXCEPTION: INVALID OPCODE` at the real fault-trampoline's own `ud2` sentinel
    // (`VirtAddr(0x1ffffffff011)`), found live 2026-09-06 chasing the real `do_munmap` frame-leak
    // fix -- fixing that leak let a full-corpus run finally get past its old exhaustion point for
    // the first time, reaching this file (previously always masked; genuinely unrelated to the
    // munmap fix itself). Root cause: this file calls `pthread_kill()` on an already-joined,
    // no-longer-existent tid, whose real musl implementation dereferences it -- a genuine page
    // fault into memory `pthread_join()`'s own real stack `munmap()` already freed, occurring
    // *while* musl's own `__block_all_sigs()` had `SIGSEGV` blocked (real, unmodified musl's own
    // `pthread_kill()`/`pthread_cancel()` mask every signal for a short internal critical section).
    // `interrupts::page_fault_handler`'s own ring-3 fault-to-signal redirect used to record this
    // exactly like an ordinary async `kill()` self-signal -- respecting the target's own blocked-
    // signal mask, correct for `kill()` but wrong for a *synchronously*-generated fault signal,
    // which real POSIX documents as undefined behavior to block and real Linux resolves via
    // `force_sig()`'s own "unblock this one signal, then queue it" semantics. With `SIGSEGV`
    // blocked, `deliver_pending_signal`'s own `take_deliverable_signal` correctly refused to act on
    // it, leaving the trampoline's own `SYS_FAULT_PUMP` dispatch with nothing to deliver -- falling
    // through to `ud2`. Fixed via `process::signals::force_fault_signal` (used by both
    // `page_fault_handler` and `general_protection_fault_handler`'s identical self-signal call):
    // force-clears just the one bit being delivered from `blocked_signals` before recording it,
    // matching real Linux's own scope (every *other* signal `pthread_kill()`'s own critical section
    // blocked stays blocked). Confirmed fixed: this file now cleanly `CRASH(139)`s (a real, normal,
    // per-process `SIGSEGV` termination -- accessing already-`munmap()`'d memory via a stale
    // `pthread_t` is genuine real-world undefined behavior a real system might also crash on;
    // what mattered was containing it to one process instead of halting the whole VM) instead of
    // taking the whole boot down. `mmap_syscall_smoke`/`pthread_cancel_crash_smoke`/
    // `pshared_cond_crash_smoke` (all real fault-to-signal exercises) confirmed still passing clean.
    //
    // `pthread_cond_init/4-2.c` and `timer_settime/2-1.c`: **not regressions, real, pre-existing
    // flakiness** -- found live re-running the standing canary suite right after the fix above.
    // `pthread_cond_init/4-2.c`: 2 of 3 isolated re-runs `PASS`, 1 `CRASH(139)`, same file, same
    // build, no source changes between runs -- unrelated to `force_fault_signal` (never calls
    // `pthread_kill`/`pthread_cancel`), most likely a genuine timing-dependent race in real thread
    // creation/destruction, the same *class* `pthread_attr_setdetachstate/2-1.c` had before its own
    // fix made it deterministic. `timer_settime/2-1.c`: one `FAIL` then 3/3 clean `PASS` in
    // isolation immediately after -- real-time-based tests are sensitive to host-load-induced QEMU/
    // TCG timing variance, matching this project's own established precedent for this exact test
    // family. Neither excluded (both are normal, contained, non-hanging outcomes) or chased
    // further tonight -- noted here so a future "why did the canary tally shift slightly" isn't
    // mistaken for a new regression.
    // `aio_fsync/{2-1,3-1,4-1,4-2,8-1,8-2,8-3,8-4,9-1}.c`: **ACCEPTED** (2026-12-28, user), a
    // real deadlock in stock musl's `aio_cancel`, not an OxideBSD kernel bug. Each test does
    // `aio_write`, then `aio_fsync`, then `close(fd)` with the operations still outstanding.
    // `close` calls `__aio_close` -> `aio_cancel(fd, 0)`, which holds the queue lock (`q->lock`)
    // while it waits for each cancelled worker thread to finish. The `aio_fsync` worker is parked
    // in `pthread_cond_wait(&q->cond, &q->lock)` waiting for the earlier write, and cancelling a
    // condition wait re-acquires the mutex *before* any cleanup handler runs: so it waits on the
    // lock the canceller holds. The write worker's own `cleanup()` also needs that lock. Nothing
    // moves, and `t0`'s `alarm(40)` can never rescue it: `aio_cancel` blocks every signal on the
    // calling thread, so `SIGALRM` stays pending (the same on Linux). Proof: `/proc/<pid>/wchan`
    // (temporarily extended with the futex key) showed all three threads of one process asleep,
    // both workers on the one futex word that is `q->lock`'s, the main thread on a worker's
    // `running` flag. Reported upstream on the musl list, 2025-10-22 ("Deadlock in
    // aio_cancel()"; fix proposed there: drop the queue lock before waiting). Single-core,
    // non-preemptive scheduling lands in the window every run; a multi-core system mostly doesn't.
    // Not patched in the fork: the user decided to accept it. Excluded so a full pilot run doesn't
    // spend 120 s of supervisor stall clock on each of nine files.
    "aio_fsync/2-1.c",
    "aio_fsync/3-1.c",
    "aio_fsync/4-1.c",
    "aio_fsync/4-2.c",
    "aio_fsync/8-1.c",
    "aio_fsync/8-2.c",
    "aio_fsync/8-3.c",
    "aio_fsync/8-4.c",
    "aio_fsync/9-1.c",
];

/// Walks `conformance/interfaces/` and returns every real assertion file's path relative to
/// `interfaces_dir`, in the codebase's usual `/`-separated form -- the full ~1750-file suite, not
/// the 488-file curated dedup this pilot ran against before. Two exclusion classes, both narrow:
///
/// - **`*-buildonly.c`/`*-core-buildonly.c`** (10 files): expect a real `argv[1]` selecting which
///   of several sub-cases to run (normally supplied by the suite's own multi-invocation driver
///   script, which this pilot doesn't have) -- run with none, they just return `PTS_UNRESOLVED`
///   unconditionally, adding no real signal. `sigaltstack/9-buildonly.c` is the one exception：
///   still excluded from *this* list, but built and seeded separately just below (`9-1.c`'s own
///   real assertion `execl()`s into it directly by its literal upstream path).
/// - **`POSIX_KNOWN_HANGS`** above -- **holds nine `aio_fsync/*` files as of 2026-12-28** (an
///   accepted musl `aio_cancel` deadlock, see that entry); it was empty from 2026-09-06 until
///   then, and stays an array as a landing spot for the next real one. Every other file this array or a fresh
///   full-corpus supervised run has ever flagged -- `fork/8-1.c`, `sched_yield/1-1.c`,
///   `pthread_attr_setstacksize/2-1.c`, `pthread_cancel/5-2.c`, `pthread_cond_timedwait/
///   {2-5,4-1}.c`, `shm_open/23-1.c` (a real global-fd-table-exhaustion cascade, fixed by moving
///   `OpenFile::Write`'s content buffer out of `sys/modules/oxfs`'s `OPEN_FILES` table into its own
///   separate, lazily-claimed `WRITE_BUFFERS` pool -- see that pool's own doc comment), and
///   `pthread_kill/6-1.c` (the last to go: a real fault-to-signal-delivery bug, a synchronously-
///   generated `SIGSEGV` occurring while blocked -- fixed via `process::signals::
///   force_fault_signal`, see that entry's own doc comment) -- is confirmed either genuinely fixed
///   or to have never actually been a real hang at all (see this array's own doc comment on each
///   entry for the full story -- `sched_yield/1-1.c` in particular was excluded on a claim ("needs
///   real SMP") that was simply never re-verified against the test's own source until it was
///   re-checked).
///
/// Deliberately **not** filtered by "references `pthread_create`/`testfrmw.h`" any more -- real
/// `clone(2)`/`pthread_create`/`pthread_join` landed (see CLAUDE.md's "Real threading" section),
/// closing the reason that filter existed. A source file needing the suite's own tiny shared
/// test-framework helper pulls it in itself, via a literal `#include "testfrmw.c"` (confirmed by
/// reading several -- this suite compiles it as *text* folded into the same translation unit, not
/// a separate linked object; `write_posix_test_manifest`'s own build loop compiles every
/// discovered file completely standalone, matching this). Everything else (a helper file with no
/// standalone `main()` at all -- `testfrmw.c`/`coverage.c` themselves, discovered like any other
/// `.c` file and simply failing alone -- a source needing headers this musl port doesn't have,
/// real upstream oddities like `pthread_create/15-1.c`/`pthread_exit/6-2.c` that don't build
/// alone) is **not** pre-filtered here either -- that build loop is best-effort per file (skip and
/// log, not panic) specifically so this function can stay a plain filesystem walk instead of
/// trying to statically prove every file buildable.
fn discover_posix_test_files(interfaces_dir: &Path) -> Vec<String> {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.filter_map(|e| e.ok()) {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, base, out);
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(".c") || name.ends_with("buildonly.c") {
                continue;
            }
            let rel = path
                .strip_prefix(base)
                .expect("walked path must be under base")
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
    let mut out = Vec::new();
    walk(interfaces_dir, interfaces_dir, &mut out);
    // TEMPORARY validation hook: `POSIX_PILOT_CANARY_ONLY=1` shrinks the whole discovered corpus
    // down to a handful of specific known-hang/regression files (see `POSIX_KNOWN_HANGS`'s own doc
    // comment) so a candidate fix can be checked end to end in minutes instead of rebuilding/
    // booting the full ~1700-file corpus. Not wired into any normal build. Every file below is
    // already fixed and confirmed `PASS` (`sem_post/8-1.c` confirmed clean `UNTESTED`; the
    // `shm_open`/`shm_unlink` block's own `TIMEOUT`/two narrow `ENAMETOOLONG` FAILs are expected,
    // real, individually-classified outcomes, not a symptom of the bug this block regression-tests
    // -- see below) via this exact mechanism -- kept as a standing regression suite for any future
    // futex/threading/fork/signal-delivery/timer/fd-table change, not emptied out:
    // `fork/11-1.c`/`pthread_attr_destroy/1-1.c`/`pthread_atfork/3-3.c` (real thread-group signal
    // delivery + `exit_group(2)`), the four named-semaphore files (real physical-address-keyed
    // shared-futex, `process::limits::futex_key` in `sys/process/limits.rs`), `sigwait/4-1.c`/
    // `timer_settime/{2-1,6-1,9-1}.c` (real timer-expiry signal wake, `wake_if_sigwaiting`),
    // `clock_settime/7-2.c` (a `clock_settime(CLOCK_REALTIME, ...)` forwarding the wall clock past
    // an already-sleeping `clock_nanosleep()` target now actively re-wakes it,
    // `process::timers::wake_realtime_sleepers_after_clock_change`), `aio_write/2-1.c` (real
    // `F_GETFL` `O_APPEND` reporting, `crate::fs::fd::FdIsAppend` -- real, unmodified musl's own
    // AIO code needs this bit to serialize concurrent writes to the same fd; also fixed
    // `resolve_write_fd_inode` to keep re-committing on every call instead of only the first,
    // `sys/modules/oxfs/src/lib.rs`), and the full
    // `shm_open`+`shm_unlink`+`sigaction/1-{1,2}.c` block **including** `shm_open/23-1.c`
    // itself (the real `MAX_OPEN_FILES`/`WRITE_BUFFERS` global-fd-table-exhaustion-cascade fix,
    // `sys/modules/oxfs/src/lib.rs` -- `shm_open/23-1.c` no longer needs excluding at all, see
    // `POSIX_KNOWN_HANGS`'s own doc comment; its own `TIMEOUT` here is a real, expected, bounded
    // outcome, not a symptom of the bug this block regression-tests). Add to this list, don't just
    // replace it, so a real regression gets caught immediately.
    //
    // `rerun-if-env-changed`, not just relying on the file-content watch above: plain
    // `std::env::var` reads aren't tracked by cargo at all on their own -- toggling this var on/off
    // between builds (nothing else changed) could otherwise silently reuse a stale cached manifest
    // built under the *other* setting. Same reasoning for `POSIX_EXTRA_EXCLUDE_FILE`'s own *value*
    // (as opposed to that path's file content, already watched above).
    println!("cargo:rerun-if-env-changed=POSIX_PILOT_CANARY_ONLY");
    println!("cargo:rerun-if-env-changed=POSIX_EXTRA_EXCLUDE_FILE");
    println!("cargo:rerun-if-env-changed=POSIX_DEBUG_SINGLE_FILE");
    // Ad-hoc single/few-file isolation for chasing a *specific* non-PASS result found by a full or
    // canary run, without waiting on either -- pass a comma-separated list of exact
    // `relative/path.c` entries (as printed by a prior run's own `PASS:`/`FAIL:`/etc. lines).
    // Distinct from `POSIX_PILOT_CANARY_ONLY`'s fixed, curated regression-suite list: this one is
    // meant to be thrown away/reused per investigation, not accumulated.
    if let Ok(single) = std::env::var("POSIX_DEBUG_SINGLE_FILE") {
        return single.split(',').map(|s| s.trim().to_string()).collect();
    }
    if std::env::var("POSIX_PILOT_CANARY_ONLY").is_ok() {
        const CANARY: &[&str] = &[
            "fork/11-1.c",
            "pthread_attr_destroy/1-1.c",
            "pthread_atfork/3-3.c",
            "sem_unlink/2-2.c",
            "sem_unlink/3-1.c",
            "sem_wait/7-1.c",
            "sem_post/8-1.c",
            "sigwait/4-1.c",
            "timer_settime/2-1.c",
            "timer_settime/6-1.c",
            "timer_settime/9-1.c",
            "clock_settime/7-2.c",
            "aio_write/2-1.c",
            "shm_open/1-1.c",
            "shm_open/10-1.c",
            "shm_open/11-1.c",
            "shm_open/12-1.c",
            "shm_open/13-1.c",
            "shm_open/14-2.c",
            "shm_open/15-1.c",
            "shm_open/16-1.c",
            "shm_open/17-1.c",
            "shm_open/18-1.c",
            "shm_open/19-1.c",
            "shm_open/2-1.c",
            "shm_open/20-1.c",
            "shm_open/20-2.c",
            "shm_open/20-3.c",
            "shm_open/21-1.c",
            "shm_open/22-1.c",
            "shm_open/23-1.c",
            "shm_open/24-1.c",
            "shm_open/25-1.c",
            "shm_open/26-1.c",
            "shm_open/26-2.c",
            "shm_open/27-1.c",
            "shm_open/28-1.c",
            "shm_open/28-2.c",
            "shm_open/28-3.c",
            "shm_open/29-1.c",
            "shm_open/3-1.c",
            "shm_open/32-1.c",
            "shm_open/34-1.c",
            "shm_open/36-1.c",
            "shm_open/37-1.c",
            "shm_open/38-1.c",
            "shm_open/39-1.c",
            "shm_open/39-2.c",
            "shm_open/41-1.c",
            "shm_open/42-1.c",
            "shm_open/5-1.c",
            "shm_open/6-1.c",
            "shm_open/7-1.c",
            "shm_open/8-1.c",
            "shm_open/9-1.c",
            "shm_unlink/1-1.c",
            "shm_unlink/10-1.c",
            "shm_unlink/10-2.c",
            "shm_unlink/11-1.c",
            "shm_unlink/2-1.c",
            "shm_unlink/3-1.c",
            "shm_unlink/5-1.c",
            "shm_unlink/6-1.c",
            "shm_unlink/8-1.c",
            "shm_unlink/9-1.c",
            "sigaction/1-1.c",
            "sigaction/1-2.c",
            // `pthread_attr_setdetachstate/2-1.c`: real regression coverage for the per-process
            // scheduler quantum fix (`Process::quantum_ticks_left`, see its own doc comment) --
            // this file's own `pthread_join()`/`pthread_detach()` against an already-detached
            // thread raced that thread's own exit (`__unmapself` unmapping the very memory holding
            // `detach_state`) badly enough to flakily `CRASH`/hang before that fix.
            "pthread_attr_setdetachstate/2-1.c",
            // `pthread_cond_broadcast/2-3.c,4-2.c`: were permanently hung (not just this one file)
            // in the same supervised run before the scheduler-quantum fix above -- confirmed via
            // this exact canary mechanism to be the *same* underlying bug, not separate ones. Both
            // now genuinely `PASS` -- see the later, dedicated `pthread_cond_broadcast` block below
            // (the real `__NR_futex_requeue` name-collision fix) for why; kept here too as
            // regression coverage for *this* file's own scheduler-quantum fix specifically.
            // `pthread_cond_destroy/2-1.c`: same story, also closed by that same later fix.
            "pthread_cond_destroy/2-1.c",
            // `pthread_cond_init/4-2.c`: also flagged by that same supervised run, confirmed fixed
            // (or stale) -- passes cleanly now, kept here as regression coverage.
            "pthread_cond_init/4-2.c",
            // `pthread_cond_timedwait/{2-5,4-1,4-2,4-3}.c`: real regression coverage for the
            // `terminate_thread_group` leader-ordering fix and the new real `SYS_FUTEX_REQUEUE`
            // handler -- see `POSIX_KNOWN_HANGS`'s own doc comment above (both files used to be
            // permanent hangs listed there) and `sys/process/lifecycle.rs::terminate_thread_group`/
            // `sys/process/limits.rs::do_futex_requeue` for the real fixes. Confirmed via this exact
            // canary mechanism: `4-1.c`/`4-2.c`/`4-3.c` now cleanly `PASS`; `2-5.c` no longer hangs
            // but reaches a real `UNRESOLVED` from something else in its own giant scenario matrix,
            // a legitimate outcome kept here to catch any future regression back to a real hang.
            "pthread_cond_timedwait/2-5.c",
            "pthread_cond_timedwait/4-1.c",
            "pthread_cond_timedwait/4-2.c",
            "pthread_cond_timedwait/4-3.c",
            // `fork/8-1.c`: real regression coverage for the `sys_times`/`child_cpu_ticks` fix --
            // see `POSIX_KNOWN_HANGS`'s own doc comment above (used to be a permanent hang listed
            // there) and `sys/syscall/ffi.rs::sys_times` for the real fix. Confirmed `PASS`.
            "fork/8-1.c",
            // `pthread_attr_setstacksize/2-1.c`: **was never actually a hang** -- confirmed via a
            // genuinely isolated single-file canary run (the full-corpus supervised run that
            // originally flagged it as a permanent hang misattributed the real stall to this file,
            // the same class of misattribution `pthread_atfork/3-3.c` suffered before it). Its own
            // real, narrow `FAIL` (`ssize != stack_size`, real, unmodified musl's own
            // `pthread_create.c` rounding a requested stack size up to a page boundary plus TLS/TSD
            // overhead before storing `stack_size`) is now also fixed on the `oxidebsd` musl branch
            // (`struct pthread`'s own `requested_stack_size` field, see that field's own doc
            // comment) -- confirmed live against the host's own real glibc first that this wasn't a
            // bogus test. Now `PASS`. Removed from `POSIX_KNOWN_HANGS` entirely (it never needed to
            // be there); kept here as regression coverage.
            "pthread_attr_setstacksize/2-1.c",
            // `pthread_cancel/5-2.c`: not a permanent hang either, once two real bugs it surfaced
            // were fixed (see `process::do_kill`'s own doc comment for the `SIGCANCEL`/signal-range
            // fix and `ThreadGroupShared::sigactions`'s own doc comment for the real cross-thread
            // signal-disposition-sharing fix) -- confirmed via isolated canary runs at each step:
            // `UNRESOLVED` (real `EINVAL` from the signal-range bug) -> `CRASH(161)` (real
            // cross-thread sigaction-sharing bug, `SIGCANCEL`'s handler installed on the wrong
            // thread) -> a clean, bounded `TIMEOUT`. That last `TIMEOUT` is real and not chased
            // further here: one thread genuinely livelocks in musl's own `cancel_handler` real
            // `SIGCANCEL`-resend-via-`tkill` retry loop (intentional, real musl behavior for a
            // target thread that never reaches an actual POSIX cancellation point -- this test's
            // own target spins on bare `sched_yield()`, which isn't one) -- on real multi-core
            // hardware the target thread's own userspace code still gets scheduling gaps to notice
            // `do_it==0` between resends; whether a resumed thread on this single-core kernel
            // always gets at least one real instruction before an immediately-redeliverable signal
            // redirects it again is a genuinely separate, deep scheduling question, not something
            // to chase inside this same investigation. Removed from `POSIX_KNOWN_HANGS` entirely --
            // a bounded `TIMEOUT` doesn't threaten to cascade into the rest of a full-corpus run the
            // way an actual unbounded hang does.
            "pthread_cancel/5-2.c",
            // `sched_yield/1-1.c`: **never actually needed SMP** -- a real, long-standing staleness
            // bug in this project's own exclusion reasoning, caught by re-reading the test's own
            // source instead of repeating an old, never-re-verified claim. See `POSIX_KNOWN_HANGS`'s
            // own doc comment above for the full story. Confirmed `PASS` via an isolated canary run.
            "sched_yield/1-1.c",
            // `pthread_kill/6-1.c`: real regression coverage for `process::signals::
            // force_fault_signal` -- see `POSIX_KNOWN_HANGS`'s own doc comment above (used to be a
            // whole-VM-halting `EXCEPTION: INVALID OPCODE`, now a clean, contained `CRASH(139)`).
            "pthread_kill/6-1.c",
            // `pthread_detach/{1-2,4-3}.c`: both started hitting a real `CRASH(139)` once the musl
            // `PTHREAD_STACK_MIN` fix unmasked them from `UNTESTED` -- decoded directly from the
            // cross-compiled test ELFs' own disassembly (no host repro needed: a native from-scratch
            // build of this exact musl fork turned out to be a broken comparison baseline on its own
            // -- even a trivial `int main(){return 0;}` segfaulted at `__init_tls`, an unrelated
            // host-toolchain issue).
            // `1-2.c`: `main()` deliberately calls `pthread_join()` on a thread that already
            // self-detached and exited (its own explicit test design) -- a real, genuinely
            // undetectable use-after-free in musl's `__pthread_timedjoin_np`, reading
            // `t->detach_state` from the target's own TCB after its `__unmapself` already freed
            // that memory. Same documented-UB class already established for
            // `pthread_attr_setdetachstate/2-1.c` -- `CRASH(139)` remains the correct, expected
            // outcome; not fixable without a much larger design change (keeping every detached
            // thread's TCB reserved indefinitely, which musl doesn't do).
            // `4-3.c`: was a *different*, actually-fixable case -- real, unmodified musl's own
            // `pthread_detach()` (`external/mit/musl/src/thread/pthread_detach.c`) unconditionally
            // fell back to an internal `__pthread_join(t, 0)` call whenever its own
            // `a_cas(&t->detach_state, DT_JOINABLE, DT_DETACHED)` failed, even when the failure
            // meant "already detached, not exiting" -- a case it could detect directly from the
            // CAS's own return value. This file's `threaded()` unconditionally calls
            // `pthread_detach(pthread_self())` even for scenarios whose attribute already created
            // the thread `PTHREAD_CREATE_DETACHED`, so the CAS reliably failed that way and musl's
            // own join fallback hit `__pthread_timedjoin_np`'s internal `a_crash()` (a raw ring-3
            // `hlt`, real Linux's own `#GP`-to-`SIGSEGV` translation applies identically) --
            // confirmed via a `[diag-fault]` per-tgid process-table dump (temporarily added, removed
            // after) that the faulting pid really was one of `test()`'s own short-lived worker
            // threads, not a misattribution. Unlike `1-2.c`, this case is memory-safe to detect
            // directly (the target is always `pthread_self()`, so its TCB is guaranteed still
            // resident) and POSIX's own error contract explicitly wants `EINVAL` here -- **fixed**
            // on the `oxidebsd` musl branch: `pthread_detach()` now returns `EINVAL` directly for
            // this exact case instead of ever reaching `__pthread_join()`. Confirmed via an isolated
            // canary run: `4-3.c` now cleanly `TIMEOUT`s instead of crashing (a real, heavy
            // thread-creation-plus-signal-storm workload hitting `t0`'s 40s bound under this
            // kernel's own thread-creation throughput ceiling -- same accepted class as
            // `shm_open/23-1.c`), with zero regressions across the rest of this canary suite.
            "pthread_detach/1-2.c",
            "pthread_detach/4-3.c",
            // `sched_setparam/23-6.c`: drops to a real non-root uid via `setuid()`, then tries to
            // raise its own already-`SCHED_FIFO` priority by one, expecting real `EPERM` --
            // nothing in `do_sched_setparam` ever checked "appropriate privilege" (`CAP_SYS_NICE`
            // on real Linux) before this, only uid-ownership (`has_sched_permission`), so the
            // raise silently succeeded. Fixed via `limits::sched_priority_raise_permitted`
            // (`sys/process/limits.rs`), wired into both `do_sched_setscheduler`/`do_sched_setparam`.
            "sched_setparam/23-6.c",
            // `mmap/6-2.c`: real `PROT_NONE` enforcement -- a mapping's covered pages simply never
            // get a page-table entry when neither `PROT_READ` nor `PROT_WRITE` is set, reusing
            // `signal_for_user_fault`'s existing default (`SIGSEGV` for anything not in a region's
            // own reserved-but-unbacked tail) with no new machinery. `mmap/6-4.c`/`6-6.c`: real
            // POSIX MPR fd-access-mode checks (`crate::fs::fd::access_mode_of`, backed by a new
            // `oxfs_access_mode` callback) -- a fd must have been opened with read permission
            // regardless of `prot`, and needs write permission too for `PROT_WRITE`+`MAP_SHARED`.
            // `mmap/24-2.c`: `MAP_FIXED`'s own overflow/non-canonical-range check now returns real
            // `ENOMEM` (the actual POSIX-mandated errno for "range exceeds the address space of a
            // process") instead of `EINVAL` -- needed no real `RLIMIT_AS` enforcement at all, since
            // `RLIMIT_AS`'s own default `RLIM_INFINITY` already makes `addr + len` overflow `u64`
            // outright for this test's own request shape.
            "mmap/6-2.c",
            "mmap/6-4.c",
            "mmap/6-6.c",
            "mmap/24-2.c",
            // Every other `mmap`/`munmap` file: `do_mmap`/`do_mmap_file_backed` are shared code
            // paths every one of these already exercises -- added wholesale (not just the four
            // above) so a regression in any of them is caught immediately, same "add to this list,
            // don't just replace it" discipline this array's own doc comment establishes elsewhere.
            "mmap/10-1.c",
            "mmap/11-1.c",
            "mmap/11-2.c",
            "mmap/11-3.c",
            "mmap/11-4.c",
            "mmap/11-5.c",
            "mmap/1-1.c",
            "mmap/12-1.c",
            "mmap/1-2.c",
            "mmap/13-1.c",
            "mmap/14-1.c",
            "mmap/18-1.c",
            "mmap/19-1.c",
            "mmap/21-1.c",
            "mmap/23-1.c",
            "mmap/24-1.c",
            "mmap/27-1.c",
            "mmap/28-1.c",
            "mmap/31-1.c",
            "mmap/3-1.c",
            "mmap/5-1.c",
            "mmap/6-1.c",
            "mmap/6-3.c",
            "mmap/6-5.c",
            "mmap/7-1.c",
            "mmap/7-2.c",
            "mmap/7-3.c",
            "mmap/7-4.c",
            "mmap/9-1.c",
            "munmap/1-1.c",
            "munmap/1-2.c",
            "munmap/2-1.c",
            "munmap/3-1.c",
            "munmap/4-1.c",
            "munmap/8-1.c",
            "munmap/9-1.c",
            // `pthread_attr_setstack/{1,2,4,6,7}-1.c`: all five UNRESOLVED at the exact same,
            // kernel-independent point -- real, unmodified musl's own `pthread_attr_getstack()`
            // used to unconditionally EINVAL for a freshly `pthread_attr_init()`'d attr (before
            // ever calling `pthread_attr_setstack()`), which every one of these files calls first
            // purely to read back the attr's own current/default values. Confirmed a real musl bug
            // (not intentional, not a POSIX ambiguity) live against the host's own real glibc: a
            // fresh attr's `pthread_attr_getstack()` succeeds there, reporting `addr=NULL`. Fixed
            // on the `oxidebsd` musl branch (`src/thread/pthread_attr_get.c`) -- see that fix's own
            // comment for detail.
            "pthread_attr_setstack/1-1.c",
            "pthread_attr_setstack/2-1.c",
            "pthread_attr_setstack/4-1.c",
            "pthread_attr_setstack/6-1.c",
            "pthread_attr_setstack/7-1.c",
            // `pthread_rwlock_rdlock/2-{1,2,3}.c`: found chasing these -- `do_sched_setscheduler`
            // returning the former policy (not `0`) on success broke `pthread_setschedparam()`'s
            // own real, unmodified internal `-__syscall(...)` negation idiom whenever a caller's
            // own prior policy was already non-`SCHED_OTHER`. Fixed in `sys/process/limits.rs` --
            // see `do_sched_setscheduler`'s own doc comment for the real host-verified detail. Not
            // a full fix for these three files' own real assertions (real priority-aware rwlock
            // reader/writer preference, which real Linux's own default pthread_rwlock doesn't
            // implement either per a live host check -- 2-1.c/2-2.c genuinely `FAIL` on real
            // musl/glibc too, only 2-3.c is expected to `PASS`), but closes the spurious
            // `UNRESOLVED` every one of them hit before ever reaching that real assertion.
            "pthread_rwlock_rdlock/2-1.c",
            "pthread_rwlock_rdlock/2-2.c",
            "pthread_rwlock_rdlock/2-3.c",
            // Full sched_setscheduler directory, added alongside the do_sched_setscheduler fix
            // above -- shared code path, want a regression caught immediately (same "add to this
            // list, don't just replace it" discipline already established elsewhere).
            "sched_setscheduler/10-1.c",
            "sched_setscheduler/11-1.c",
            "sched_setscheduler/1-1.c",
            "sched_setscheduler/12-1.c",
            "sched_setscheduler/13-1.c",
            "sched_setscheduler/14-1.c",
            "sched_setscheduler/15-1.c",
            "sched_setscheduler/15-2.c",
            "sched_setscheduler/16-1.c",
            "sched_setscheduler/17-1.c",
            "sched_setscheduler/17-2.c",
            "sched_setscheduler/17-3.c",
            "sched_setscheduler/17-4.c",
            "sched_setscheduler/17-5.c",
            "sched_setscheduler/17-6.c",
            "sched_setscheduler/17-7.c",
            "sched_setscheduler/19-1.c",
            "sched_setscheduler/19-2.c",
            "sched_setscheduler/19-3.c",
            "sched_setscheduler/19-4.c",
            "sched_setscheduler/19-5.c",
            "sched_setscheduler/20-1.c",
            "sched_setscheduler/21-1.c",
            "sched_setscheduler/2-1.c",
            "sched_setscheduler/22-1.c",
            "sched_setscheduler/22-2.c",
            "sched_setscheduler/4-1.c",
            "sched_setscheduler/5-1.c",
            "sched_setscheduler/6-1.c",
            "sched_setscheduler/7-1.c",
            "sched_setscheduler/9-1.c",
            // `pthread_cond_broadcast/{1-1,2-1,2-2,2-3,4-1,4-2}.c`: real bug, confirmed via direct
            // host testing (all 6 pass cleanly on real musl 1.2.6 and real glibc, unlike the
            // pthread_rwlock_rdlock/pthread-stale-tid clusters above). Root cause: a real syscall
            // *name* collision on the musl `oxidebsd` branch -- this ABI's own invented
            // `__NR_futex_requeue=557` (a collision-free *number*) reused a macro *name* the same
            // vendored header already defines elsewhere for real Linux's own unrelated futex2-
            // family syscall 456, which silently won the plain-C `#define` redefinition. Every
            // private-condvar broadcast/signal chain-wake beyond the first directly-woken waiter
            // issued syscall 456 (never registered here) instead of 557, permanently stranding the
            // rest. Fixed by renaming the macro to `__NR_oxidebsd_futex_requeue` -- see
            // `external/mit/musl/arch/x86_64/bits/syscall.h.in`'s own doc comment on that macro for
            // the full story. Also closes `pthread_cond_timedwait/2-5.c` (stuck `UNRESOLVED` for
            // multiple prior sessions) and `pthread_cond_destroy/2-1.c` -- same root cause, one fix.
            "pthread_cond_broadcast/1-1.c",
            "pthread_cond_broadcast/2-1.c",
            "pthread_cond_broadcast/2-2.c",
            "pthread_cond_broadcast/2-3.c",
            "pthread_cond_broadcast/4-1.c",
            "pthread_cond_broadcast/4-2.c",
            // `do_sigreturn`'s own synchronous signal-stack chaining used to redeliver a signal
            // unconditionally, entirely *inside* the sigreturn syscall itself, before the restored
            // frame was ever actually resumed as real userspace execution -- correct for signals
            // already queued *before* the cascade began (sigqueue/4-1.c/8-1.c below, which need
            // several already-queued instances delivered with no syscall in between an unblock and
            // a check), but wrong for a signal that becomes pending only as a *side effect* of a
            // handler running *during* the same cascade -- real, unmodified musl's own
            // `pthread_cancel()` resend (`cancel_handler` issuing a raw `tkill(self, SIGCANCEL)`
            // from inside itself) is exactly this shape, and could spin forever redelivering to
            // the exact same restored RIP without it ever executing even once (found live via
            // pthread_join/3-1.c's real hang: SYS_SIGRETURN firing thousands of times with an
            // identical restored RIP). Fixed via `Process::cascade_budget` -- a real snapshot of
            // what was already deliverable at the cascade's own outermost delivery, consulted only
            // by `do_sigreturn`'s own chained call; once exhausted, chaining stops and the frame
            // actually resumes, exactly like real hardware. Closes pthread_join/3-1.c and
            // pthread_cancel/5-2.c (previously an accepted bounded livelock/TIMEOUT, now a clean
            // PASS) without regressing sigqueue/4-1.c/8-1.c, which this list also re-verifies.
            "sigqueue/4-1.c",
            "sigqueue/8-1.c",
            "pthread_join/3-1.c",
            "pthread_cancel/5-2.c",
            // `timer_gettime/1-4.c`: real `it_interval` round-trip bug -- `PosixTimer` used to
            // only store a periodic timer's reload value as a tick count (`interval_ticks`,
            // necessarily lossy at this kernel's fixed `TIMER_HZ=100`/10ms granularity), so
            // `timer_gettime`/`timer_settime`'s own `old_value` reported a rounded, reconstructed
            // interval instead of what the caller actually requested (a real 2ms fractional
            // component came back as 10ms). Fixed via `Process::PosixTimer::interval_requested`,
            // the exact caller-supplied `(sec, nsec)` remembered verbatim and reported unmodified
            // -- `it_value`/remaining time still has to be genuinely tick-derived (no "exact"
            // value to store), only the fixed interval itself benefits from this.
            "timer_gettime/1-4.c",
            // `mlockall/3-7.c`: the real `mprotect(2)`-adjacent `MCL_CURRENT`/`msync(MS_INVALIDATE)`
            // -> `EBUSY` mechanism (`MmapFileRegion::locked`, landed alongside `mlockall/3-6.c`'s
            // own fix well before this entry) was already correct -- the real, actual gap was that
            // this is the *only* file in the whole corpus that `open()`s its own source by a
            // relative path (`conformance/interfaces/mlockall/3-7.c`), and nothing ever seeded that
            // path, so the test's own `open()` failed `ENOENT` before ever reaching its real
            // assertion. Fixed by adding a second `POSIX_TEST_EXTRA_FILES` entry (see that array's
            // own generation comment above) seeding the literal source text at the exact path the
            // pilot's cwd resolves it against, the same convention `sigaltstack/9-1.c`'s own
            // fixture already established.
            "mlockall/3-7.c",
            // `timer_getoverrun/2-2.c`: needed real sub-10ms timer resolution -- this kernel's
            // fixed `TIMER_HZ=100` (10ms) tick rounded a requested sub-tick interval *up* to a
            // whole tick, and `clock_getres` always reported the coarse 10ms value regardless of
            // `clockid`. Closed by a real ACPI HPET overlay (`cpu::hpet`, counter-only, never an
            // interrupt source -- see that module's own doc comment) backing `clock_getres`'s
            // real resolution report and `PosixTimer::deadline_ns`'s own exact elapsed-nanosecond
            // overrun catch-up math (`interrupts.rs`'s posix_timers expiry loop) for a relative-
            // mode `CLOCK_REALTIME`/`CLOCK_MONOTONIC` timer, plus a real HPET top-off in
            // `do_nanosleep` itself (PIT-tick-counted sleep duration can measurably lag a directly
            // -read HPET counter by a few ms over one short sleep -- real KVM virtual-PIT
            // imprecision, not a logic bug). **`timer_getoverrun/2-3.c` deliberately excluded from
            // this list, not fixed**: passes reliably in isolation, but reliably (not flakily)
            // FAILs once it's ~170 files into one long, continuously-running QEMU boot -- PIT
            // `ticks()` and HPET's own counter are two independently-clocked sources with no
            // cross-calibration, and their relative *rates* measurably diverge over several
            // minutes of sustained guest uptime under KVM (a known category of virtual-PIT timing
            // imprecision, not something a per-call top-off can close). Matches this project's own
            // existing precedent for real-time tests sensitive to host/VM timing variance
            // (`timer_settime/2-1.c`, `pthread_cond_init/4-2.c`) -- not chased further.
            "timer_getoverrun/2-2.c",
        ];
        out.retain(|rel| CANARY.contains(&rel.as_str()));
        out.sort();
        return out;
    }
    out.retain(|rel| !POSIX_KNOWN_HANGS.contains(&rel.as_str()));
    // `POSIX_EXTRA_EXCLUDE_FILE=<path>` (optional, defaults to `target/posix_extra_excludes.txt`):
    // a plain text file, one `relative/path.c` per line, merged into the exclusion set the same
    // way `POSIX_KNOWN_HANGS` is -- lets `scripts/run_posix_pilot_supervised.sh` (a host-side
    // supervisor that kills a genuinely wedged QEMU boot and retries with the stuck file excluded,
    // since a kernel-level hang can't be rescued by `t0`'s own userspace `alarm()` -- see that
    // script's own header comment) drive a real full-corpus run to completion across several
    // retries without hand-editing `POSIX_KNOWN_HANGS` (and triggering this whole file's
    // `cargo:rerun-if-changed` on itself) between every iteration. A file newly found stuck by that
    // script should still graduate into a real, documented `POSIX_KNOWN_HANGS` entry once
    // root-caused -- this is a fast iteration aid, not a permanent exclusion mechanism.
    //
    // The `rerun-if-changed` registration below is **unconditional**, not gated on the env var
    // being set -- found live, the hard way: cargo's own watch list for a build script is exactly
    // whatever that script's *most recent* invocation emitted, not a union across every past
    // invocation. An earlier plain `cargo build` (no env var set, run to sanity-check an unrelated
    // change) took what used to be the `if let Ok(extra_path) = ...` branch's *else* -- emitting no
    // watch directive for this file at all -- which made cargo "forget" to watch it, so every
    // later `POSIX_EXTRA_EXCLUDE_FILE`-driven invocation silently kept reusing the stale cached
    // manifest regardless of how many new lines the supervisor script appended. Always watching
    // the same fixed default path (whether or not this exact build set the env var) keeps the
    // watch list stable across every build, mixed-env-var or not.
    let extra_path = std::env::var("POSIX_EXTRA_EXCLUDE_FILE")
        .unwrap_or_else(|_| "target/posix_extra_excludes.txt".to_string());
    println!("cargo:rerun-if-changed={extra_path}");
    if let Ok(contents) = std::fs::read_to_string(&extra_path) {
        let extra: Vec<&str> = contents
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        out.retain(|rel| !extra.contains(&rel.as_str()));
    }
    // Real, live-found reliability problem, not a static guess: individually excluding
    // `POSIX_KNOWN_HANGS` one file at a time originally surfaced a *vanilla* `pthread_create()` +
    // `sleep(1)`-poll-on-a-shared-flag test (`pthread_attr_init/2-1.c`, no garbage attrs, no
    // signal blocking) hanging the same way the garbage-attr/atfork/futex-adjacent ones did.
    // **`pthread_attr_init/2-1.c` is now FIXED** (confirmed PASS via an isolated canary run) --
    // root cause was `SYS_exit_group` sharing the exact same syscall number as a bare per-thread
    // `SYS_exit` (see `external/mit/musl/arch/x86_64/bits/syscall.h.in`'s `__NR_exit_group` doc
    // comment and `process::do_exit_group`'s own doc comment in the OxideBSD tree): `main()`
    // returning on the thread-group leader only ever tore down the leader itself, silently
    // orphaning this test's still-sleeping detached child thread, which later deadlocked in its
    // own `pthread_exit()` cleanup against musl's userspace thread-list bookkeeping -- not the
    // "thread creation/scheduling itself is unreliable" theory this comment originally floated.
    // **`pthread_attr_destroy/1-1.c` and `fork/11-1.c` are now also FIXED** (see `POSIX_KNOWN_HANGS`'s
    // own doc comments above for both) -- so the specific "known survivors" this wholesale
    // exclusion was originally scoped around are all resolved.
    //
    // **2026-09-02: lifted, per explicit user direction**, re-including the ~600
    // `pthread_*`/`aio_*`/`lio_listio*` files this prefix filter used to drop. It was never proven
    // that the three fixed hangs above were the *only* real hangs under this prefix, only that
    // they were the ones a partial run happened to find before the filter went in -- this run is
    // what actually finds out. If it surfaces a genuine new permanent hang, add it to
    // `POSIX_KNOWN_HANGS` by name (the established "found live, fixed forward" discipline this
    // whole file follows) rather than reinstating a blanket prefix filter.
    out.sort();
    out
}

/// Generates `target/generated/posix_test_manifest.rs` (same `include!`-a-generated-file idiom
/// `write_musl_runtime_manifest` above already established, for the same reason: real file content
/// embedded via literal-path `include_bytes!`, not the `env!()`-per-file pattern every hand-written
/// embedded ELF in this codebase uses -- there's no reason to invent ~70 one-off names for data
/// with no other identity need). `discover_posix_test_files` above is the single source of truth
/// for *which* files get attempted; this function's own best-effort build loop decides which of
/// those actually get embedded.
///
/// **Cross-compiled with `musl-gcc` on the host, not compiled on-target by `tcc`** -- an earlier
/// version of this pilot seeded real `.c` source and compiled it on-target, exercising `tcc` as
/// the real toolchain any on-target C program would use. Found live, the hard way: `tcc`'s own
/// linker generates unresolved GOT/PLT indirection for calls into specific musl functions
/// (`sigaction`, `fflush` confirmed; `printf`/`clock_gettime`/`kill`/etc. unaffected) even under a
/// fully `-static` link -- the same *class* of bug this project already found and partially fixed
/// once before (`tccelf.c`'s `build_got_entries`), but that fix evidently didn't cover every code
/// path. Symptom: a real ring-3 null-pointer read fault before the affected
/// binary's own first instruction, and -- found investigating the crash -- real stdio output was
/// silently never reaching the console for *any* on-target-compiled pilot binary at all, tcc bug
/// or not. Cross-compiling with the same real, already-proven `musl-gcc` toolchain
/// the C fixtures and `build_dynlink_smoke` already use sidesteps both problems at once, at the
/// cost of losing "exercises tcc" as a side benefit -- an acceptable trade for a conformance
/// baseline whose job is testing the *kernel*, not `tcc`. (The underlying `tcc` bug itself is
/// still real and un-fixed -- worth its own investigation later, tracked separately from this
/// pilot.)
///
/// Every pilot file is a static PIE, as is `t0` (the
/// suite's own real timeout-wrapper utility, see
/// `posix_conformance.sh`'s own doc comment for why a real `alarm()`-based wrapper matters on a
/// kernel with no preemption), cross-compiled the same way. Embeds each compiled ELF's real bytes at `bin/<relative-path-with-.c-extension>`
/// (the `.c` suffix is a real file's real relative identity carried through unchanged from the
/// source tree, not a claim about its own content -- avoids needing any extension-rewriting logic
/// in the shell runner, which would need real string manipulation hush may not support cleanly)
/// and writes out a plain-text `manifest.txt` (one relative path per line) generated from the same
/// list, so the seeded corpus and the runner script's own iteration list can never drift apart.
fn write_posix_test_manifest(musl_sysroot: &Path, posixtestsuite_dir: &Path) -> PathBuf {

    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let out_dir = Path::new(manifest_dir).join("target/generated");
    std::fs::create_dir_all(&out_dir).expect("failed to create target/generated");
    let out_path = out_dir.join("posix_test_manifest.rs");
    let bin_dir = Path::new(manifest_dir).join("target/posix-test-pilot");
    std::fs::create_dir_all(&bin_dir).expect("failed to create target/posix-test-pilot");

    let interfaces_dir = posixtestsuite_dir.join("conformance/interfaces");
    let include_dir = posixtestsuite_dir.join("include");
    let musl_gcc = musl_sysroot.join("bin/musl-gcc");

    // Watches the whole tree recursively (cargo's own documented behavior for a directory path),
    // not one `println!` per discovered file like the old hand-curated list needed -- correctly
    // picks up a file being added/removed/edited anywhere under here without needing build.rs
    // itself touched.
    println!("cargo:rerun-if-changed={}", interfaces_dir.display());

    let all_files = discover_posix_test_files(&interfaces_dir);

    // Parallel across test files, a work-stealing pool over a shared atomic index: a
    // thread per file would vastly oversubscribe an 8-core host at this corpus size. Best-effort per file, not
    // `panic!` on the first failure: unlike the old hand-curated 488, this is every file the
    // upstream suite ships, including real helper files with no standalone `main()`
    // (`testfrmw.c`/`coverage.c`) and a handful of genuine upstream oddities (see
    // `discover_posix_test_files`'s own doc comment) -- a build failure here is expected, routine
    // signal for *some* files, not a build-breaking bug.
    let jobs = build_jobs();
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let built: std::sync::Mutex<Vec<(String, PathBuf)>> = std::sync::Mutex::new(Vec::new());
    let skipped: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| {
                loop {
                    let i = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(rel) = all_files.get(i) else {
                        break;
                    };
                    let source = interfaces_dir.join(rel);
                    let out = bin_dir.join(rel.replace('/', "_"));
                    let invocation = compiler_invocation(&musl_gcc);
                    let mut cmd = Command::new(&invocation[0]);
                    cmd.args(&invocation[1..]);
                    cmd.arg("-static-pie")
                        .arg("-I")
                        .arg(&include_dir)
                        // Real, found-live upstream-vs-modern-host-GCC frictions, not this
                        // codebase's own patches (same "cross-compiler is stricter than the
                        // suite's original ~2004-2005 toolchain" class of bug `t0.c`'s own
                        // `-include string.h` already works around): (1) this suite's own
                        // `testfrmw.c` (the shared test-framework helper) is meant to be pulled in
                        // via a literal `#include "testfrmw.c"` *inside* whichever test file needs
                        // it, inheriting that file's own already-included headers -- **not**
                        // compiled as a separate translation unit and linked (confirmed live: the
                        // latter produces real duplicate-symbol link errors against files that
                        // already `#include` it themselves, which is why this loop doesn't try to
                        // pair it in at all). (2) plenty of files rely on an implicit `open()`/
                        // `S_IRUSR`-family declaration this host's GCC 16 now hard-errors on
                        // regardless of `-std=`, and are simply missing `fcntl.h`/`sys/stat.h`
                        // outright (real upstream omissions, not a musl-vs-glibc header gap) --
                        // `-Wno-implicit-function-declaration` downgrades the former back to a
                        // warning (harmless: musl's own real prototype still governs the actual
                        // call), the `-include`s backfill the latter. Harmless no-ops for any file
                        // that already includes these itself (real header guards).
                        .arg("-Wno-implicit-function-declaration")
                        .arg("-Wno-implicit-int")
                        // Same "modern strict-by-default GCC vs. this suite's real ~2004-2005
                        // toolchain" friction as the pair above, different diagnostic: plenty of
                        // files pass a `void *(*)(void)` thread-start function where real
                        // `pthread_create`'s prototype wants `void *(*)(void *)` (a real, common
                        // relaxed-C89-era style this host's GCC 16 now hard-errors on) or assign a
                        // same-shaped mismatched handler into a `struct sigaction`. Demoted back to
                        // a warning, same reasoning as the pair above -- musl's own real prototype
                        // still governs the actual call ABI-compatibly on this target.
                        .arg("-Wno-incompatible-pointer-types")
                        .arg("-Wno-int-conversion")
                        .arg("-include")
                        .arg("stdio.h")
                        .arg("-include")
                        .arg("stdarg.h")
                        .arg("-include")
                        .arg("stdlib.h")
                        .arg("-include")
                        .arg("string.h")
                        .arg("-include")
                        .arg("unistd.h")
                        .arg("-include")
                        .arg("fcntl.h")
                        .arg("-include")
                        .arg("sys/stat.h")
                        .arg("-include")
                        .arg("sys/types.h")
                        .arg("-o")
                        .arg(&out)
                        .arg(&source);
                    let ok = cmd.status().is_ok_and(|s| s.success());
                    if ok {
                        built.lock().unwrap().push((rel.clone(), out));
                    } else {
                        skipped.lock().unwrap().push(rel.clone());
                    }
                }
            });
        }
    });

    let mut built = built.into_inner().unwrap();
    built.sort_by(|a, b| a.0.cmp(&b.0));
    let mut skipped = skipped.into_inner().unwrap();
    skipped.sort();
    println!(
        "cargo:warning=posix pilot: built {} of {} discovered files ({} skipped -- see target/generated/posix_test_manifest_skipped.txt)",
        built.len(),
        all_files.len(),
        skipped.len()
    );
    let skipped_path = out_dir.join("posix_test_manifest_skipped.txt");
    std::fs::write(&skipped_path, skipped.join("\n"))
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", skipped_path.display()));

    let mut src = String::new();
    src.push_str("pub static POSIX_TEST_FILES: &[(&str, &[u8])] = &[\n");
    let mut manifest_txt = String::new();
    for (rel, out) in &built {
        src.push_str(&format!(
            "    (\"bin/{rel}\", include_bytes!({:?})),\n",
            out.display()
        ));
        manifest_txt.push_str(rel);
        manifest_txt.push('\n');
    }

    let t0_c = posixtestsuite_dir.join("t0.c");
    println!("cargo:rerun-if-changed={}", t0_c.display());
    let t0_out = bin_dir.join("t0");
    let status = Command::new(&musl_gcc)
        .arg("-static-pie")
        // A real bug in the vendored suite's own t0.c: calls `strcmp` without `#include
        // <string.h>` -- TCC let this slide (an implicit declaration is only a warning there);
        // this host's real GCC treats it as a hard error by default. `-include string.h` forces
        // the real declaration in without patching the vendored source itself.
        .arg("-include")
        .arg("string.h")
        .arg("-o")
        .arg(&t0_out)
        .arg(&t0_c)
        .status()
        .unwrap_or_else(|e| panic!("failed to run musl-gcc for posix pilot's t0: {e}"));
    if !status.success() {
        panic!("building posix pilot's t0 failed: {status}");
    }
    src.push_str(&format!(
        "    (\"t0\", include_bytes!({:?})),\n",
        t0_out.display()
    ));

    let manifest_txt_path = out_dir.join("posix_test_manifest.txt");
    std::fs::write(&manifest_txt_path, &manifest_txt)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", manifest_txt_path.display()));
    src.push_str(&format!(
        "    (\"manifest.txt\", include_bytes!({:?})),\n",
        manifest_txt_path.display()
    ));
    src.push_str("];\n");

    // `sigaltstack/9-1.c`'s own real assertion needs a genuine second process it `execl()`s into
    // to check that no alt stack survives `exec` -- the suite's own test tree ships this as a
    // separate "-buildonly.c" companion file (excluded from `discover_posix_test_files` itself, like
    // every other "-buildonly.c" file, since it's not runnable as its own standalone assertion --
    // see this function's own doc comment above), built and referenced only by `9-1.c` via a
    // literal relative path copied verbatim from the upstream suite's own build-tree convention:
    // `conformance/interfaces/sigaltstack/9-buildonly.test`, resolved against the cwd the pilot
    // script runs from (`/usr/tests/posix`) -- so it has to be seeded at that *exact* path, not
    // under `bin/` like every other pilot binary. Kept in a second, separate generated array
    // (`POSIX_TEST_EXTRA_FILES`), which `sys/modules/oxfs` seeds next to `POSIX_TEST_FILES`.
    let sigaltstack_9_buildonly_c = interfaces_dir.join("sigaltstack/9-buildonly.c");
    println!(
        "cargo:rerun-if-changed={}",
        sigaltstack_9_buildonly_c.display()
    );
    let sigaltstack_9_buildonly_out = bin_dir.join("sigaltstack_9-buildonly.test");
    let status = Command::new(&musl_gcc)
        .arg("-static-pie")
        .arg("-I")
        .arg(&include_dir)
        .arg("-o")
        .arg(&sigaltstack_9_buildonly_out)
        .arg(&sigaltstack_9_buildonly_c)
        .status()
        .unwrap_or_else(|e| panic!("failed to run musl-gcc for sigaltstack/9-buildonly.c: {e}"));
    if !status.success() {
        panic!("building sigaltstack/9-buildonly.c failed: {status}");
    }
    // `mlockall/3-7.c`'s own real assertion `open()`s its *own source file* by the identical
    // upstream-relative-path convention as `sigaltstack/9-1.c` just above (the suite's own build
    // tree assumes the whole `conformance/` source tree is present alongside the compiled
    // binaries) -- resolved against the same cwd (`/usr/tests/posix`) the pilot script runs from, so
    // it needs the literal source text (not a compiled binary -- the test only ever reads it as
    // opaque bytes to mmap, never executes it) seeded at that exact path. No other file in the
    // whole corpus does this (`grep -rl 'open("conformance/interfaces'` confirms it), so one more
    // `POSIX_TEST_EXTRA_FILES` entry is simpler than generalizing this into its own mechanism.
    let mlockall_3_7_c = interfaces_dir.join("mlockall/3-7.c");
    println!("cargo:rerun-if-changed={}", mlockall_3_7_c.display());
    src.push_str(&format!(
        "pub static POSIX_TEST_EXTRA_FILES: &[(&str, &[u8])] = &[\n    (\"conformance/interfaces/sigaltstack/9-buildonly.test\", include_bytes!({:?})),\n    (\"conformance/interfaces/mlockall/3-7.c\", include_bytes!({:?})),\n];\n",
        sigaltstack_9_buildonly_out.display(),
        mlockall_3_7_c.display()
    ));

    std::fs::write(&out_path, src)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", out_path.display()));
    out_path
}

/// Cross-builds the regression-test crate at `regress/<crate_name>/` and exposes its resulting
/// ELF's path via `cargo:rustc-env=<env_var>=<path>`, and returns that same path so callers that
/// need the raw bytes on the host side (`main`, for embedding `ring3-smoke` into the FAT32 image)
/// don't have to re-derive it. Thin wrapper around `build_crate_at` below -- every call site here
/// wants the same `regress/` parent; `build_crate_at` exists directly for the rare crate (real
/// BSD-shaped utilities like `sbin/lsoxmod`, eventually `usr.bin/make`) that doesn't.
fn build_userland_crate(crate_name: &str, env_var: &str) -> PathBuf {
    build_crate_at(&format!("regress/{crate_name}"), env_var)
}

/// Cross-builds the crate at the repo-root-relative `relative_dir` and exposes its resulting ELF's
/// path via `cargo:rustc-env=<env_var>=<path>` -- see `build_userland_crate`'s own doc comment for
/// why this exists as a separate, explicit-path function rather than folding a parent-directory
/// parameter into every one of that function's ~49 call sites.
fn build_crate_at(relative_dir: &str, env_var: &str) -> PathBuf {
    build_crate_at_with_rustflags(relative_dir, env_var, "")
}

/// `build_crate_at`, plus caller-chosen extra `RUSTFLAGS` -- see `build_pie_crate_at`'s own doc
/// comment for the one real caller today (`-C panic=immediate-abort`/`-Z location-detail=none`,
/// needed to reach genuinely zero relocations under real PIE codegen).
fn build_crate_at_with_rustflags(relative_dir: &str, env_var: &str, extra_rustflags: &str) -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let userland_dir = Path::new(manifest_dir).join(relative_dir);
    let crate_name = Path::new(relative_dir)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_else(|| panic!("build_crate_at: {relative_dir:?} has no final path component"));
    let target_dir = Path::new(manifest_dir).join("target/userland");

    // The whole crate directory (cargo scans it recursively): `src/`, `Cargo.toml`, and a
    // `linker.ld`/`build.rs` if it has them. Naming those two individually made every build rerun
    // this script and recompile the kernel: PIE crates have no `linker.ld`, several regress crates
    // no `build.rs`, and cargo treats a missing watched path as changed.
    println!("cargo:rerun-if-changed={}", userland_dir.display());

    let cargo = cargo_bin();
    let status = Command::new(&cargo)
        .current_dir(manifest_dir)
        .args([
            "build",
            "--manifest-path",
            userland_dir.join("Cargo.toml").to_str().unwrap(),
            "--release",
            "--target-dir",
            target_dir.to_str().unwrap(),
        ])
        // Building a userland crate is itself a `cargo build` invocation; without clearing these,
        // it inherits the outer build's CARGO_* env vars (wrong package name/manifest dir/etc.)
        // from when *this* build script was invoked.
        .env_remove("CARGO_MANIFEST_DIR")
        .env_remove("CARGO_PKG_NAME")
        // Cargo's own rustflags-source priority is `CARGO_ENCODED_RUSTFLAGS` env var > `RUSTFLAGS`
        // env var > `.cargo/config.toml`'s `[target.*] rustflags` -- and, found live via a real
        // regression this exact gap caused, **cargo sets `CARGO_ENCODED_RUSTFLAGS` in a build
        // script's own process environment** whenever the outer build resolved rustflags via
        // config (this crate's own `[target.x86_64-oxidebsd] rustflags`), which then gets
        // silently *inherited* by any `Command` this build script spawns unless explicitly
        // cleared -- a plain `.env("RUSTFLAGS", ...)` override below is not enough by itself,
        // since the still-present, higher-priority encoded var wins regardless. Without clearing
        // it here, the kernel's own `-C link-arg=-Tx86_64-oxidebsd.ld` (`ENTRY(kmain)`) leaked into
        // this nested build, fighting each crate's own `ENTRY(_start)` linker script (set via its
        // own `build.rs`'s `cargo:rustc-link-arg=-T...`) and silently producing a broken ELF with
        // no entry point/program headers.
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        // No userland crate needs the kernel's `chacha20_backend` cfg, so blanking `RUSTFLAGS`
        // entirely (matching `build_module_crate`'s own precedent) is correct, not just a
        // workaround -- `extra_rustflags` is the one deliberate exception, threaded through by
        // `build_pie_crate_at`.
        .env("RUSTFLAGS", extra_rustflags)
        .status()
        .unwrap_or_else(|e| panic!("failed to run cargo for {crate_name}: {e}"));

    if !status.success() {
        panic!("building the {crate_name} userland binary failed: {status}");
    }

    let elf_path: PathBuf = target_dir.join("x86_64-oxidebsd/release").join(crate_name);
    assert!(
        elf_path.exists(),
        "{crate_name} build reported success but {} doesn't exist",
        elf_path.display()
    );
    println!("cargo:rustc-env={env_var}={}", elf_path.display());
    elf_path
}

/// `build_crate_at`, plus a real build-time gate for the PIE/ASLR loading model (see
/// `sys/process/aslr.rs`'s own doc comment): a no-`PT_INTERP` PIE main binary is loaded by a
/// plain bias-and-map (no in-kernel relocation processor), which is only correct if the binary
/// genuinely carries zero relocations -- a disciplined "never store an address as data" coding
/// style, verified here rather than trusted. The crate's own `build.rs` is what actually produces
/// a real `ET_DYN` (via `-pie`/`--no-dynamic-linker` link args, no `-T<linker.ld>` -- letting
/// `rust-lld`'s own default script run is *required*, not just simpler: it's what places the ELF
/// header/program-header table inside the first `PT_LOAD` segment, which a custom minimal
/// `regress/*`-style script deliberately does not do, per `elf.rs`'s own `phdr_vaddr()` doc
/// comment -- without it, a real dynamic-linker/PIE-model consumer's `AT_PHDR` would point at
/// unmapped memory).
///
/// **A real, confirmed-live gap found migrating `sbin/lsoxmod`**: completely ordinary,
/// disciplined Rust code (no explicit `static X: &[u8] = ...`, no pointer tables) still produced
/// real `R_X86_64_RELATIVE` relocations under genuine PIE codegen -- Rust's own `#[track_caller]`
/// bounds-check machinery embeds a `core::panic::Location` (a `&str` file-path pointer + line/col)
/// at every slice/array indexing site that isn't provably in-bounds, and a fixed-address `ET_EXEC`
/// link had silently hidden this (a link-time-fixed address needs no relocation at all, PIE or
/// not) -- confirmed by the exact same source producing zero relocations as `ET_EXEC` and four as
/// `ET_DYN`. `-Z location-detail=none` alone still left one relocation (a cross-object reference
/// to `core`'s own internal `"<redacted>"` fallback string); `-C panic=immediate-abort` (a real,
/// distinct panic strategy from this target's own `panic-strategy: "abort"`) closes the gap
/// completely, since it compiles every panic site to a bare trap instruction with no location
/// data, no formatting machinery, and no `#[panic_handler]` call at all -- confirmed empirically
/// (`readelf -r`: zero relocations) before wiring in here, not assumed from the flag's own name.
fn build_pie_crate_at(relative_dir: &str, env_var: &str) -> PathBuf {
    let elf_path = build_crate_at_with_rustflags(
        relative_dir,
        env_var,
        "-Z unstable-options -C panic=immediate-abort -Z location-detail=none",
    );
    assert_zero_relocations(relative_dir, &elf_path);
    elf_path
}

/// Panics the build if `elf_path` carries any real ELF relocation -- see `build_pie_crate_at`'s
/// own doc comment for why this is load-bearing, not a style nit. A `.dynamic` section itself
/// (real `-pie` output always has one, describing zero relocations) is harmless and expected --
/// only warned about, not failed on, since nothing on this kernel's no-`PT_INTERP` PIE path ever
/// reads `DT_*` entries (only a real `PT_INTERP` interpreter's own userspace `ld.so` does that,
/// out of scope here).
fn assert_zero_relocations(crate_name: &str, elf_path: &Path) {
    let out = Command::new("readelf")
        .args(["-r", "-d"])
        .arg(elf_path)
        .output()
        .unwrap_or_else(|e| panic!("readelf failed for {crate_name}: {e}"));
    let text = String::from_utf8_lossy(&out.stdout);
    if !text.contains("There are no relocations in this file") {
        panic!(
            "PIE zero-relocation gate FAILED for {crate_name} ({}).\n\
             This binary is loaded via a plain bias-and-map with no in-kernel relocation \
             processor -- a real R_X86_64_RELATIVE entry here would silently produce a \
             wrong-at-runtime binary once loaded at a randomized ASLR bias.\n\
             This almost always means a static/global item now stores another item's address as \
             data (a global array of &str/fn-pointers, a vtable, `dyn Trait`, ...) -- restructure \
             to compute that address at its use site (a RIP-relative `lea`) instead.\n\n{text}",
            elf_path.display()
        );
    }
    if !text.contains("There is no dynamic section in this file") {
        println!(
            "cargo:warning={crate_name}: PIE binary carries a non-empty .dynamic section (zero relocations already confirmed above)"
        );
    }
}

/// Cross-builds the Multiboot2 boot-path smoke test (`regress/multiboot2-boot-smoke/`, wrapping
/// `tests/multiboot2_boot_smoke.rs`) into a final linked ELF, using the dedicated
/// `x86_64-oxidebsd-multiboot2.ld` linker script instead of the kernel's own `x86_64-oxidebsd.ld`.
/// Modeled directly on `build_userland_crate` above -- see CLAUDE.md's Multiboot2 section for why
/// no other mechanism (`.cargo/config.toml`'s shared rustflags, `rustc-link-arg-bin`/`-tests`) can
/// give one binary its own linker script under this workspace's otherwise-shared target.
fn build_multiboot2_boot_smoke_crate() -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let smoke_dir = Path::new(manifest_dir).join("regress/multiboot2-boot-smoke");
    let target_dir = Path::new(manifest_dir).join("target/multiboot2-boot-smoke");

    println!(
        "cargo:rerun-if-changed={}",
        Path::new(manifest_dir)
            .join("tests/multiboot2_boot_smoke.rs")
            .display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        smoke_dir.join("Cargo.toml").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        smoke_dir.join("build.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        Path::new(manifest_dir)
            .join("x86_64-oxidebsd-multiboot2.ld")
            .display()
    );

    let cargo = cargo_bin();
    let status = Command::new(&cargo)
        .current_dir(manifest_dir)
        .args([
            "build",
            "--manifest-path",
            smoke_dir.join("Cargo.toml").to_str().unwrap(),
            "--release",
            "--target-dir",
            target_dir.to_str().unwrap(),
        ])
        // Same rationale as build_userland_crate below: without clearing these, this nested build
        // inherits the outer build script's own CARGO_* env vars and (more importantly) the
        // higher-priority CARGO_ENCODED_RUSTFLAGS cargo stashes from the outer build's own
        // config-resolved rustflags, which would otherwise leak the kernel's `-Tx86_64-oxidebsd.ld`
        // in ahead of this crate's own build.rs-supplied `-T`.
        .env_remove("CARGO_MANIFEST_DIR")
        .env_remove("CARGO_PKG_NAME")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        // Unlike a plain userland crate (which blanks RUSTFLAGS entirely), this crate links the
        // real `oxidebsd` lib, which pulls in `chacha20` and `sha2` -- needs the same soft-backend cfgs
        // `.cargo/config.toml`'s shared rustflags give the kernel/tests build (see that file's own
        // comment for why `chacha20`/SSE-disabled targets need it).
        .env("RUSTFLAGS", "--cfg chacha20_backend=\"soft\" --cfg sha2_backend=\"soft\"")
        // Reentrancy guard -- see this function's own call site in `main()` for why this can't be
        // `CARGO_PRIMARY_PACKAGE`. Plain env inheritance carries this into the nested build's own
        // `oxidebsd` build-script invocation, which checks for it and skips recursing.
        .env("OXIDEBSD_BUILDING_MULTIBOOT2_SMOKE", "1")
        .status()
        .unwrap_or_else(|e| panic!("failed to run cargo for multiboot2-boot-smoke: {e}"));

    if !status.success() {
        panic!("building the multiboot2-boot-smoke binary failed: {status}");
    }

    let elf_path: PathBuf = target_dir
        .join("x86_64-oxidebsd/release")
        .join("multiboot2-boot-smoke");
    assert!(
        elf_path.exists(),
        "multiboot2-boot-smoke build reported success but {} doesn't exist",
        elf_path.display()
    );

    let dest = Path::new(manifest_dir).join("target/multiboot2-boot-smoke.elf");
    std::fs::copy(&elf_path, &dest).unwrap_or_else(|e| {
        panic!(
            "failed to copy multiboot2-boot-smoke ELF to {}: {e}",
            dest.display()
        )
    });
    dest
}

/// Cross-builds the kernel module crate at `sys/modules/<crate_name>/` into a single relocatable
/// (`ET_REL`) object file, ready for `sys/module.rs` to load and relocate at boot, and exposes it
/// via `cargo:rustc-env=<name_var>_MOD_PATH=<path>` (`name_var` is `env_var` upper-cased). See
/// `CLAUDE.md`'s module-loading section for the full rationale; in short:
///
/// - Module crates are plain `#![no_std]` `lib` crates -- no `_start`, no linker script, no final
///   link. `cargo rustc -- --emit=obj -C codegen-units=1` produces exactly one `ET_REL` object,
///   skipping the link step entirely.
/// - `-C relocation-model=static` (scoped to this nested build only, via `RUSTFLAGS`) keeps every
///   relocation a simple absolute/PC-relative form -- no GOT -- in exchange for requiring the
///   module's eventual mapped address to stay within the low 2 GiB (see `sys/module.rs`'s
///   `MODULE_VA_BASE`).
/// - The module's own object alone has an open-ended, code-content-dependent set of undefined
///   symbols (anything from `memcpy` to `core::fmt::write` to panic machinery, depending on what
///   the module's code happens to do) -- not something a hand-curated kernel API table can
///   practically enumerate in advance. A build-time partial relink (`rust-lld -r`, not a final
///   link) against the exact `core`/`alloc`/`compiler_builtins` rlibs this same build produced
///   closes over all of that, leaving only the module's genuine calls into the kernel API plus
///   one fixed, compiler-synthesized panic-entry symbol (discovered below, not hardcoded, since
///   its exact mangled name is toolchain-dependent) unresolved.
///
/// `extra_env` is passed straight through to the nested `cargo rustc` invocation -- used by the
/// `oxfs` module to receive each seeded ELF's own build path (`OXFS_<NAME>_ELF_PATH`) for its own
/// `include_bytes!(env!(...))` calls, since modules have no `build.rs` of their own (there's no
/// linker script to pass, they're never linked at all).
fn build_module_crate(crate_name: &str, env_var: &str, extra_env: &[(&str, &str)]) {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let module_dir = Path::new(manifest_dir).join("sys/modules").join(crate_name);
    let target_dir = Path::new(manifest_dir).join("target/modules");

    println!(
        "cargo:rerun-if-changed={}",
        module_dir.join("src").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        module_dir.join("Cargo.toml").display()
    );

    let cargo = cargo_bin();
    let mut command = Command::new(&cargo);
    command
        .current_dir(manifest_dir)
        .args([
            "rustc",
            "--manifest-path",
            module_dir.join("Cargo.toml").to_str().unwrap(),
            "--release",
            "--lib",
            "--target-dir",
            target_dir.to_str().unwrap(),
            // Structured output, parsed below to find the real `--emit=obj` artifact path
            // directly rather than guessing a filename convention (`{crate}-<hash>.o`) that isn't
            // part of any stability guarantee -- found live on a newer nightly (rustc
            // 1.99.0-nightly) where that guessed pattern no longer matched anything cargo actually
            // wrote, even though the build itself succeeded. `-render-diagnostics` keeps warning/
            // error text human-readable inside the JSON stream (in each message's own `rendered`
            // field) rather than needing a second pass to reformat raw diagnostic spans.
            "--message-format=json-render-diagnostics",
            "--",
            "--emit=obj",
            "-C",
            "codegen-units=1",
        ])
        .env_remove("CARGO_MANIFEST_DIR")
        .env_remove("CARGO_PKG_NAME")
        // See `build_userland_crate`'s own doc comment for why this is required, not just
        // defensive: cargo silently inherits `CARGO_ENCODED_RUSTFLAGS` (higher-priority than the
        // plain `RUSTFLAGS` env var set just below) from this build script's own process
        // environment into any `Command` it spawns, which would otherwise let the kernel's own
        // `[target.x86_64-oxidebsd] rustflags` silently override the `relocation-model=static`
        // this nested build genuinely needs.
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        // See the doc comment above: eliminates GOT-indirected relocations everywhere, including
        // inside the precompiled core/alloc this nested `-Z build-std` invocation produces (which
        // doesn't inherit the trailing `--emit=obj`-style flags, only RUSTFLAGS).
        //
        // `-C code-model=kernel`: found live, the *first* time `CARGO_ENCODED_RUSTFLAGS` above was
        // actually cleared and `relocation-model=static` genuinely took effect for a module build
        // (previously silently never applied -- see the doc comment above). LLVM's *default* code
        // model under `relocation-model=static` (`small`) assumes absolute references fit the
        // unsigned low 4 GiB and emits `R_X86_64_32` for them (e.g. a function pointer taken as an
        // integer, as `module_init` does registering each syscall handler) -- correct for the old
        // `MODULE_VA_BASE=0x10000000`, but `RelocationOverflow` for the current one
        // (`0xffffffff90000000`, moved into the kernel's own top-2GiB region specifically so
        // `R_X86_64_PC32`/`PLT32` calls into real kernel functions resolve -- see `sys/module.rs`'s
        // own `MODULE_VA_BASE` doc comment). `code-model=kernel` is x86_64 LLVM's dedicated model
        // for exactly this placement: it emits sign-extending `R_X86_64_32S` instead, correctly
        // representable for any address in the top 2 GiB (`0xffffffff80000000`-
        // `0xffffffffffffffff`), which `MODULE_VA_BASE`/`MODULE_REGION_CEILING` both fall inside.
        .env(
            "RUSTFLAGS",
            "-C relocation-model=static -C code-model=kernel",
        );
    for (key, value) in extra_env {
        command.env(key, value);
    }
    let output = command
        .output()
        .unwrap_or_else(|e| panic!("failed to run cargo rustc for module {crate_name}: {e}"));
    let stdout = String::from_utf8_lossy(&output.stdout);

    if !output.status.success() {
        panic!(
            "building the {crate_name} module's object file failed: {}\n--- stdout ---\n{stdout}\n--- stderr ---\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let sysroot = rustc_output(manifest_dir, &["--print", "sysroot"]);
    let host = host_triple(manifest_dir);
    let llvm_bin = Path::new(&sysroot)
        .join("lib/rustlib")
        .join(&host)
        .join("bin");

    let deps_dir = target_dir.join("x86_64-oxidebsd/release/deps");
    // The newest `<crate>-*.o` anywhere cargo may have written it: `build/<crate>/<hash>/out/`
    // (nightly-2026-09 and later) or `deps/` (before). Newest wins because `deps/` can keep a
    // stale object with the *same* filename from an older toolchain -- cargo copies the rlib
    // into `deps/` but not the `--emit=obj` object. Found live: oxfs got linked from a previous
    // nightly's object, whose `core` symbols no longer resolved, and the kernel panicked
    // loading it.
    let crate_build_dir = target_dir.join("x86_64-oxidebsd/release/build").join(crate_name);
    let prefix = format!("{crate_name}-");
    let mut candidates: Vec<PathBuf> = std::fs::read_dir(&crate_build_dir)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| newest_matching(&entry.path().join("out"), &prefix, ".o"))
        .collect();
    candidates.extend(find_artifact_file(&stdout, crate_name, ".o"));
    candidates.extend(newest_matching(&deps_dir, &prefix, ".o"));
    let module_obj = candidates
        .into_iter()
        .max_by_key(|path| std::fs::metadata(path).and_then(|m| m.modified()).ok())
        .unwrap_or_else(|| {
            // Last resort -- confirmed live on rustc 1.99.0-nightly: cargo's own JSON build
            // output can report a crate's `compiler-artifact` message with only its `.rlib`/
            // `.rmeta` in `filenames`, no `.o` at all, even though `--emit=obj` was passed and the
            // build genuinely succeeded -- `--emit=obj` silently dropped, not just renamed. Pull
            // the real compiled object straight out of the `.rlib` cargo always produces instead
            // of depending on that flag working at all (see `extract_object_from_rlib`'s own doc
            // comment).
            let rlib = find_artifact_file(&stdout, crate_name, ".rlib")
                .or_else(|| newest_matching(&deps_dir, &format!("lib{crate_name}-"), ".rlib"))
                .unwrap_or_else(|| {
                    panic!(
                        "{crate_name}: no object file *or* rlib found anywhere -- cargo's own \
                         JSON build output:\n{stdout}"
                    )
                });
            let extract_dir = target_dir.join(format!("{crate_name}-rlib-extract"));
            extract_object_from_rlib(&llvm_bin, &rlib, &extract_dir, crate_name)
        });

    let merged_obj = target_dir.join(format!("{crate_name}-merged.o"));
    partial_link(
        crate_name,
        &stdout,
        &llvm_bin,
        &deps_dir,
        &module_obj,
        &merged_obj,
    );

    let panic_symbol = discover_panic_symbol(&llvm_bin, &merged_obj);

    println!(
        "cargo:rustc-env={env_var}_MOD_PATH={}",
        merged_obj.display()
    );
    println!(
        "cargo:rustc-env={env_var}_MOD_PANIC_SYMBOL={}",
        panic_symbol.as_deref().unwrap_or("")
    );
}

/// Scans `cargo rustc --message-format=json-render-diagnostics`'s own stdout (plain ndjson, one
/// JSON object per line, no pretty-printing) for the `compiler-artifact` message naming
/// `crate_name`'s own build, and returns whichever path in its real `filenames` array ends in
/// `suffix` (`".o"` or `".rlib"`) -- the artifact's actual, cargo-reported location, not a guessed
/// `{crate}-<hash>.<ext>` filename pattern (see `build_module_crate`'s own doc comment on why
/// guessing broke on a newer nightly: that naming convention was never a stability guarantee to
/// begin with). Returns `None` both when the message itself is missing and when the message
/// exists but no filename with that suffix is in it -- confirmed live (rustc 1.99.0-nightly) that
/// the latter genuinely happens for `.o`: cargo's own `compiler-artifact` message for a `--lib`
/// build can list only `.rlib`/`.rmeta`, silently dropping `--emit=obj` from the emitted set.
///
/// Hand-rolled substring scanning, not a `serde_json` build-dependency: cargo's message-format
/// output is simple single-line JSON with no nested arrays inside `filenames`, and this project's
/// own paths never contain characters needing JSON escaping (no quotes/backslashes) -- a real
/// parser would be more correct in the abstract but pure ceremony for this one shape of input.
fn find_artifact_file(cargo_json_stdout: &str, crate_name: &str, suffix: &str) -> Option<PathBuf> {
    let name_needle = format!("\"name\":\"{crate_name}\"");
    for line in cargo_json_stdout.lines() {
        if !line.contains("\"reason\":\"compiler-artifact\"") || !line.contains(&name_needle) {
            continue;
        }
        let Some(list_start) = line.find("\"filenames\":[") else {
            continue;
        };
        let list_start = list_start + "\"filenames\":[".len();
        let Some(list_len) = line[list_start..].find(']') else {
            continue;
        };
        for raw in line[list_start..list_start + list_len].split(',') {
            let path = raw.trim().trim_matches('"');
            if path.ends_with(suffix) {
                return Some(PathBuf::from(path));
            }
        }
    }
    None
}

/// The rlibs of the repository's own `lib/` crates a module depends on (`oxfs` on `lib/liboxfs`),
/// from cargo's JSON build output: `--emit=obj` emits only the module crate's own code, so the
/// partial link has to pull theirs in, as it does `core`'s.
fn module_lib_rlibs(cargo_json_stdout: &str) -> Vec<PathBuf> {
    let lib_dir = format!("\"manifest_path\":\"{}/lib/", env!("CARGO_MANIFEST_DIR"));
    let mut rlibs = Vec::new();
    for line in cargo_json_stdout.lines() {
        if !line.contains("\"reason\":\"compiler-artifact\"") || !line.contains(&lib_dir) {
            continue;
        }
        let Some(list_start) = line.find("\"filenames\":[") else {
            continue;
        };
        let list_start = list_start + "\"filenames\":[".len();
        let Some(list_len) = line[list_start..].find(']') else {
            continue;
        };
        for raw in line[list_start..list_start + list_len].split(',') {
            let path = raw.trim().trim_matches('"');
            if path.ends_with(".rlib") {
                rlibs.push(PathBuf::from(path));
            }
        }
    }
    rlibs
}

/// Last-resort fallback for getting a module's compiled object code when cargo's own `--emit=obj`
/// passthrough produces nothing usable (see `find_artifact_file`'s own doc comment for when this
/// happens). An `.rlib` is itself just an `ar` archive whose members are the crate's real compiled
/// object code (one member per codegen unit) plus a `lib.rmeta` metadata member -- `llvm-ar x`
/// extracts them directly, sidestepping `--emit` entirely rather than depending on cargo choosing
/// to honor it. `-C codegen-units=1` (already passed at every module's own build_module_crate call
/// site) should mean exactly one extracted member ends in `.o`; this panics loudly rather than
/// guessing if that invariant doesn't hold, since silently picking one of several codegen units
/// would link a module missing most of its own code.
fn extract_object_from_rlib(
    llvm_bin: &Path,
    rlib: &Path,
    extract_dir: &Path,
    crate_name: &str,
) -> PathBuf {
    std::fs::create_dir_all(extract_dir)
        .unwrap_or_else(|e| panic!("failed to create {}: {e}", extract_dir.display()));

    let llvm_ar = llvm_bin.join("llvm-ar");
    let status = Command::new(&llvm_ar)
        .arg("x")
        .arg(rlib)
        .current_dir(extract_dir)
        .status()
        .unwrap_or_else(|e| panic!("failed to run llvm-ar on {}: {e}", rlib.display()));
    if !status.success() {
        panic!("llvm-ar failed to extract {}: {status}", rlib.display());
    }

    let objects: Vec<PathBuf> = std::fs::read_dir(extract_dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", extract_dir.display()))
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "o"))
        .collect();

    match objects.as_slice() {
        [only] => only.clone(),
        [] => panic!(
            "{crate_name}: extracted {} but it contains no .o member -- is it actually an rlib?",
            rlib.display()
        ),
        many => panic!(
            "{crate_name}: rlib {} contained {} object members ({many:?}), expected exactly one \
             -- codegen-units=1 may not have taken effect for this build",
            rlib.display(),
            many.len()
        ),
    }
}

/// Merges `module_obj` with the exact `core`/`alloc`/`compiler_builtins` rlibs found in
/// `deps_dir` via a relocatable ("partial") link -- `-r`, not a final link -- so that any symbol
/// the module's code references from those crates resolves at build time. Archive members are
/// pulled in only if actually referenced (ordinary linker semantics), wrapped in
/// `--start-group`/`--end-group` since `core`/`alloc`/`compiler_builtins` reference each other
/// and a single pass wouldn't otherwise guarantee a resolving order.
///
/// `--gc-sections -u module_init`: archive-member selection is coarse (a whole `.o` file, which
/// for `-Z build-std`'s own precompiled `core`/`alloc` can bundle many unrelated functions
/// together), so referencing just one symbol from a bundled member can otherwise pull in
/// everything else defined alongside it. This was discovered as a real, non-optional requirement
/// (not the "nice to have, defer it" size optimization an earlier draft of this design assumed
/// it'd be) when `fat32`'s (a module long since removed) very first boot attempt exhausted the kernel's small heap:
/// referencing `core::panicking::panic_bounds_check` (reachable from any ordinary slice
/// indexing) alone pulled in most of `core::fmt`'s numeric/Unicode tables, ballooning that one
/// module to 3+ MB across ~2900 sections. `-u module_init` marks every module's sole real entry
/// point as a GC root (`-r` produces no executable with an implicit entry point of its own, so
/// nothing is reachable by default) -- `--gc-sections` then prunes every section not transitively
/// reachable from it, which brought that same object down to ~60 sections.
fn partial_link(
    crate_name: &str,
    cargo_json_stdout: &str,
    llvm_bin: &Path,
    deps_dir: &Path,
    module_obj: &Path,
    merged_obj: &Path,
) {
    let lld = llvm_bin.join("rust-lld");
    assert!(
        lld.exists(),
        "rust-lld not found at {} -- is the llvm-tools-preview rustup component installed? \
         (see rust-toolchain.toml)",
        lld.display()
    );

    // Prefer cargo's own JSON build output over guessing `deps_dir`'s layout -- confirmed live
    // (rustc 1.99.0-nightly) that `-Z build-std`'s sysroot crates (`core`/`alloc`/
    // `compiler_builtins`) don't land in `deps/` at all on this toolchain, but under their own
    // `build/<crate>/<hash>/out/` directory instead (same class of drift as
    // `find_artifact_file`'s own doc comment documents for `--emit=obj`). Falls back to the old
    // `deps_dir` glob for whatever toolchain still uses that layout.
    let find_rlib = |name: &str| {
        find_artifact_file(cargo_json_stdout, name, ".rlib")
            .or_else(|| newest_matching(deps_dir, &format!("lib{name}-"), ".rlib"))
            .unwrap_or_else(|| {
                panic!(
                    "{crate_name}: no {name} rlib found via cargo's own JSON build output, nor \
                     in {} -- is `-Z build-std` producing one?",
                    deps_dir.display()
                )
            })
    };
    let core_rlib = find_rlib("core");
    let alloc_rlib = find_rlib("alloc");
    let compiler_builtins_rlib = find_rlib("compiler_builtins");
    let lib_rlibs = module_lib_rlibs(cargo_json_stdout);

    let status = Command::new(&lld)
        .args([
            "-flavor",
            "gnu",
            "-r",
            "--gc-sections",
            "-u",
            "module_init",
            "-o",
            merged_obj.to_str().unwrap(),
            module_obj.to_str().unwrap(),
            "--start-group",
        ])
        .args([&core_rlib, &alloc_rlib, &compiler_builtins_rlib])
        .args(&lib_rlibs)
        .arg("--end-group")
        .status()
        .unwrap_or_else(|e| panic!("failed to run rust-lld for module {crate_name}: {e}"));

    if !status.success() {
        panic!("partial link for module {crate_name} failed: {status}");
    }

    // Anything from `core`/`alloc` still undefined after linking against them means the module
    // object and the rlibs came from different toolchains. Caught here rather than as the kernel's
    // `UnresolvedSymbol` panic at boot, where it first surfaced.
    let nm = llvm_bin.join("llvm-nm");
    let output = Command::new(&nm)
        .args(["--undefined-only", "--format=just-symbols"])
        .arg(merged_obj)
        .output()
        .unwrap_or_else(|e| panic!("failed to run llvm-nm on {}: {e}", merged_obj.display()));
    let stale: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|s| (s.contains("4core") || s.contains("5alloc")) && !s.contains("rust_begin_unwind"))
        .map(str::to_string)
        .collect();
    assert!(
        stale.is_empty(),
        "module {crate_name}: {} (a stale object from another toolchain?) left core/alloc \
         symbols undefined: {stale:?}",
        module_obj.display()
    );
}

/// Scans `object`'s undefined symbols for the compiler-synthesized panic entry point
/// (`core::panicking`'s internal `rust_begin_unwind` declaration, called by every panicking-path
/// function `core`/`alloc` contain). Its exact mangled name embeds a crate-metadata hash that's
/// toolchain-dependent and not worth hardcoding -- `rust_begin_unwind` still appears as a literal
/// substring of the mangled name (Rust's v0 mangling spells out path components as length-prefixed
/// text), so a substring search is enough to find it reliably. Returns `None` if the module's code
/// never actually references it (e.g. no panicking-capable operations survived optimization) --
/// that's fine, `sys/module.rs`'s resolver only needs entries for symbols a module actually uses.
fn discover_panic_symbol(llvm_bin: &Path, object: &Path) -> Option<String> {
    let nm = llvm_bin.join("llvm-nm");
    let output = Command::new(&nm)
        .args(["--undefined-only", "--format=just-symbols"])
        .arg(object)
        .output()
        .unwrap_or_else(|e| panic!("failed to run llvm-nm on {}: {e}", object.display()));
    assert!(
        output.status.success(),
        "llvm-nm failed for {}",
        object.display()
    );
    String::from_utf8(output.stdout)
        .expect("llvm-nm output wasn't valid UTF-8")
        .lines()
        .find(|line| line.contains("rust_begin_unwind"))
        .map(|s| s.trim().to_string())
}

/// Finds the file matching `<prefix>*<suffix>` most recently modified in `dir` -- filenames under
/// `deps/` carry a non-deterministic metadata hash, so an exact name can't be predicted, and
/// picking the newest (rather than asserting exactly one) tolerates stale artifacts left behind by
/// a prior build with different flags reusing the same target-dir.
fn newest_matching(dir: &Path, prefix: &str, suffix: &str) -> Option<PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with(prefix) && name.ends_with(suffix)
        })
        .max_by_key(|entry| entry.metadata().and_then(|m| m.modified()).ok())
        .map(|entry| entry.path())
}

fn cargo_bin() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string())
}

fn rustc_output(manifest_dir: &str, args: &[&str]) -> String {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let output = Command::new(&rustc)
        .current_dir(manifest_dir)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run rustc {args:?}: {e}"));
    assert!(output.status.success(), "rustc {args:?} failed");
    String::from_utf8(output.stdout)
        .expect("rustc output wasn't valid UTF-8")
        .trim()
        .to_string()
}

fn host_triple(manifest_dir: &str) -> String {
    let verbose = rustc_output(manifest_dir, &["-vV"]);
    verbose
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("rustc -vV output missing a 'host:' line")
        .to_string()
}

/// `$OUT_DIR/syscall_names.rs`: `(number, name)` for every `__NR_` in musl's
/// `arch/x86_64/bits/syscall.h.in` (OxideBSD's numbers), the first name where several share a
/// number -- for `debug.syscall.stats` (`sys/syscall/stats.rs`).
fn write_syscall_names() {
    let header = Path::new(env!("CARGO_MANIFEST_DIR")).join("external/mit/musl/arch/x86_64/bits/syscall.h.in");
    println!("cargo:rerun-if-changed={}", header.display());
    let text = std::fs::read_to_string(&header).unwrap_or_default();
    let mut seen = std::collections::BTreeMap::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("#define") {
            continue;
        }
        let (Some(name), Some(num)) = (words.next(), words.next()) else { continue };
        let (Some(name), Ok(num)) = (name.strip_prefix("__NR_"), num.parse::<u16>()) else { continue };
        seen.entry(num).or_insert_with(|| name.to_string());
    }
    let mut out = String::from("&[\n");
    for (num, name) in &seen {
        out.push_str(&format!("    ({num}, \"{name}\"),\n"));
    }
    out.push_str("]\n");
    let path = Path::new(&std::env::var("OUT_DIR").unwrap()).join("syscall_names.rs");
    if std::fs::read_to_string(&path).ok().as_deref() != Some(out.as_str()) {
        std::fs::write(&path, out).expect("writing syscall_names.rs");
    }
}

/// The files that change when submodule `dir` moves to another commit: its git directory's `HEAD`
/// (a commit id when detached, as a fresh clone checks submodules out) and, when `HEAD` names a
/// branch, that branch's ref. Where the git directory lives depends on the clone (the `gitdir:`
/// line in `dir/.git`; an older clone keeps it under the submodule's old name), so it's read, not
/// assumed: a watched path that doesn't exist makes every build dirty. Only existing files are
/// returned.
fn submodule_head_files(dir: &Path) -> Vec<PathBuf> {
    let dot_git = dir.join(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else {
        match std::fs::read_to_string(&dot_git).ok().as_deref().map(str::trim).and_then(|t| t.strip_prefix("gitdir:")) {
            Some(rel) => dir.join(rel.trim()),
            None => return Vec::new(),
        }
    };
    let head = git_dir.join("HEAD");
    let Ok(text) = std::fs::read_to_string(&head) else { return Vec::new() };
    let mut files = vec![head];
    if let Some(branch) = text.trim().strip_prefix("ref:") {
        let branch_ref = git_dir.join(branch.trim());
        if branch_ref.is_file() {
            files.push(branch_ref);
        }
    }
    files
}

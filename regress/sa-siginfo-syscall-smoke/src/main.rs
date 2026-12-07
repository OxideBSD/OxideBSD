//! Real-`SYSCALL` smoke test for `SA_SIGINFO` handler invocation (`sys/syscall/mod.rs`'s
//! `deliver_pending_signal`, `RawSiginfo`/`RawUcontext`/`RawMcontext`) and for `SYS_TKILL = 200`/
//! `SYS_SIGPENDING = 494` (both landed the same pass, see `OxideBSD-doc/MISSING_POSIX_SYSCALLS.md`'s own
//! "Implemented this session" section).
//!
//! No existing test exercised a real handler-invocation round trip at all before this one --
//! `Process::signal_stack`'s own doc comment used to note only `kill.elf $$`-style
//! default-terminate delivery had ever been boot-verified. This one installs a real `SA_SIGINFO`
//! handler for `SIGUSR1`, `tkill`s itself, and checks (from inside the handler, into global
//! statics -- safe on this single-threaded, non-preemptive kernel) that `signum`/`siginfo_t`/
//! `ucontext_t` all arrived correctly shaped and populated, then checks (after the `tkill` syscall
//! itself returns, i.e. after a real `sigreturn` round trip actually resumed the interrupted
//! instruction stream correctly) that `sigpending()` reports the signal as no longer pending.
//! Then that a handler can't change the interrupted code's FPU state, and that a forged
//! ucontext gets ring 3 nothing (`forged_sigreturn`).
//!
//! Deliberately a real spawned ELF driven through genuine `SYSCALL`/`SYSRETQ`, not a plain Rust
//! function call from a test's own `main()` -- see `regress/itimer-syscall-smoke/src/main.rs`'s
//! own module doc comment for why this codebase specifically distrusts plain-Rust-function tests
//! for anything depending on real per-process state (`Process::sigactions`/`pending_signals`/
//! `blocked_signals` here, all resolved via `scheduler::current_pid()`).
//!
//! **No musl involved** -- this crate is a bare `#![no_std]` binary with its own hand-rolled
//! `syscall()` helper (same convention every other `*-syscall-smoke` crate uses), so the real
//! `restorer` trampoline musl-linked binaries get for free (`__restore_rt`,
//! `external/mit/musl/src/signal/x86_64/restore.s`) doesn't exist here -- `sigreturn_trampoline`
//! below is this crate's own minimal equivalent, the same two real instructions
//! (`mov rax, 119; syscall`) that file hardcodes.
#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::hint::spin_loop;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU64, Ordering};

const SYS_EXIT: u64 = 1;
const SYS_FORK: u64 = 2;
const SYS_WAIT4: u64 = 7;
const SYS_WRITE: u64 = 4;
const SYS_GETPID: u64 = 20;
const SYS_SIGACTION: u64 = 117;
/// Real, unremapped Linux `__NR_sigreturn` slot -- see `external/mit/musl/src/signal/x86_64/
/// restore.s`'s own comment for why every arch's restorer hardcodes its trap number directly
/// rather than going through a shared macro.
const SYS_SIGRETURN: u64 = 119;
/// Real `rt_sigpending`'s own wire slot, redirected here off its earlier accidental `SYS_STAT`
/// collision -- see `OxideBSD-doc/MISSING_POSIX_SYSCALLS.md`'s own collision-sweep table.
const SYS_SIGPENDING: u64 = 494;
/// Real, unclaimed Linux `__NR_tkill` -- see `sys/syscall/ffi.rs`'s `sys_tkill` doc comment.
const SYS_TKILL: u64 = 200;
/// Not a real syscall number anything else in this codebase registers -- `tests/
/// sa_siginfo_syscall_smoke.rs` registers this one directly against a test-only handler, same
/// convention every other real-`SYSCALL` smoke test in this codebase uses.
const SYS_TEST_EXIT: u64 = 9999;

const STDOUT: u64 = 1;
const SIGUSR1: u64 = 10;
const SIGSEGV: i32 = 11;
const EINVAL: u64 = 22;
/// `gregs` indices (musl's `REG_*`).
const REG_RSP: usize = 15;
const REG_RIP: usize = 16;
const REG_EFL: usize = 17;
/// Real Linux/x86_64 value -- matches `sys/process/mod.rs`'s own `SA_SIGINFO`.
const SA_SIGINFO: u64 = 0x00000004;
/// Real Linux `SI_USER` -- matches `sys/syscall/mod.rs`'s own `SI_USER`.
const SI_USER: i32 = 0;

#[inline(always)]
unsafe fn syscall(number: u64, arg0: u64, arg1: u64, arg2: u64) -> Result<u64, u64> {
    unsafe { syscall4(number, arg0, arg1, arg2, 0) }
}

/// Like `syscall`, but with a real 4th argument in `r10` -- needed for `sigaction`'s own
/// `sigsetsize`.
#[inline(always)]
unsafe fn syscall4(number: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> Result<u64, u64> {
    let ret: u64;
    let failed: u8;
    unsafe {
        asm!(
            "syscall",
            "setc {failed}",
            inlateout("rax") number => ret,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            in("r10") arg3,
            failed = out(reg_byte) failed,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    if failed != 0 { Err(ret) } else { Ok(ret) }
}

fn write_bytes(s: &[u8]) {
    unsafe {
        let _ = syscall(SYS_WRITE, STDOUT, s.as_ptr() as u64, s.len() as u64);
    }
}

fn test_exit(pass: bool) -> ! {
    unsafe {
        let _ = syscall(SYS_TEST_EXIT, if pass { 0 } else { 1 }, 0, 0);
    }
    loop {
        spin_loop();
    }
}

/// Matches `sys/process/signals.rs`'s `do_sigaction`'s own `RawSigAction` wire format exactly.
#[repr(C)]
struct RawSigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

/// Matches `sys/syscall/mod.rs`'s own `RawSiginfo` byte-for-byte -- see that struct's own doc
/// comment for the real field layout this mirrors.
#[repr(C)]
struct RawSiginfo {
    si_signo: i32,
    si_errno: i32,
    si_code: i32,
    _pad0: i32,
    si_pid: i32,
    si_uid: i32,
    si_value: u64,
    _tail: [u8; 128 - 4 * 4 - 2 * 4 - 8],
}

const _: () = assert!(core::mem::size_of::<RawSiginfo>() == 128);

/// Matches `sys/syscall/mod.rs`'s own `RawUcontext`/`RawMcontext` byte-for-byte.
#[repr(C)]
struct RawMcontext {
    gregs: [i64; 23],
    fpregs: u64,
    reserved1: [u64; 8],
}

#[repr(C)]
struct RawStackT {
    ss_sp: u64,
    ss_flags: i32,
    _pad: u32,
    ss_size: u64,
}

#[repr(C)]
struct RawUcontext {
    uc_flags: u64,
    uc_link: u64,
    uc_stack: RawStackT,
    uc_mcontext: RawMcontext,
    uc_sigmask: [u64; 16],
    fpregs_mem: [u64; 64],
}

const _: () = assert!(core::mem::size_of::<RawUcontext>() == 936);

/// This crate's own minimal `__restore_rt` equivalent -- see this file's own module doc comment
/// for why a hand-rolled one is needed here (no musl to provide the real one). Never called
/// directly from Rust; its address is installed as `sigaction`'s own `restorer` field, and the
/// kernel places that address where the handler's own `ret` naturally lands (see
/// `deliver_pending_signal`'s own doc comment in `sys/syscall/mod.rs`).
global_asm!(
    ".global sigreturn_trampoline",
    "sigreturn_trampoline:",
    "mov rax, {sigreturn}",
    "syscall",
    sigreturn = const SYS_SIGRETURN,
);

unsafe extern "C" {
    fn sigreturn_trampoline();
}

static HANDLER_RAN: AtomicBool = AtomicBool::new(false);
/// MXCSR as the handler found it.
static HANDLER_MXCSR: AtomicU64 = AtomicU64::new(0);
static HANDLER_SIGNUM: AtomicI64 = AtomicI64::new(-1);
static HANDLER_SI_SIGNO: AtomicI32 = AtomicI32::new(-1);
static HANDLER_SI_CODE: AtomicI32 = AtomicI32::new(-1);
static HANDLER_UCONTEXT_NONNULL: AtomicBool = AtomicBool::new(false);
static HANDLER_UC_SIGMASK0: AtomicU64 = AtomicU64::new(u64::MAX);

/// The real `SA_SIGINFO` handler under test -- a genuine 3-argument `extern "C" fn`, invoked
/// exactly the way a real musl-linked program's own signal handler would be. Records everything
/// into global statics rather than returning a value, since this is invoked by the kernel jumping
/// straight into it (via the constructed stack frame), not called from this crate's own Rust code.
extern "C" fn signal_handler(signum: i64, siginfo: *const RawSiginfo, ucontext: *const RawUcontext) {
    clobber_fpu();
    HANDLER_SIGNUM.store(signum, Ordering::SeqCst);
    if !siginfo.is_null() {
        // SAFETY: the kernel promises this points at a real, fully-initialized RawSiginfo for the
        // duration of the handler call.
        let si = unsafe { &*siginfo };
        HANDLER_SI_SIGNO.store(si.si_signo, Ordering::SeqCst);
        HANDLER_SI_CODE.store(si.si_code, Ordering::SeqCst);
    }
    HANDLER_UCONTEXT_NONNULL.store(!ucontext.is_null(), Ordering::SeqCst);
    if !ucontext.is_null() {
        // SAFETY: same promise as siginfo above.
        let uc = unsafe { &*ucontext };
        HANDLER_UC_SIGMASK0.store(uc.uc_sigmask[0], Ordering::SeqCst);
    }
    // A hostile handler: rewrites what `sigreturn` will restore (`forged_sigreturn`).
    let reg = FORGE_REG.load(Ordering::SeqCst);
    if reg != u64::MAX && !ucontext.is_null() {
        // SAFETY: the handler owns its ucontext until it returns, and `reg` is a `gregs` index.
        unsafe {
            let slot = (&raw const (*ucontext).uc_mcontext.gregs).cast::<u64>().cast_mut().add(reg as usize);
            let old = slot.read_volatile();
            slot.write_volatile((old | FORGE_SET.load(Ordering::SeqCst)) & !FORGE_CLEAR.load(Ordering::SeqCst));
        }
    }
    HANDLER_RAN.store(true, Ordering::SeqCst);
}

static FORGE_REG: AtomicU64 = AtomicU64::new(u64::MAX);
static FORGE_SET: AtomicU64 = AtomicU64::new(0);
static FORGE_CLEAR: AtomicU64 = AtomicU64::new(0);

/// Has the next handler run change `gregs[reg]`, then takes a `SIGUSR1`.
fn signal_with_forged(reg: usize, set: u64, clear: u64, pid: u64) {
    FORGE_REG.store(reg as u64, Ordering::SeqCst);
    FORGE_SET.store(set, Ordering::SeqCst);
    FORGE_CLEAR.store(clear, Ordering::SeqCst);
    // SAFETY: a plain system call.
    let _ = unsafe { syscall(SYS_TKILL, pid, SIGUSR1, 0) };
    FORGE_REG.store(u64::MAX, Ordering::SeqCst);
}

/// What `sigreturn` takes from a ucontext is the program's to choose, so none of it may give ring
/// 3 anything it couldn't do itself, or reach the kernel: privileged RFLAGS bits are dropped, and a
/// hostile RIP or RSP kills only the process that set it.
fn forged_sigreturn(pid: u64) -> bool {
    let mut ok = true;
    let mut fail = |what: &[u8]| {
        write_bytes(b"sa-siginfo-syscall-smoke: forged sigreturn: ");
        write_bytes(what);
        write_bytes(b"\n");
        ok = false;
    };

    // SAFETY: a plain system call; with no handler running there is nothing to return from.
    if unsafe { syscall(SYS_SIGRETURN, 0, 0, 0) } != Err(EINVAL) {
        fail(b"sigreturn outside a handler wasn't EINVAL");
    }

    // IOPL 3, NT, VM, VIF, VIP set and IF clear.
    const IF: u64 = 0x200;
    const PRIVILEGED: u64 = 0x3000 | 0x4000 | 0x2_0000 | 0x8_0000 | 0x10_0000;
    signal_with_forged(REG_EFL, PRIVILEGED, IF, pid);
    let rflags: u64;
    // SAFETY: reads RFLAGS through the stack.
    unsafe { asm!("pushfq", "pop {}", out(reg) rflags) };
    if rflags & PRIVILEGED != 0 || rflags & IF == 0 {
        fail(b"a privileged RFLAGS bit reached ring 3");
    }

    // (register, value): the child must die of SIGSEGV, and the parent go on.
    let hostile: [(usize, u64); 8] = [
        (REG_RIP, 0x0000_8000_0000_0000), // the first non-canonical address
        (REG_RIP, 0x0000_7fff_ffff_ffff), // the last user one
        (REG_RIP, 0xffff_8000_0000_0000),
        (REG_RIP, 0xffff_ffff_8000_0000), // the kernel's own text
        (REG_RIP, 0xdead_beef_dead_beef),
        (REG_RIP, 0),
        (REG_RSP, 0x0000_8000_0000_0000),
        (REG_RSP, 0xffff_ffff_8000_0000),
    ];
    for (reg, value) in hostile {
        // SAFETY: fork and wait4 with a valid status pointer.
        match unsafe { syscall(SYS_FORK, 0, 0, 0) } {
            Ok(0) => {
                signal_with_forged(reg, value, !value, pid_of_child());
                // Using the stack must fault for a hostile RSP; a hostile RIP never gets here.
                // SAFETY: meant to fault; if it doesn't, the exit below reports it.
                unsafe { asm!("push rax", "pop rax") };
                let _ = unsafe { syscall(SYS_EXIT, 0, 0, 0) };
            }
            Ok(child) => {
                let mut status: i32 = -1;
                // SAFETY: as above.
                let waited = unsafe { syscall4(SYS_WAIT4, child, &mut status as *mut i32 as u64, 0, 0) };
                if waited != Ok(child) || status & 0x7f != SIGSEGV {
                    fail(if reg == REG_RIP { b"a hostile RIP didn't kill the child with SIGSEGV" } else { b"a hostile RSP didn't kill the child with SIGSEGV" });
                }
            }
            Err(_) => fail(b"fork failed"),
        }
    }
    ok
}

fn pid_of_child() -> u64 {
    // SAFETY: a plain system call.
    unsafe { syscall(SYS_GETPID, 0, 0, 0) }.unwrap_or(0)
}

/// Overwrites the SSE and x87 state `fpu_survives_a_handler` set, as any handler that formats a
/// float or copies a structure may. Nothing else in this no-SSE crate holds a value there.
fn clobber_fpu() {
    let mxcsr: u32 = 0x7f80; // round toward zero
    let fcw: u16 = 0x0f7f;
    let mut found: u32 = 0;
    // SAFETY: valid control values read from locals; XMM registers are unused by this crate.
    unsafe {
        asm!(
            "stmxcsr [{found}]",
            "pxor xmm0, xmm0",
            "pxor xmm15, xmm15",
            "ldmxcsr [{mxcsr}]",
            "fldcw [{fcw}]",
            mxcsr = in(reg) &mxcsr,
            fcw = in(reg) &fcw,
            found = in(reg) &mut found,
            options(nostack),
        );
    }
    HANDLER_MXCSR.store(found as u64, Ordering::SeqCst);
}

/// A signal handler must not change the interrupted code's floating point state: sets XMM0,
/// XMM15, MXCSR and the x87 control word, has a signal delivered at the very `syscall` between
/// setting and reading them, and compares.
fn fpu_survives_a_handler(pid: u64) -> bool {
    const A: u64 = 0x1122_3344_5566_7788;
    const B: u64 = 0x99aa_bbcc_ddee_ff00;
    let mxcsr: u32 = 0x3f80; // round down
    let fcw: u16 = 0x077f;
    let (a, b): (u64, u64);
    let mut mxcsr_after: u32 = 0;
    let mut fcw_after: u16 = 0;
    // SAFETY: the registers named are set and read inside this block; the pointers are locals.
    unsafe {
        asm!(
            "movq xmm0, {set_a}",
            "movq xmm15, {set_b}",
            "ldmxcsr [{mxcsr}]",
            "fldcw [{fcw}]",
            "syscall",
            "movq {a}, xmm0",
            "movq {b}, xmm15",
            "stmxcsr [{mxcsr_after}]",
            "fnstcw [{fcw_after}]",
            set_a = in(reg) A,
            set_b = in(reg) B,
            mxcsr = in(reg) &mxcsr,
            fcw = in(reg) &fcw,
            mxcsr_after = in(reg) &mut mxcsr_after,
            fcw_after = in(reg) &mut fcw_after,
            a = out(reg) a,
            b = out(reg) b,
            inlateout("rax") SYS_TKILL => _,
            in("rdi") pid,
            in("rsi") SIGUSR1,
            in("rdx") 0u64,
            // Not `lateout`: `syscall` overwrites them before the instructions after it read
            // their operands.
            out("rcx") _,
            out("r11") _,
        );
    }
    let mut ok = true;
    if HANDLER_MXCSR.load(Ordering::SeqCst) != 0x1f80 {
        write_bytes(b"sa-siginfo-syscall-smoke: the handler didn't start with the reset FPU state\n");
        ok = false;
    }
    // The low 6 bits of MXCSR are sticky status flags.
    for (what, same) in [
        (&b"XMM0"[..], a == A),
        (&b"XMM15"[..], b == B),
        (&b"MXCSR"[..], mxcsr_after & !0x3f == mxcsr),
        (&b"the x87 control word"[..], fcw_after == fcw),
    ] {
        if !same {
            write_bytes(b"sa-siginfo-syscall-smoke: a handler changed the interrupted code's ");
            write_bytes(what);
            write_bytes(b"\n");
            ok = false;
        }
    }
    ok
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    write_bytes(b"sa-siginfo-syscall-smoke: starting\n");

    let pid = match unsafe { syscall(SYS_GETPID, 0, 0, 0) } {
        Ok(pid) => pid,
        Err(_) => {
            write_bytes(b"sa-siginfo-syscall-smoke: getpid failed\n");
            test_exit(false);
        }
    };

    let act = RawSigAction {
        handler: signal_handler as *const () as u64,
        flags: SA_SIGINFO,
        restorer: sigreturn_trampoline as *const () as u64,
        mask: 0,
    };
    if unsafe {
        syscall4(
            SYS_SIGACTION,
            SIGUSR1,
            &act as *const RawSigAction as u64,
            0,
            8,
        )
    }
    .is_err()
    {
        write_bytes(b"sa-siginfo-syscall-smoke: sigaction failed\n");
        test_exit(false);
    }

    // If sigreturn ever restores the wrong frame (a real risk this exercises directly, not just
    // the handler's own argument shape), this syscall either never returns here at all or returns
    // something other than Ok(0) -- both are real failures, not just "the handler looked wrong".
    if unsafe { syscall(SYS_TKILL, pid, SIGUSR1, 0) } != Ok(0) {
        write_bytes(b"sa-siginfo-syscall-smoke: tkill didn't return cleanly\n");
        test_exit(false);
    }

    if !HANDLER_RAN.load(Ordering::SeqCst) {
        write_bytes(b"sa-siginfo-syscall-smoke: handler never ran\n");
        test_exit(false);
    }
    if HANDLER_SIGNUM.load(Ordering::SeqCst) != SIGUSR1 as i64 {
        write_bytes(b"sa-siginfo-syscall-smoke: wrong signum in rdi\n");
        test_exit(false);
    }
    if HANDLER_SI_SIGNO.load(Ordering::SeqCst) != SIGUSR1 as i32 {
        write_bytes(b"sa-siginfo-syscall-smoke: siginfo->si_signo wrong\n");
        test_exit(false);
    }
    if HANDLER_SI_CODE.load(Ordering::SeqCst) != SI_USER {
        write_bytes(b"sa-siginfo-syscall-smoke: siginfo->si_code != SI_USER\n");
        test_exit(false);
    }
    if !HANDLER_UCONTEXT_NONNULL.load(Ordering::SeqCst) {
        write_bytes(b"sa-siginfo-syscall-smoke: ucontext arg was NULL\n");
        test_exit(false);
    }
    if HANDLER_UC_SIGMASK0.load(Ordering::SeqCst) != 0 {
        write_bytes(b"sa-siginfo-syscall-smoke: uc_sigmask wasn't empty pre-handler\n");
        test_exit(false);
    }

    // Real sigreturn already resumed execution correctly (proven above by tkill returning Ok(0)
    // at all) -- this additionally confirms the signal was actually drained from pending_signals,
    // exercising SYS_SIGPENDING for real too.
    let mut pending: u64 = u64::MAX;
    if unsafe { syscall(SYS_SIGPENDING, &mut pending as *mut u64 as u64, 8, 0) }.is_err() {
        write_bytes(b"sa-siginfo-syscall-smoke: sigpending failed\n");
        test_exit(false);
    }
    if pending & (1 << (SIGUSR1 - 1)) != 0 {
        write_bytes(b"sa-siginfo-syscall-smoke: SIGUSR1 still pending after delivery\n");
        test_exit(false);
    }

    if !fpu_survives_a_handler(pid) {
        test_exit(false);
    }

    if !forged_sigreturn(pid) {
        test_exit(false);
    }

    write_bytes(b"sa-siginfo-syscall-smoke: PASS\n");
    test_exit(true);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let _ = unsafe { syscall(SYS_EXIT, 1, 0, 0) };
    loop {
        spin_loop();
    }
}

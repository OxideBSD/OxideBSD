//! Process abstraction: PID allocation, the process control block (PCB), and the global process
//! table. Companion to `crate::process::scheduler` (which owns *when* a process runs) and
//! `crate::process::context_switch` (which owns *how* control moves from one kernel stack to
//! another) -- this file owns process *state* itself (the `Process` struct, `ProcState`,
//! `PROCESS_TABLE`). The real syscall logic that mutates that state is split across this
//! directory's other files: `lifecycle` (spawn/fork/execve/wait/exit/reboot), `signals`
//! (kill/sigaction/sigprocmask/delivery), `identity` (uid/gid/pgid/sid), `limits`
//! (rlimit/priority/sched), `timers` (nanosleep/itimer), `mm` (mmap/munmap/mprotect/brk), `procfs`
//! (`/proc` formatting). All re-exported here so `crate::process::X` keeps resolving exactly where
//! it always has.
//!
//! See CLAUDE.md's process/scheduler section for the full design rationale.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use spin::{LazyLock, Mutex};
use x86_64::VirtAddr;

use crate::memory::address_space::AddressSpace;
use crate::memory::{self};
use crate::syscall::SyscallFrame;

pub type Pid = u64;
/// Floor: 128 KiB -- much larger than the 20 KiB the single, old, static RSP0 stack (`gdt.rs`'s
/// original fixed stack, before every process got its own) used to be. Found empirically, the hard
/// way: 16 KiB overflowed on `ls` (`SYS_OPEN` on a directory -> `modules/fat32`'s
/// `open_directory_listing`, deeper than plain `SYS_READ`/`SYS_WRITE`); 32 KiB then overflowed on
/// `fork()` (`do_fork_from_current` -> `AddressSpace::fork`'s 4-level page-table walk ->
/// `AddressSpace::new` -> `PageTable::clone()` -- in an unoptimized debug build, cloning a
/// 512-entry array through the generic `try_from_fn` machinery has a surprisingly large unoptimized
/// stack frame). An overflow now hits a guard page (`memory::kstack`) instead of corrupting the
/// heap, but it still takes the whole machine down -- this needs real margin for debug builds
/// specifically, not just "enough for the common case observed once," which is why RAM-constrained
/// boots keep exactly this floor rather than shrinking further (see `kernel_stack_size` below).
const KERNEL_STACK_SIZE_FLOOR: usize = 128 * 1024;
/// Ceiling: purely a bound on how much a RAM-rich boot hands each process for free (more headroom
/// against deeper call chains, at essentially no cost against a multi-GiB usable-RAM pool) -- not
/// something any code path has been observed to need.
///
/// **Briefly bumped 512 KiB -> 4 MiB 2026-09-21, then reverted -- a real, documented misdiagnosis,
/// not a bug here.** Self-hosting bmake on-target hit what looked like a full-kernel freeze (zero
/// serial output, zero response to injected keystrokes for minutes). `gdbserver`-attached, `RSP`
/// read `0x44444472a1d4` -- mistaken at the time for a corrupted/poisoned stack pointer (a
/// repeating-nibble pattern), which is what motivated this bump as a stack-overflow mitigation.
/// **That reading was wrong**: `allocator::HEAP_START` was then `0x_4444_4444_0000` -- `0x444444...` is
/// this kernel's own real heap base address, not corruption; a `KernelStack::new`-allocated stack
/// legitimately lands there. Re-running the *exact* same repro (with this bump still in place) hit
/// the identical symptom again, and this time was left running far longer instead of assumed dead
/// -- it completed cleanly on its own. The real cause was unrelated and has since been fixed (see
/// `sys/modules/oxfs`'s `NAME_MAX`/`dir_insert` -- a wrong errno on an over-length name aborted a
/// `tar` extraction, and the resulting long real-disk-I/O + RTC-mtime-stamping stretch, run with
/// interrupts masked for a syscall's duration, was slow enough to look identical to a hang).
/// Kept at 512 KiB since there was never real evidence this needed to move; see CLAUDE.md's bmake
/// section for the full corrected writeup, including the backport this same correction needed on
/// `v0.2.x`.
const KERNEL_STACK_SIZE_CEILING: usize = 512 * 1024;

/// Scales the per-process kernel stack size to `memory::usable_ram_bytes()`, clamped to
/// `[KERNEL_STACK_SIZE_FLOOR, KERNEL_STACK_SIZE_CEILING]`. `spin::LazyLock` (not a plain `const`)
/// because the real value depends on the memory map read at boot; safe to compute lazily since
/// every caller (`KernelStack::new`) only ever runs after `memory::BootInfoFrameAllocator::init`
/// has already populated `usable_ram_bytes` (process creation happens well after boot's memory
/// setup completes).
static KERNEL_STACK_SIZE: LazyLock<usize> = LazyLock::new(|| {
    let scaled = (memory::usable_ram_bytes() / 256) as usize; // 1/256th of usable RAM
    scaled.clamp(KERNEL_STACK_SIZE_FLOOR, KERNEL_STACK_SIZE_CEILING)
});

fn kernel_stack_size() -> usize {
    *KERNEL_STACK_SIZE
}

/// Fixed for every process, same constant `sys/main.rs`'s old one-shot demo path used. `execve`
/// reuses it too — a fresh program image gets a fresh stack at the same fixed top — which is fine
/// since this only needs to be unique *within* one process's own address space, not across the
/// whole system; different address spaces don't share user-space mappings the way they share the
/// kernel half.
pub const USER_STACK_TOP: u64 = 0x_5000_0000_0000;

/// How far below `USER_STACK_TOP` the main thread's stack may ever grow: 512 MiB, FreeBSD's
/// amd64 `MAXSSIZ`, the hard `RLIMIT_STACK` a process starts with and the most any limit can
/// raise it to. The soft `RLIMIT_STACK` (8 MiB by default, `limits::DFLSSIZ`) is how far it grows
/// today. Only the top `user_stack_pages()` (or enough for a large argv/envp image) are mapped at
/// exec; the rest is reserved and faulted in a page at a time by `mm::try_grow_user_stack`, like a
/// real Unix stack.
pub const USER_STACK_RESERVE: u64 = 512 * 1024 * 1024;

/// Floor: 4 pages (16 KiB) -- the fixed size this kernel always mapped, proven sufficient for
/// `stsh` and every program it execs so far.
const USER_STACK_PAGES_FLOOR: u64 = 4;
/// Ceiling: 64 pages (256 KiB) -- bounds how much a RAM-rich boot maps *up front* per process.
/// Not the stack's size limit any more: it grows on demand to `USER_STACK_RESERVE`.
const USER_STACK_PAGES_CEILING: u64 = 64;

/// Scales the per-process user stack size the same way `kernel_stack_size` scales the kernel-side
/// one, off the same `memory::usable_ram_bytes()` reading.
static USER_STACK_PAGES: LazyLock<u64> = LazyLock::new(|| {
    let scaled = memory::usable_ram_bytes() / (256 * 4096); // 1/256th of usable RAM, in pages
    scaled.clamp(USER_STACK_PAGES_FLOOR, USER_STACK_PAGES_CEILING)
});

fn user_stack_pages() -> u64 {
    *USER_STACK_PAGES
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProcState {
    Ready,
    Running,
    Blocked(BlockReason),
    Zombie(i32),
    /// Real `SIGSTOP`/`SIGTSTP` job-control stop — payload is the stopping signal (`WSTOPSIG`'s
    /// source). A top-level variant, not a `BlockReason`, deliberately: every existing block/wake
    /// site (`console/stdin.rs::read`, `fs/pipe.rs`, `do_wait4`) already re-checks its own real
    /// condition fresh after `scheduler::schedule()` returns rather than trusting "state==Ready
    /// now" to mean "my specific event happened" — so resuming a stopped process is just flipping
    /// this back to `Ready`/re-enqueueing; nothing needs to remember which `BlockReason` (if any)
    /// it had. See `do_kill`/`signal_foreground_group`'s own `Action::Stop`/`Action::Cont` arms and
    /// `do_wait4`'s `WUNTRACED`/`WCONTINUED` handling.
    Stopped(u64),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlockReason {
    /// Waiting for the filesystem lock (`fs::fslock`) another process holds. Uninterruptible:
    /// nothing but the lock's release wakes it.
    WaitingForFsLock,
    /// Waiting for a disk transfer to finish (`drivers::dma::wait_until`). Uninterruptible; woken
    /// by the disk's completion interrupt, and by every timer tick in case one is lost.
    WaitingForDisk,
    /// `None` = waiting for any child (`wait4(-1, ...)`); `Some(pid)` = waiting for one specific
    /// child.
    WaitingForChild(Option<Pid>),
    /// Blocked in a `crate::pipe` read on an empty, still-open pipe (identified by that pipe's own
    /// id, not by fd — a pipe's read end can be `dup2`'d to other fds, but there's still only one
    /// underlying pipe). See `crate::pipe`'s module doc comment for why a pipe read has to
    /// genuinely block (not just return `Ok(0)`/`EAGAIN`) for a pipeline to work at all on this
    /// single-core, cooperatively-scheduled kernel.
    WaitingForPipeData(u64),
    /// Blocked in a `crate::pipe` write on a full, still-open pipe (identified by pipe id, same
    /// convention as `WaitingForPipeData`) — the write-side counterpart, now that
    /// `crate::fs::pipe::PipeBuffer` is bounded rather than an unboundedly-growable `VecDeque`. Woken
    /// by a reader draining space or by the read side closing (`EPIPE` once woken, if so).
    WaitingForPipeSpace(u64),
    /// Nothing but an interrupt (keyboard, UART, timer) wakes the two terminal reasons below,
    /// which is why `scheduler::schedule()` idles with interrupts enabled (`wait_for_ready`).
    /// Blocked reading terminal `.0` (`crate::tty::read`), until input arrives, a signal, or the
    /// `VTIME` deadline `.1` (a `ticks()` value) passes.
    WaitingForTty(crate::tty::TtyId, Option<u64>),
    /// Blocked writing terminal `.0` while its output is stopped (`VSTOP`).
    WaitingForTtyOutput(crate::tty::TtyId),
    /// Blocked in `do_nanosleep` until `interrupts::ticks()` reaches this absolute deadline (not a
    /// duration). Unlike `WaitingForPipeData`/`WaitingForChild` (woken by another schedulable
    /// process's own syscall), the only thing that ever wakes this one is
    /// `interrupts::timer_interrupt_handler` itself — the same "IRQ handler reaches directly into
    /// `process::table()`" shape terminal input's own reader wakeup already
    /// established for `WaitingForStdin`, just driven by the timer IRQ instead of the keyboard one.
    Sleeping(u64),
    /// Asleep in `kern_synch::tsleep` on wait channel `.0` until `kern_synch::wakeup`, or the
    /// timer reaching tick `.1` (`u64::MAX`: no timeout). `.2` orders the sleepers on a channel
    /// for `wakeup_one`. Uninterruptible.
    KernelSleep(usize, u64, u64),
    /// Blocked in `do_pause` (`SYS_PAUSE`) until a deliverable signal (pending and not blocked)
    /// exists — real POSIX `pause(2)` semantics: waits for a signal that either terminates the
    /// process or invokes a caught handler. Woken by `do_kill`/`signal_foreground_group`'s own
    /// `Action::SetPending` arm (the only action shape that corresponds to "a caught handler will
    /// run" — `Action::Discard` is an ignored signal, which must *not* wake a pause; `Action::
    /// Terminate` doesn't need a wake hook at all, since `terminate_process` transitions straight
    /// to `Zombie` regardless of prior state, same "another schedulable process's own syscall
    /// reaches directly into `process::table()`" shape `WaitingForChild`/`WaitingForPipeData`
    /// already established.
    WaitingForSignal,
    /// Blocked in `poll`/`select` on pipes and/or the console until something changes. Payload is
    /// the tick deadline (`u64::MAX` = none), expired by the timer IRQ like `Sleeping`; also woken
    /// by any pipe activity (`fs::pipe`), a keystroke (`console::stdin`), or a signal
    /// (`wake_if_sleeping`). The caller re-checks every fd after waking, so one wake source covering
    /// every pipe is fine.
    Polling(u64),
    /// Blocked in `crate::fs::mqueue`'s `do_mq_timedreceive` on an empty queue, still bounded by a
    /// real deadline (identified by mq id, same convention `WaitingForPipeData`'s pipe id already
    /// establishes) -- `u64::MAX` means "no timeout" (the plain `mq_receive()` wrapper, which
    /// always passes a null `at`). Woken either by `do_mq_timedsend` inserting into a
    /// previously-empty queue, or by `interrupts::timer_interrupt_handler`'s own deadline scan
    /// once `now >= deadline` -- the same dual "another schedulable process's syscall" /
    /// "timer IRQ reaches directly into `process::table()`" shape `Sleeping` already established,
    /// just combined into one wait instead of split across two distinct primitives. A wake from
    /// either source just flips this back to `Ready`; `do_mq_timedreceive`'s own loop re-checks
    /// the real condition (message available, or deadline passed) from scratch either way, same
    /// "never trust state==Ready alone" discipline every other blocking primitive here follows.
    WaitingForMqData(u64, u64),
    /// The write-side counterpart to `WaitingForMqData` -- blocked in `do_mq_timedsend` on a full
    /// queue. Same id/deadline convention, woken by `do_mq_timedreceive` draining a message or by
    /// the same timer-IRQ deadline scan.
    WaitingForMqSpace(u64, u64),
    /// Blocked in `crate::fs::sysv_msg`'s `do_msgsnd` on a real SysV message queue (`msgget`/
    /// `msgctl`, not `crate::fs::mqueue`'s POSIX one) that's currently at its own `qbytes` limit
    /// -- identified by `msqid`, real Linux's own SysV IPC id, not a `crate::fs::fd` real_fd (a
    /// SysV queue has no fd at all, see that module's own doc comment). No deadline -- real
    /// `msgsnd`/`msgrcv` only ever block indefinitely or fail immediately (`IPC_NOWAIT`), unlike
    /// `mq_timedsend`'s real timeout.
    WaitingForSysvMsgSend(u64),
    /// The read-side counterpart to `WaitingForSysvMsgSend` -- blocked in `do_msgrcv` with no
    /// message matching its own real `msgtyp` selection available yet.
    WaitingForSysvMsgRecv(u64),
    /// Blocked in `flock(2)` (`kern::vfs_advlock::flock`) for a lock on the vnode at this address,
    /// woken when a lock on it is released, or by a signal (`signals::wake_if_sleeping`).
    WaitingForFlock(u64),
    /// Blocked in `crate::fs::sysv_sem`'s `do_semop`/`do_semtimedop` on a real SysV semaphore set
    /// (`semid`, real Linux's own SysV IPC id) -- a whole `sembuf` array is applied atomically, so
    /// exactly one op in it is ever the one that couldn't proceed; `semnum`/`waiting_for_zero`
    /// identify *that* op (real semantics: an op with `sem_op < 0` blocks waiting for the
    /// semaphore's value to increase, `sem_op == 0` blocks waiting for it to reach zero -- these
    /// two payload fields exist specifically so `semctl(GETNCNT)`/`semctl(GETZCNT)` can report a
    /// real, not fabricated, count by scanning `process::table()` for a match, the same "IRQ/
    /// syscall handler reaches directly into `process::table()`" shape every other `BlockReason`
    /// here already uses for its own wake/introspection). Woken by any successful `semop`/
    /// `semctl(SETVAL/SETALL)`/`semctl(IPC_RMID)` against this `semid`, or by
    /// `interrupts::timer_interrupt_handler`'s own deadline scan for a real `semtimedop` timeout
    /// (final `u64` field; `u64::MAX` for the plain, non-timed `semop` wrapper's case, same
    /// sentinel convention `WaitingForMqData` already established) -- always re-checks the *whole*
    /// op array from scratch on wake, never trusts the wake reason alone, same discipline every
    /// blocking primitive in this codebase already follows.
    WaitingForSemOp(u64, u16, bool, u64),
    /// Blocked in `do_sigtimedwait` (`SYS_SIGTIMEDWAIT`, backing real `sigtimedwait(2)`/
    /// `sigwaitinfo(2)`/`sigwait(3)`) waiting for any signal in the carried `wait_set` bitmask to
    /// become pending. Deliberately **not** the same primitive `WaitingForSignal` (`pause`/
    /// `sigsuspend`) uses: those wake up so the *normal* delivery machinery
    /// (`take_deliverable_signal`/`deliver_pending_signal`) can invoke a real handler or terminate
    /// the process; `sigtimedwait` instead directly *consumes* a pending signal itself and returns
    /// its number synchronously -- no handler is ever invoked, even if one is installed, matching
    /// real POSIX semantics. `deadline` is the same `u64::MAX`-sentinel "no timeout" convention
    /// `WaitingForSemOp`'s own final field already establishes (the plain `sigwaitinfo`/`sigwait`
    /// case, both of which pass a null timeout). Woken by `do_kill`/`signal_foreground_group`/
    /// `do_sigqueue`'s own `Action::SetPending` arm (`wake_if_sigwaiting`, the same shape
    /// `WaitingForSignal`'s own `wake_if_paused` already establishes) or by `interrupts::
    /// timer_interrupt_handler`'s own deadline scan; `do_sigtimedwait`'s own loop always re-checks
    /// `pending_signals & wait_set` fresh after waking, never trusts the wake reason alone.
    WaitingForSpecificSignal(u64, u64),
    /// Blocked in `process::do_futex`'s real `FUTEX_WAIT`. Fields: `(scope, key, deadline)`,
    /// resolved by `process::limits::futex_key` -- see that function's own doc comment for the
    /// full reasoning. **Not simply `(tgid, addr)`**: that's still exactly what a *private*
    /// futex's own `scope`/`key` are (required for real correctness *today*, not just
    /// future-proofing: this kernel has no ASLR, so two entirely unrelated processes routinely
    /// share the exact same virtual address, e.g. every process's stack sits at the same fixed
    /// `USER_STACK_TOP` -- keying by address alone would let one process's `FUTEX_WAKE` spuriously
    /// wake a totally unrelated process's wait. `tgid` also happens to be exactly the right scope
    /// for real `CLONE_THREAD`/shared-address-space support, since a futex address is only
    /// meaningful within one shared address space, i.e. one thread group), but a *shared*
    /// (non-`FUTEX_PRIVATE`) futex -- real named POSIX semaphores (`sem_open`), which must
    /// coordinate across genuinely separate processes with their own, generally *different*
    /// virtual addresses for the identical `MAP_SHARED` mapping -- instead resolves to `(0,
    /// phys_addr)`, the real physical address backing `addr` in the caller's own address space.
    /// `deadline` is the same `u64::MAX`-sentinel "no timeout" convention `WaitingForMqData`/
    /// `WaitingForSemOp` already establish (a null `to` pointer, matching real `FUTEX_WAIT`'s own
    /// "wait forever" case). Woken by a matching `FUTEX_WAKE` (`do_futex`'s own wake path, same
    /// "syscall handler reaches directly into `process::table()`" shape every other cross-process
    /// wake here already uses), by `interrupts::timer_interrupt_handler`'s own deadline scan, or by
    /// `wake_if_futex_waiting` (a deliverable signal). **Deliberately does *not* re-check the
    /// underlying futex word's value on wake** -- real `FUTEX_WAIT` permits genuinely spurious
    /// wakeups by spec (man `futex(2)`: "a wake-up can occur for other reasons as well"), and every
    /// real caller already re-verifies via its own userspace retry loop (`sem_timedwait`'s own
    /// `while (sem_trywait(sem))`, see `process::do_futex`'s own doc comment) -- re-checking here
    /// too would just be redundant, not more correct.
    WaitingForFutex(Pid, u64, u64),
    /// A vfork parent (`lifecycle::fork_impl`), asleep until child `.0` stops borrowing its
    /// address space by exec or exit (`lifecycle::vfork_release`): FreeBSD's `ppwait`. Shown as
    /// `D`, as on the BSDs. No signal wakes it; a fatal one kills it where it sleeps
    /// (`terminate_process` needs no wake), and the child keeps the address space alive.
    WaitingForVforkChild(Pid),
}
/// Real signal numbers (Linux/BSD-shared low range) -- the classic, standard `1..=31` range;
/// real-time signals (`SIGRTMIN..=SIGRTMAX`, `35..=64`) are handled separately, see `SIGRTMIN`'s
/// own doc comment. Using real numbers here (rather than inventing OxideBSD-own ones, unlike most of
/// this ABI's own syscalls) is deliberate: a signal *number* is just a plain argument value, not a
/// syscall number, so there's no ABI collision risk the way `open`/`execve` had -- and using the
/// real values is what let `bits/syscall.h.in`'s own remap of `SYS_kill`/`SYS_rt_sigaction`/
/// `SYS_rt_sigprocmask` be the *only* musl-side patch this feature needed (see that file's own
/// comment on the musl fork): musl's `kill.c`/`sigaction.c`/`sigprocmask.c`/`pthread_sigmask.c`
/// already build exactly the wire format `do_kill`/`do_sigaction`/`do_sigprocmask` below expect,
/// unmodified.
pub const SIGHUP: u64 = 1;
pub const SIGINT: u64 = 2;
pub const SIGQUIT: u64 = 3;
pub const SIGILL: u64 = 4;
pub const SIGTRAP: u64 = 5;
pub const SIGABRT: u64 = 6;
pub const SIGBUS: u64 = 7;
pub const SIGFPE: u64 = 8;
pub const SIGKILL: u64 = 9;
pub const SIGUSR1: u64 = 10;
pub const SIGSEGV: u64 = 11;
pub const SIGUSR2: u64 = 12;
pub const SIGPIPE: u64 = 13;
pub const SIGALRM: u64 = 14;
pub const SIGTERM: u64 = 15;
pub const SIGCHLD: u64 = 17;
pub const SIGCONT: u64 = 18;
pub const SIGSTOP: u64 = 19;
pub const SIGTSTP: u64 = 20;
pub const SIGTTIN: u64 = 21;
pub const SIGTTOU: u64 = 22;
pub const SIGURG: u64 = 23;
pub const SIGXCPU: u64 = 24;
pub const SIGXFSZ: u64 = 25;
pub const SIGVTALRM: u64 = 26;
pub const SIGPROF: u64 = 27;
pub const SIGWINCH: u64 = 28;
pub const SIGIO: u64 = 29;
pub const SIGSYS: u64 = 31;
/// Real-time signal range (musl's own `sigrtmin.c`/`sigrtmax.c`: `SIGRTMIN` hardcoded to `35`,
/// `SIGRTMAX = _NSIG - 1 = 64` -- `32..=34` stay permanently unclaimed, matching real glibc/musl
/// convention of reserving a few RT numbers below `SIGRTMIN` for libc-internal use). Unlike the
/// standard range above, multiple `sigqueue`/`raise` instances of the same RT signal number must
/// remain separately queued rather than collapsing to "pending or not" -- see `Process::rt_queue`'s
/// own doc comment for the real per-signal FIFO this requires.
pub const SIGRTMIN: u64 = 35;
pub const SIGRTMAX: u64 = 64;
/// How many RT signal numbers exist (`SIGRTMIN..=SIGRTMAX`) -- `Process::rt_queue`'s own length.
pub(crate) const RT_SIGNAL_COUNT: usize = (SIGRTMAX - SIGRTMIN + 1) as usize;
/// One process's disposition for one signal, indexed `1..=64` into `Process::sigactions`
/// (index `0`, and `32..=34`, unused -- see `SIGRTMIN`'s own doc comment). Mirrors real POSIX
/// `sigaction`'s own `handler` sentinel convention directly -- `0` = `SIG_DFL`, `1` = `SIG_IGN`,
/// anything else is a real handler address -- which is why `do_sigaction`'s own wire-format
/// read/write needs no translation: musl's real `SIG_DFL`/`SIG_IGN` macros already expand to these
/// exact values.
#[derive(Clone, Copy)]
pub struct SigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

impl SigAction {
    const DEFAULT: SigAction = SigAction {
        handler: 0,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
}

/// Real Linux `si_code` values for the two ways a signal can become pending on this kernel --
/// `external/mit/musl/include/bits/siginfo.h`'s own `SI_USER = 0`/`SI_QUEUE = -1`. Every signal
/// this kernel delivers arrives via `kill`/`tkill` (`SI_USER`) or `sigqueue` (`SI_QUEUE`) -- never
/// a real hardware fault turned into `SIGSEGV`/`SIGBUS`/... (`page_fault_handler` just logs and
/// reboots, see CLAUDE.md's memory-management section), and never `SI_TKILL` specifically (`do_kill`/
/// `take_deliverable_signal` don't distinguish how a signal was raised -- self, `kill`, or `tkill`
/// all funnel through the same `pending_signals` bitmask, a real, documented simplification).
pub(crate) const SI_USER: i32 = 0;
pub(crate) const SI_QUEUE: i32 = -1;
/// Real `si_code` for a `Process::posix_timers` expiry (`external/mit/musl/include/bits/
/// siginfo.h`'s own `SI_TIMER = -2`) -- used by `interrupts::timer_interrupt_handler` so a
/// `SA_SIGINFO` handler catching a timer-generated signal sees the real cause instead of whatever
/// stale `QueuedSigInfo` happened to be sitting in `pending_siginfo`/`rt_queue` from an unrelated
/// earlier signal (this path used to bypass `pending_siginfo` entirely, setting only the raw
/// `pending_signals` bit).
pub(crate) const SI_TIMER: i32 = -2;

/// Real `si_code` values for `SIGCHLD` specifically (`external/mit/musl/include/signal.h`'s own
/// `CLD_*` set) -- distinct from `SI_USER`/`SI_QUEUE` above, which cover every *other* signal this
/// kernel delivers. See `signals::notify_parent_sigchld`'s own doc comment for where these are
/// actually produced. `CLD_DUMPED`/`CLD_TRAPPED` are never generated by this kernel (no core-dump
/// concept, no `ptrace`) -- kept only so the real numeric set matches musl's header exactly.
pub(crate) const CLD_EXITED: i32 = 1;
pub(crate) const CLD_KILLED: i32 = 2;
/// Killed, and dumped core.
pub(crate) const CLD_DUMPED: i32 = 3;
pub(crate) const CLD_STOPPED: i32 = 5;
pub(crate) const CLD_CONTINUED: i32 = 6;

/// Real, per-pending-signal sender identity/payload -- `Process::pending_siginfo`'s own element
/// type (and, for the real-time range, `Process::rt_queue`'s own element type too). Backs both the
/// `SA_SIGINFO` handler-invocation path's `si_pid`/`si_uid`/`si_value` fields (`sys/syscall/mod.rs`'s
/// `deliver_pending_signal`, previously honest zeros -- see `RawSiginfo`'s own doc comment history)
/// and `sigtimedwait`/`sigwaitinfo`'s own real `siginfo_t` readback (`process::signals::
/// do_sigtimedwait`). Real semantics: a second `kill`/`sigqueue` against an already-pending
/// *standard* (`1..=31`) signal simply overwrites `pending_siginfo`'s slot -- POSIX explicitly
/// permits collapsing non-realtime signals to "at most one pending instance." Real-time signals
/// (`SIGRTMIN..=SIGRTMAX`) don't get this collapse -- see `Process::rt_queue`.
#[derive(Clone, Copy, Default)]
pub struct QueuedSigInfo {
    /// `SI_USER` or `SI_QUEUE` -- see those constants' own doc comment.
    pub code: i32,
    /// The real sending process's pid -- `0` only for `signal_foreground_group`'s own two callers
    /// (a real keyboard-generated Ctrl+C/Ctrl+Z, or `do_kill`'s own `kill(-pgrp, sig)` broadcast),
    /// neither of which has one specific real sender process to attribute (an accepted
    /// simplification, not a live-caller-exercised gap -- no seeded applet inspects `si_pid` for a
    /// process-group-broadcast signal).
    pub pid: Pid,
    /// The real sending process's uid -- same "`0` only for the two broadcast callers" story as
    /// `pid` above.
    pub uid: u32,
    /// The real `union sigval` payload -- only ever nonzero for a signal that arrived via
    /// `sigqueue(3)` (`SI_QUEUE`); always `0` for a plain `kill`-shaped (`SI_USER`) signal, which
    /// carries no payload in real POSIX either.
    pub value: u64,
}

/// musl's own `siginfo_t` on x86_64 (`external/mit/musl/include/signal.h`): three `int`s, ordered
/// `si_signo`/`si_errno`/`si_code` -- **not** `si_signo`/`si_code`/`si_errno` (a real, previously
/// undiscovered bug this comment used to claim the opposite of: `__SI_SWAP_ERRNO_CODE` is only
/// ever defined for MIPS in this musl fork, and its own `#else` branch -- the one that therefore
/// always applies here -- is `si_signo, si_errno, si_code`, the *un*-swapped order putting
/// `si_code` third, not second). Found live via `sigaction/10-1.c`/`11-1.c`: both busy-wait on a
/// real `SA_SIGINFO` `SIGCHLD` handler checking `info->si_code == CLD_STOPPED`/`CLD_CONTINUED` --
/// with `si_code` and `si_errno` swapped, a real caller reading `si_code` was actually reading this
/// kernel's own always-zero `si_errno` value, so that check silently never matched (a coincidental
/// false-negative, not a crash -- `SI_USER == 0` too, so any earlier test only checking *that*
/// value happened to still pass). Padded to 8-byte alignment, then the `__si_common` union's two
/// sub-unions -- `si_pid`/`si_uid` (the `__piduid`/user-signal-generated shape, the only one this
/// kernel ever actually fills; the `si_timerid`/`si_overrun` alternative in the same union slot is
/// never populated, no real per-process timer identity exists to report) followed by
/// `si_value`/`si_status`+`si_utime`+`si_stime` (also never populated), then padding out to the
/// real, fixed 128-byte `siginfo_t` size shared across every real Linux architecture. Shared by two
/// real consumers -- the `SA_SIGINFO` handler-invocation path (`sys/syscall/mod.rs`'s
/// `deliver_pending_signal`) and `sigtimedwait`/`sigqueue`'s own read/write (`process::signals`) --
/// rather than duplicated a second time, since getting a wire-format struct's exact layout right in
/// two places independently is exactly the kind of divergence risk this codebase's own "verified
/// via a direct probe" rigor exists to avoid.
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct RawSiginfo {
    pub si_signo: i32,
    pub si_errno: i32,
    pub si_code: i32,
    pub _pad0: i32,
    /// `__si_fields.__si_common.__first.__piduid.si_pid` -- real sender identity now (`QueuedSigInfo::pid`),
    /// not the honest-zero placeholder this field used to always be.
    pub si_pid: i32,
    /// `__si_fields.__si_common.__first.__piduid.si_uid` -- same "real now" story as `si_pid` above.
    pub si_uid: i32,
    /// `__si_fields.__si_common.__second.si_value` (`union sigval`, `sival_ptr`-sized) -- real
    /// `sigqueue(2)` payload now (`QueuedSigInfo::value`), not the honest-zero placeholder this
    /// field used to always be.
    pub si_value: u64,
    pub _tail: [u8; 128 - 4 * 4 - 2 * 4 - 8],
}

const _: () = assert!(core::mem::size_of::<RawSiginfo>() == 128);
// SAFETY: integers and a byte array, no padding (the gaps are explicit fields).
unsafe impl crate::memory::usercopy::Pod for RawSiginfo {}

const _: () = assert!(core::mem::size_of::<RawSiginfo>() == 128);

/// Real `sigaltstack(2)` flag bits (`external/mit/musl/include/signal.h`). `SS_ONSTACK` is a
/// read-only status bit a caller can observe but never set (musl's own `sigaltstack()` wrapper
/// already rejects `ss_flags & SS_ONSTACK` client-side before ever issuing the syscall — see
/// `OxideBSD-doc/MISSING_POSIX_SYSCALLS.md`'s own note on this being "only reachable via `sigaltstack()`"
/// the same way `getrandom` is only reachable via `getentropy()`).
pub const SS_ONSTACK: i32 = 1;
pub const SS_DISABLE: i32 = 2;

/// Backing store for `SYS_SIGALTSTACK` (`do_sigaltstack`, `sys/process/signals.rs`) — real POSIX
/// per-process alternate-signal-stack bookkeeping. `SA_ONSTACK` **is** honored by
/// `deliver_pending_signal` (`sys/syscall/mod.rs`) now — a `Handler`-disposition delivery that
/// requests it, with a real stack established here and the process not already executing on one,
/// runs with its stack pointer inside `[sp, sp+size)` instead of the interrupted context's own
/// `user_rsp` (see `process::signals::begin_altstack_if_requested`). `Process::on_altstack`
/// tracks whether a handler is *currently* running on it, so `SS_ONSTACK` read-back and the real
/// "can't change the alt stack while it's active" `EPERM` (`do_sigaltstack`) are both genuine now,
/// not honest-zero placeholders. `Default` is the real POSIX startup state: no alternate stack
/// established (`flags = SS_DISABLE`).
///
/// Copied by `fork` (a real `fork()` duplicates the whole address space, so the alt stack's own
/// address stays valid in the child, same reasoning `cwd`/`brk`/`fs_base` already document); reset
/// to `Default` by `execve` (the old program's address is meaningless in the new image, same
/// reasoning `Process::fs_base` already uses for the identical situation).
#[derive(Clone, Copy)]
pub struct AltStack {
    pub sp: u64,
    pub flags: i32,
    pub size: u64,
}

impl Default for AltStack {
    fn default() -> Self {
        AltStack {
            sp: 0,
            flags: SS_DISABLE,
            size: 0,
        }
    }
}

/// `SYS_TIMER_CREATE`'s max concurrently-armed timers per process (`docs/
/// MISSING_POSIX_SYSCALLS.md`'s pre-reserved batch, items 6-10) -- no live caller in the current
/// roster to size this against (see that doc's own note on the whole POSIX-timer sub-batch), so a
/// small, plausible number rather than real Linux's much larger practical limit. Bumping it later
/// is a pure array-size change with no wire-format implications -- a caller's own opaque `timer_t`
/// is just this array's index.
pub const MAX_POSIX_TIMERS: usize = 8;

/// One `timer_create(2)`-allocated POSIX per-process timer slot -- distinct from the single
/// `ITIMER_REAL`-only `real_timer_deadline`/`real_timer_interval_ticks` pair `do_setitimer` above
/// already owns: a process can hold several of these at once, each independently armed and each
/// free to target any deliverable signal (not just `SIGALRM`). A caller's own opaque `timer_t` is
/// just this slot's index into `Process::posix_timers` -- stable for the timer's whole lifetime,
/// close enough to real Linux's own "small per-process integer" `timer_t` representation that no
/// translation layer is needed.
#[derive(Clone, Copy)]
pub struct PosixTimer {
    /// The `clockid_t` given to `timer_create` (`CLOCK_REALTIME`/`CLOCK_MONOTONIC`/
    /// `CLOCK_PROCESS_CPUTIME_ID`/`CLOCK_THREAD_CPUTIME_ID` -- the latter two share this kernel's
    /// one real per-process CPU-time counter, `Process::cpu_ticks`, same "no real threading-level
    /// distinction" simplification `sys_clock_gettime` already established for those two clockids)
    /// -- remembered so a later `TIMER_ABSTIME` `timer_settime` call knows which clock domain its
    /// absolute timestamp is expressed in, and so `interrupts::timer_interrupt_handler` knows
    /// whether to compare `deadline` against `ticks()` or against `cpu_ticks`.
    pub clockid: u64,
    /// Real signal number (`1..=31`) to raise on expiry, or `0` for `SIGEV_NONE` (armed, but no
    /// notification is ever delivered -- still real POSIX semantics, just polled via
    /// `timer_gettime`/`timer_getoverrun` instead).
    pub signo: u64,
    /// Absolute deadline, `None` while disarmed -- same shape as `real_timer_deadline` above, just
    /// one of several rather than the process's only one. In `interrupts::ticks()` units for a
    /// `CLOCK_REALTIME`/`CLOCK_MONOTONIC` timer, or in `Process::cpu_ticks` units for a
    /// `CLOCK_PROCESS_CPUTIME_ID`/`CLOCK_THREAD_CPUTIME_ID` one -- `clockid` above says which.
    pub deadline: Option<u64>,
    /// Reload value in ticks for a periodic timer; `0` means one-shot -- same convention
    /// `real_timer_interval_ticks` above already uses. This is the value the actual firing logic
    /// (`interrupts::timer_interrupt_handler`) reads -- necessarily lossy at this kernel's fixed
    /// `TIMER_HZ` tick granularity, see `interval_requested` below for the exact value a caller
    /// gets back from `timer_gettime`.
    pub interval_ticks: u64,
    /// The exact `(it_interval_sec, it_interval_nsec)` a caller last passed to `timer_settime` --
    /// reported back verbatim by `timer_gettime`/`timer_settime`'s own `old_value` output, instead
    /// of deriving it from `interval_ticks` (which real Linux/POSIX both document `timer_gettime`
    /// as required to round-trip exactly, but this kernel's fixed `TIMER_HZ=100` (10ms) tick
    /// granularity can only represent to the nearest 10ms -- a caller requesting a sub-tick
    /// interval like 2ms used to get back a lossy, rounded-up value instead of what it actually
    /// asked for, found live via `timer_gettime/1-4.c`). `it_value`/the remaining time still has to
    /// be genuinely tick-derived (there's no "exact remaining time" to store verbatim), only the
    /// interval itself -- a fixed, caller-supplied constant -- benefits from being remembered
    /// exactly rather than reconstructed.
    pub interval_requested: (i64, i64),
    /// Live wall-clock `(tv_sec, tv_nsec)` target -- `Some` only for a timer armed via
    /// `TIMER_ABSTIME` against `CLOCK_REALTIME`, `None` otherwise (including once such a timer has
    /// fired once -- a periodic reload falls back to `deadline`/`interval_ticks` alone, real
    /// per-reload wall-clock tracking not needed by any real caller here). Checked by
    /// `interrupts::timer_interrupt_handler` *instead of* `deadline` when present: a fresh
    /// `rtc::unix_epoch_now_precise()` comparison every tick, rather than a tick count baked in
    /// once at `timer_settime` time, is what lets a later `clock_settime(CLOCK_REALTIME, ...)`
    /// correctly delay or hasten this timer's firing with zero extra bookkeeping on the
    /// `clock_settime` side -- closes `clock_settime/4-1.c`.
    pub realtime_target: Option<(i64, i64)>,
    /// `timer_getoverrun`'s backing store: how many additional expirations this timer has hit
    /// while its previous expiry's signal was still pending (undelivered) -- resets to `0` the
    /// moment a fresh (not-already-pending) expiry sets the pending bit again. A real, if
    /// simplified, overrun count matching this kernel's already-simple `SIGALRM`-via-
    /// `pending_signals` delivery model, not real Linux's own siginfo-attached per-expiry
    /// accounting. **Known, accepted gap**: two timers sharing the same `signo` can't be told
    /// apart by this bookkeeping, since both would observe the same process-wide pending bit --
    /// no live caller to exercise this today (see `OxideBSD-doc/MISSING_POSIX_SYSCALLS.md`).
    pub overrun: u32,
    /// Real, non-tick-quantized nanosecond deadline -- populated **only** for a *relative*-mode
    /// (`flags == 0`, not `TIMER_ABSTIME`) `CLOCK_REALTIME`/`CLOCK_MONOTONIC` timer when a real
    /// ACPI HPET was found this boot (`cpu::hpet::now_ns()` returns `Some`); `None` in every other
    /// case (a cputime clockid, a `TIMER_ABSTIME` arm -- `realtime_target` above already owns that
    /// case's own correct `clock_settime`-retargeting story, deliberately untouched -- or no real
    /// HPET present), which all fall back to the existing tick-based `deadline`/`interval_ticks`
    /// pair exactly as before. `interrupts::timer_interrupt_handler` checks this field first, and
    /// when `Some`, computes real elapsed-nanosecond `overrun` counts by exact division/catch-up
    /// (real Linux's own `hrtimer_forward()` technique) rather than needing one real interrupt per
    /// interval -- see `cpu::hpet`'s own module doc comment for why this kernel never wires HPET
    /// up as an interrupt source at all. Closes `timer_getoverrun/2-2,2-3.c`.
    pub deadline_ns: Option<u64>,
    /// The real `it_interval` in nanoseconds, verbatim (no tick rounding) -- paired with
    /// `deadline_ns` above, `0` meaning one-shot (same convention `interval_ticks` already uses).
    pub interval_ns: u64,
}

/// `SA_NODEFER` -- the one `sa_flags` bit `deliver_pending_signal`'s own mask computation
/// consults (real Linux/x86_64 value; every other flag, `SA_RESTART` included, is accepted but has
/// no observable effect on this kernel -- there's no blocking-syscall-restart machinery to hook it
/// into).
const SA_NODEFER: u64 = 0x40000000;
/// Restart a system call the handled signal interrupted, rather than fail it with `EINTR`.
pub(crate) const SA_RESTART: u64 = 0x10000000;
/// `SA_SIGINFO` (real Linux/x86_64 value) -- consulted by `deliver_pending_signal`
/// (`sys/syscall/mod.rs`) to decide whether to invoke the handler as a real 3-argument
/// `void (*)(int, siginfo_t *, void *)` (constructing a real `siginfo_t`/`ucontext_t` on the
/// handler's own stack frame) or the plain 1-argument `void (*)(int)` form. See that function's
/// own doc comment for what is and isn't faithfully populated.
pub(crate) const SA_SIGINFO: u64 = 0x00000004;
/// `SA_ONSTACK` (real Linux/x86_64 value) -- consulted by `deliver_pending_signal` to decide
/// whether a `Handler`-disposition delivery runs on the process's own alternate signal stack
/// (`Process::altstack`) instead of the interrupted context's live `user_rsp`. See
/// `process::signals::begin_altstack_if_requested`'s own doc comment for the real POSIX
/// eligibility rules (a real alt stack must actually be established, and the process must not
/// already be executing on it).
pub(crate) const SA_ONSTACK: u64 = 0x08000000;
/// `SA_NOCLDWAIT` (real Linux/x86_64 value, matches musl's `bits/signal.h`) -- consulted by
/// `process::lifecycle::terminate_process` to decide whether an exiting child is auto-reaped
/// (real POSIX: never left as a wait4-visible zombie at all) instead of the normal `Zombie` state
/// a plain `wait4` reaps later.
pub(crate) const SA_NOCLDWAIT: u64 = 2;
/// `SA_NOCLDSTOP` (real Linux/x86_64 value, matches musl's `bits/signal.h`) -- consulted by
/// `process::signals::notify_parent_sigchld` to suppress `CLD_STOPPED` generation specifically
/// (real POSIX: this flag only affects the stop transition, not exit/continue).
pub(crate) const SA_NOCLDSTOP: u64 = 1;
/// What `default_disposition` says happens to a signal nothing has installed a handler for (or
/// that's been explicitly reset to `SIG_DFL`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum DefaultDisposition {
    Terminate,
    /// Terminate, leaving a core (`kern::kern_core`): POSIX's "A" action.
    Core,
    Ignore,
    /// Real `SIGSTOP`/`SIGTSTP` job-control stop -- see `ProcState::Stopped`'s own doc comment.
    Stop,
}

/// Real POSIX default dispositions for the signals this ABI recognizes (`1..=31`) -- this kernel
/// dumps core for POSIX's "A" signals when the process kills itself with one (`Core`).
/// `SIGSTOP`/`SIGTSTP` now get a real `Stop` outcome (see `ProcState::Stopped`) rather than the
/// `Ignore` this used to collapse them to before real job control existed; `SIGTTIN`/`SIGTTOU`
/// stay `Ignore` (no real background-terminal-I/O-stop model here -- only `SIGINT`/`SIGTSTP` are
/// ever actually delivered to a foreground group, see `interrupts::keyboard_interrupt_handler`).
/// `SIGCONT` also stays `Ignore` here: waking a `Stopped` target is handled as a pre-dispatch step
/// at every call site *before* this function is even consulted (see `do_kill`/
/// `signal_foreground_group`'s own doc comments) -- a `SIGCONT` that reaches this function at all
/// (self-signal, or a target that wasn't actually stopped) really does just mean "ignore" by
/// default, matching real POSIX. Real-time signals (`SIGRTMIN..=SIGRTMAX`) fall through to the
/// catch-all `Terminate` arm below, matching real POSIX's own RT-signal default -- none of the
/// named constants matched above are ever in that range.
fn default_disposition(sig: u64) -> DefaultDisposition {
    match sig {
        // POSIX: the four job-control stop signals (TTY.md §5.3).
        SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU => DefaultDisposition::Stop,
        SIGCHLD | SIGCONT | SIGURG | SIGWINCH | SIGIO => DefaultDisposition::Ignore,
        // POSIX's "A" signals: abnormal termination with a core.
        SIGQUIT | SIGILL | SIGTRAP | SIGABRT | SIGBUS | SIGFPE | SIGSEGV | SIGSYS | SIGXCPU | SIGXFSZ => {
            DefaultDisposition::Core
        }
        _ => DefaultDisposition::Terminate,
    }
}
/// `take_deliverable_signal`'s own result -- what `deliver_pending_signal`
/// (`sys/syscall.rs`) should actually do about the signal it picked.
pub(crate) enum SignalDelivery {
    /// Terminate the process with this exit code: the signal, as `wait(2)`'s status encodes a
    /// signal death.
    Terminate(i32),
    /// Terminate, writing a core first (`kern::kern_core`): the signal.
    Core(u64),
    /// Real self-targeted `SIGSTOP`/`SIGTSTP` (default disposition) -- payload is the stopping
    /// signal. Only reachable via a self `kill(getpid(), SIGSTOP/SIGTSTP)`; the interactive
    /// Ctrl+Z path (`interrupts::keyboard_interrupt_handler` -> `signal_foreground_group`) always
    /// targets a *different*, not-currently-running process, so it goes through `do_kill`'s own
    /// cross-process `Action::Stop` arm instead of this one. See `process::do_stop_self`.
    Stop(u64),
    /// Redirect the live frame into this handler.
    Handler {
        signum: u64,
        handler: u64,
        restorer: u64,
        /// The blocked-signal mask to install (on top of whatever's already blocked) for the
        /// duration of the handler -- `action.mask` plus the signal's own bit, unless
        /// `SA_NODEFER` was set.
        mask_to_add: u64,
        /// The installed `sa_flags`, forwarded so `deliver_pending_signal` can check
        /// `SA_SIGINFO` without a second table lookup.
        flags: u64,
        /// Real sender identity/payload for this exact signal, snapshotted at the moment it was
        /// picked as deliverable (`Process::pending_siginfo`) -- what the `SA_SIGINFO` case's own
        /// constructed `siginfo_t` (`RawSiginfo`) now populates `si_pid`/`si_uid`/`si_value`/
        /// `si_code` from, in place of the honest zeros this used to always report.
        siginfo: QueuedSigInfo,
    },
}
/// A process's own kernel stack, with an unmapped guard region below it (`memory::kstack`).
/// Page-aligned, which covers the 16-byte alignment `context_switch::SwitchFrame` needs.
struct KernelStack(memory::kstack::GuardedStack);

impl KernelStack {
    /// `Err(())` on real allocation failure -- **not** a panic. A single userspace process
    /// legitimately creating many live threads/children at once (a real, if extreme, POSIX use
    /// case -- e.g. the Open POSIX Test Suite's own `pthread_cond_broadcast/1-2.c`, which creates
    /// up to `MAX_THREAD_CHILDREN = 10000` real threads all blocked on one condvar
    /// simultaneously) can genuinely exhaust physical memory; real `fork()`/`clone(2)`
    /// hitting that must return real `ENOMEM` to the one caller that asked for one more process/
    /// thread than the system can currently provide, not take down every other, unrelated process
    /// on the machine. `do_fork_from_current`/`do_clone` (`sys/process/lifecycle.rs`) propagate
    /// this as `Err(ENOMEM)`; `spawn`'s own boot-time call site still panics on failure -- there is
    /// no caller to report an errno to that early, and no recovery from pid 1 itself failing to
    /// start.
    fn new() -> Result<Self, ()> {
        memory::kstack::GuardedStack::new(kernel_stack_size()).map(KernelStack)
    }

    fn top(&self) -> VirtAddr {
        self.0.top()
    }
}

/// One entry of `Process::signal_stack` — see that field's own doc comment for the real
/// signal-stack design this backs.
#[derive(Clone, Copy)]
pub(crate) struct SignalStackFrame {
    /// The interrupted context's x87 and SSE state, which the handler starts without and
    /// `sigreturn` puts back. Kept here, not on the user stack: `FXRSTOR` of a forged image
    /// could fault in ring 0.
    pub(crate) fpu: crate::cpu::fpu::FxSaveArea,
    /// The interrupted context to resume into once this entry is popped (`sigreturn`) — either
    /// the original pre-signal userspace state, or (for a chained delivery) the state the *next
    /// outer* handler was itself about to resume into.
    pub(crate) saved: SyscallFrame,
    /// `blocked_signals`'s value from just before this entry's own handler was entered —
    /// restored by `take_signal_saved_frame` alongside `saved` above.
    pub(crate) blocked_before: u64,
    /// Whether *this* delivery ran on `Process::altstack` (`SA_ONSTACK` requested, a real alt
    /// stack enabled, and the process wasn't already on it) — `take_signal_saved_frame` clears
    /// `Process::on_altstack` when popping an entry with this set, matching real POSIX: the alt
    /// stack is "active" for exactly the duration of the handler(s) actually running on it.
    pub(crate) used_altstack: bool,
    /// Real, live user-stack address of the `ucontext_t` `deliver_pending_signal` built for this
    /// delivery -- `0` for a non-`SA_SIGINFO` handler (no ucontext was ever constructed, nothing
    /// to read back). **Load-bearing, not just informational**: real `sigreturn(2)` restores
    /// machine state from *this* structure -- the exact one the handler's own third argument
    /// pointed at, which the handler is fully entitled to have modified (`uc_mcontext.gregs[...]`)
    /// before returning via its real POSIX restorer. `do_sigreturn` used to only ever restore its
    /// own internally-stashed pre-handler `saved` frame above, silently discarding *any*
    /// modification a handler made to its own ucontext -- invisible for the overwhelming majority
    /// of handlers (which never touch it and just expect the interrupted code to resume exactly as
    /// it was), but a real, load-bearing technique for real, unmodified musl's own deferred
    /// `pthread_cancel()`: `cancel_handler` (`external/mit/musl/src/thread/pthread_cancel.c`)
    /// redirects `uc->uc_mcontext.MC_PC` to its own `__cp_cancel` stub when the interrupted PC
    /// falls inside a real cancellation point, expecting that redirect to actually take effect on
    /// return. Without reading it back, the thread resumed at the *original* interrupted RIP every
    /// time instead -- which, for a real cancellation-point PC, re-triggers the exact same signal
    /// delivery from scratch, over and over, forever (found live via `pthread_join/3-1.c`'s real
    /// hang: `SYS_SIGRETURN` genuinely firing thousands of times with an identical restored RIP,
    /// confirmed via direct kernel-side tracing before this fix, not guessed).
    pub(crate) ucontext_addr: u64,
}

/// State shared by every thread in a POSIX thread group (`CLONE_THREAD`): a write from one
/// thread (`chdir`, `setuid`, `sigaction`) is visible to every sibling sharing the same
/// `Arc<Mutex<..>>`. `spawn`/`fork` build a fresh one; `do_clone` shares the caller's.
///
/// The memory bookkeeping (`brk`, the `mmap` region lists, memory locks, `wx_allowed`, SysV shm
/// attachments) is not here: it belongs to the address space (`mm::VmState`), so a vfork child,
/// which borrows its parent's page tables but is a process of its own, shares it too.
///
/// **Lock-ordering rule**: always lock `PROCESS_TABLE` first if both locks are needed, this
/// `Mutex` second — and never hold this lock across `scheduler::schedule()`. Same discipline
/// `PROCESS_TABLE` itself already follows.
pub struct ThreadGroupShared {
    /// The working directory: a vnode this holds a use reference to (`kern::vfs_subr`), or 0 for
    /// the system's root directory, which needs none (it's never released).
    pub cwd: u64,
    /// The root directory (`chroot(2)`), as `cwd`: 0 for the system's root.
    pub root: u64,
    pub umask: u32,
    /// Real, effective and saved IDs and supplementary groups (`identity::Cred`).
    pub cred: identity::Cred,
    /// Indexed `1..=64` (index `0` unused) -- see `SigAction`'s own doc comment. **Lives here, not
    /// on `Process`, because real POSIX signal disposition is a property of the whole process,
    /// shared by every thread** -- `sigaction()` called on any one `CLONE_THREAD` sibling must be
    /// visible to every other sibling and to whichever one a signal actually lands on. **A real,
    /// found-live bug this fixed**: before this field moved here, each thread (each separate
    /// `Process` table entry sharing a `tgid`) had its own fully independent `sigactions` copy --
    /// installing a handler on one thread never took effect for signals delivered to a sibling.
    /// Found via `pthread_cancel/5-2.c`: real, unmodified musl's own `init_cancellation()`
    /// (`external/mit/musl/src/thread/pthread_cancel.c`) installs `SIGCANCEL`'s handler on whichever
    /// thread happens to call `pthread_cancel()` first, then `pthread_kill()`s the *target* thread
    /// -- which, with a per-thread `sigactions`, still had `SIG_DFL` for `SIGCANCEL`, so the target
    /// was unconditionally terminated (`CRASH(161)` = `128 + SIGCANCEL`) instead of the handler ever
    /// running. Real `fork()` semantics unaffected by this move: `do_fork_from_current` still builds
    /// a genuinely fresh `ThreadGroupShared` (copying this field's *value* from the parent's, not
    /// `Arc::clone`ing it) since a forked child is a real, independent process, never a thread
    /// sibling — only `do_clone`'s own pre-existing `Arc::clone(&caller.shared)` for real
    /// `CLONE_THREAD` sharing needed no change at all to pick this field up automatically.
    pub sigactions: [SigAction; (SIGRTMAX + 1) as usize],
    /// The OOM killer's adjustment (OxideBSD-doc `COW.md` §6.3), `-1000..=1000`: the process's
    /// private pages are weighted by `(1000 + oom_adj) / 1000` when choosing a victim, and `-1000`
    /// is never chosen. Inherited across fork and exec; set by `procctl(2)` (`kern::kern_procctl`).
    pub oom_adj: i16,
}

impl Drop for ThreadGroupShared {
    /// The last thread of the group is gone: its directories' references go too, through the
    /// deferred queue, since this runs wherever the last `Arc` drops (under the process table's
    /// lock, as a process is reaped).
    fn drop(&mut self) {
        for vp in [self.cwd, self.root] {
            if vp != 0 {
                crate::kern::vfs_subr::vrele_deferred(vp as *mut vfs_if::Vnode);
            }
        }
    }
}

pub struct Process {
    pub pid: Pid,
    /// The real POSIX thread-group id: `getpid()` returns this, not `pid` directly. Equal to
    /// `pid` for every process today — this kernel has no real thread creation yet (`CLONE_THREAD`
    /// is unimplemented, see `OxideBSD-doc/MISSING_POSIX_SYSCALLS.md`'s `pthread_create` row), so every
    /// schedulable entity is still its own thread group of one. `spawn`/`fork` both set this to the
    /// process's own freshly allocated `pid` (a forked child is a real POSIX *process*, not a
    /// thread — it gets its own tgid, never inherits the parent's); `execve` leaves it untouched
    /// (real `execve()` doesn't change the caller's pid or tgid). Once a real `clone(2)` handler
    /// exists, a `CLONE_THREAD` child will inherit the parent's `tgid` here instead of getting a
    /// fresh one — the one line this field exists to make possible. `gettid()` needs no kernel
    /// change to go with this: it already returns the real per-thread `pid` via
    /// `sys_set_tid_address`'s existing return value, cached client-side in musl's own TCB.
    pub tgid: Pid,
    pub parent: Option<Pid>,
    pub children: Vec<Pid>,
    pub state: ProcState,
    /// `None` only for a `ProcState::Zombie` whose frames have already been reclaimed (either at
    /// real exit time or by an earlier `wait4` reap) -- every other state always has `Some`. Real
    /// POSIX zombie semantics: once a process has exited, only a small exit-status stub needs to
    /// survive until some parent's `wait4` reaps it, not its entire memory image. Kept as an
    /// `Option` on the live field (not removed from the table immediately) specifically so a
    /// `wait4`-reapable zombie can still report real exit status/rusage after its own memory is
    /// already gone -- see `process::scheduler::ReapKind::TeardownOnly`'s own doc comment for why
    /// this split matters (a real kernel OOM otherwise, found live via the POSIX conformance
    /// pilot's own full corpus: nothing in this codebase ever reparents an orphan to a pid-1
    /// "init", so any zombie whose real parent already exited is *never* reaped by anyone, and
    /// used to pin its entire address space's physical frames for the rest of the boot).
    pub address_space: Option<AddressSpace>,
    #[allow(dead_code)] // kept alive for its Drop impl; never read after construction
    kernel_stack: KernelStack,
    pub kernel_stack_top: VirtAddr,
    /// Saved outgoing RSP for `context_switch::switch_context`, valid only while
    /// `state != Running` (i.e. only while this process isn't the one currently executing).
    pub rsp: u64,
    /// Consulted only by `spawn_trampoline_inner`, the first time a never-run process starts.
    pub entry_point: VirtAddr,
    /// Despite the name, this is the *initial `RSP`* the process starts running with — the
    /// `user_stack::build`-computed address of the argc/argv/envp/auxv image's own start, not the
    /// bare top of the mapped stack region (`process::USER_STACK_TOP`). Handed straight to
    /// `usermode::jump_to_usermode`/`syscall::redirect_frame` as the stack pointer.
    pub user_stack_top: VirtAddr,
    /// Real `CLONE_THREAD`-shared state: `cwd`, `root`, `umask`, `cred`, `sigactions` —
    /// see `ThreadGroupShared`'s own doc comment for why these moved
    /// out of `Process` itself and into one `Arc<Mutex<..>>` every thread in a real thread group
    /// shares. Every process today is still its own thread group of one (`spawn`/`fork` both build
    /// a fresh, independent `Arc` here), so this is purely a storage-location change until
    /// `process::lifecycle::do_clone` starts sharing it via `Arc::clone`.
    pub shared: Arc<Mutex<ThreadGroupShared>>,
    /// This process's own `IA32_FS_BASE` value (see `SYS_SET_FS_BASE`), restored into the real MSR
    /// on every context switch into this process (`scheduler::activate_and_prepare`) — `IA32_FS_BASE`
    /// is a single global MSR, not something `context_switch::switch_context` saves/restores the
    /// way it does `RSP`/callee-saved GPRs, so without this every musl-linked process (which uses
    /// `%fs`-relative TLS, including the stack-protector canary check at `%fs:0x28`) would silently
    /// clobber every *other* process's TLS base the instant it set its own. A real, previously-
    /// latent bug: never surfaced by `true`/`echo`/`cat`/`musl-smoke` (each run directly by `stsh`,
    /// which isn't musl-linked and never touches `%fs` itself, and none of them survives long enough
    /// for a *different* still-running musl-linked process to resume and read a stale value) --
    /// only found once `sh` (BusyBox's `hush`, itself musl-linked) forked and `execve`'d another
    /// musl-linked child and then kept running *after* that child exited: `hush`'s own next
    /// stack-protector check read through the dead child's own leftover `FS_BASE`, page-faulting on
    /// whatever happened to be at that address in `hush`'s own (unrelated) address space. Starts at
    /// `0` for a freshly spawned/`execve`'d process (no TLS set up yet); a forked child inherits the
    /// parent's live value (real `fork()` semantics — TLS state is copied, not reset).
    /// `ticks()` when this process was created (`fork`, `clone` or the kernel's `spawn`), for
    /// `/proc/<pid>/stat`'s start time (field 22): sudo-rs ties a timestamp record to a session
    /// leader's start time (`OxideBSD-doc/SUDO.md` §5.3.1). `execve` keeps it.
    pub start_ticks: u64,
    pub fs_base: u64,
    /// Real `CLONE_CHILD_CLEARTID` support (`process::lifecycle::do_clone`'s own `ctid` argument)
    /// — `0` doubles as "never set", same convention `cwd`/`root` already use. Real musl
    /// `pthread_create()` sets this to `&__thread_list_lock`, not (as the name might suggest) a
    /// `tid`-reporting mechanism `pthread_join` itself needs — `pthread_join`'s own real
    /// completion signal is pure userspace futex logic against `detach_state`, no kernel help
    /// needed there at all. What genuinely *does* need this: `__pthread_exit`'s own comment in
    /// `external/mit/musl/src/thread/pthread_create.c` explains that `__thread_list_lock`'s release
    /// is deliberately never visible until *after* the exiting thread's real `SYS_exit` — done via
    /// this exact real Linux kernel mechanism, not a plain userspace unlock — found live: an
    /// earlier version of `do_clone` read and discarded `ctid` entirely (this ABI's own planning
    /// notes had concluded, incorrectly, that no `clone(2)`-created thread ever depends on
    /// `CLONE_CHILD_CLEARTID` — true for `pthread_join`'s own mechanism, false for `__tl_lock`'s).
    /// `process::lifecycle::terminate_process` is where the real write-zero-and-wake actually
    /// happens, at real per-thread exit time — see that function's own doc comment. Not copied by
    /// `fork` (a forked child was never itself the target of a `clone(2)` call); untouched by
    /// `execve` (irrelevant to what `do_clone` set it to, but harmless either way since only
    /// `terminate_process`'s own exit-time check ever reads it, and a real `execve()`'d image was
    /// never itself created via `clone(2)` either).
    pub clear_child_tid: u64,
    /// Bitmask, bit `N-1` = signal `N` is pending delivery. Set by `do_kill`; drained by
    /// `take_deliverable_signal` (called once, at the tail of every completed syscall — see
    /// `sys/syscall.rs`'s `deliver_pending_signal`).
    pub pending_signals: u64,
    /// Bitmask, bit `N-1` = signal `N` is currently blocked (won't be delivered even if pending,
    /// until unblocked) — set by `SYS_SIGPROCMASK`, and temporarily grown by
    /// `stash_signal_context` for the duration of a handler's own execution (restored by
    /// `take_signal_saved_frame` on `sigreturn`).
    pub blocked_signals: u64,
    /// A real signal stack, not a single snapshot: each `Handler`-disposition delivery pushes one
    /// entry (`stash_signal_context`), and each `sigreturn` (`take_signal_saved_frame`) pops
    /// exactly one, restoring its `saved` frame and `blocked_before` mask. Empty whenever this
    /// process isn't currently inside any signal handler. A second signal becoming deliverable
    /// while one or more handlers are already running (e.g. several more instances of an
    /// already-queued RT signal, or a different signal unblocked mid-chain) pushes a further
    /// entry and chains straight into another handler invocation instead of resuming user code —
    /// see `sys/syscall/mod.rs`'s `deliver_pending_signal`/`do_sigreturn` for how the chain is
    /// driven. Real POSIX doesn't bound nesting depth either; this only ever grows as large as
    /// the number of signal instances genuinely pending at once, itself bounded by
    /// `Process::rt_queue`'s own fixed capacity for RT signals and the bitmask collapse for
    /// standard ones.
    pub(crate) signal_stack: Vec<SignalStackFrame>,
    /// `SYS_SIGALTSTACK`'s backing store — see `AltStack`'s own doc comment for the real
    /// semantics and fork/execve treatment.
    pub altstack: AltStack,
    /// Whether a signal handler is *currently* executing on `altstack` — set by
    /// `process::signals::begin_altstack_if_requested`, cleared by `take_signal_saved_frame` when
    /// the `SignalStackFrame` that set it is popped (`sigreturn`). Not inherited by `fork`/`clone`
    /// (starts `false`, same "no meaningful in-progress-handler state to carry over" reasoning
    /// applied elsewhere in this file — no live test forks from inside an on-stack handler); reset
    /// to `false` by `execve` alongside `altstack` itself.
    pub on_altstack: bool,
    /// Real `(rip, rsp, rflags)` of a ring-3 instruction `interrupts::timer_interrupt_handler`
    /// diverted away from to force real signal delivery, or `None` for the ordinary case (a
    /// page-fault-triggered or syscall-dispatch-tail-triggered delivery, where the live
    /// `SyscallFrame`'s own `rcx`/`r11`/`user_rsp` are already exactly right). `syscall::
    /// deliver_pending_signal`'s `SYS_FAULT_PUMP` entry consumes this (clearing it) to make the
    /// *real* interrupted point the resume target -- not the trampoline's own internal `syscall`
    /// instruction -- when a process was redirected here purely because it wasn't making any
    /// syscalls of its own (a tight, purely userspace-computational loop, e.g. `pthread_atfork/
    /// 3-3.c`'s own worker thread) and so would otherwise never notice a pending signal at all.
    /// Never observed by anything else -- always consumed on the very next kernel entry after
    /// being set (the redirect that sets it also overwrites `instruction_pointer`, guaranteeing
    /// that), so `fork`/`clone`/`execve` never see it non-`None`; not inherited regardless, same
    /// "no meaningful in-progress-handler state to carry over" reasoning `on_altstack` above
    /// already establishes.
    pub preempted_resume: Option<(u64, u64, u64)>,
    /// Inside a system call (set at dispatch, cleared after its signal delivery): the kernel
    /// stack holds live frames that own things (heap vectors, vnode references, locks), so a
    /// fatal signal can't just mark the process dead where it sleeps (CLEANUP.md §3).
    pub in_syscall: bool,
    /// A fatal signal or `exit_group` from another process caught this one inside a system call:
    /// the exit status it must die with. The sleep sites treat it as an interrupting signal (the
    /// call returns `EINTR` and unwinds), and the process ends itself at the call's exit
    /// (`syscall::deliver_pending_signal`). `doomed_at` is the tick it was set, for the timer's
    /// backstop: one that hasn't unwound after `DOOM_GRACE_TICKS` is ended where it sleeps.
    pub doomed: Option<i32>,
    pub doomed_at: u64,
    /// Recent CPU use, for the time-sharing priority (`sched_4bsd`): one unit per clock tick run,
    /// decaying once a second. Starts at 0, for spawn and fork alike.
    pub estcpu: u32,
    /// This process's process-group ID — an ordinary `Pid`, not a distinct namespace (real POSIX
    /// process groups are just pids reinterpreted). Persisted/restored per process on
    /// `fork`/`spawn` exactly like `cwd`/`fs_base`/`brk` already are. A freshly `spawn`ed process
    /// (pid 1 today — no parent to inherit a group from) becomes its own group leader
    /// (`pgid == pid`), matching real init/session-leader convention; a forked child inherits the
    /// parent's live `pgid` (real `fork()` semantics — a child stays in its parent's group until it
    /// calls `setpgid` itself). `do_execve` deliberately leaves this untouched, same reasoning as
    /// `cwd` — real `execve()` preserves the caller's process group.
    pub pgid: Pid,
    /// This process's session ID — same "ordinary `Pid`, not a distinct namespace" shape as `pgid`.
    /// A freshly `spawn`ed process becomes its own session leader (`sid == pid`), same as `pgid`;
    /// a forked child inherits the parent's live `sid` unchanged (real `fork()` semantics — a child
    /// stays in its parent's session until it calls `setsid` itself, and `setsid` itself refuses a
    /// caller that's already a process-group leader — see `do_setsid`). `do_execve` leaves this
    /// untouched, same reasoning as `cwd`/`pgid`. Paired with `stdin::CONTROLLING_SESSION` (a
    /// single global, not a per-session table — this kernel has exactly one real console/tty, so
    /// "which session owns the controlling tty" only ever needs one slot, the same simplification
    /// already accepted for `stdin::TERMIOS`).
    pub sid: Pid,
    /// Executable basename (no path, no parens) — populated by `do_execve`/`spawn`, copied
    /// verbatim by `fork` (real `fork()` semantics: a child keeps its parent's `comm`/`cmdline`
    /// until it execs its own). Backs `/proc/[pid]/stat`'s `(comm)` field and `status`'s `Name:`.
    pub comm: Vec<u8>,
    /// Real `/proc/[pid]/cmdline` wire format: each `argv` entry followed by one NUL byte, no
    /// trailing separator beyond that. Same copy-on-fork/reset-on-exec semantics as `comm`.
    pub cmdline: Vec<u8>,
    /// `/proc/[pid]/environ`: the environment `execve` gave the program, in `cmdline`'s format.
    /// Readable by the process's own user and root only (`procfs::oxidebsd_proc_environ`).
    pub environ: Vec<u8>,
    /// `SYS_SETITIMER`'s `ITIMER_REAL` state (`do_setitimer`/`do_getitimer`) — the absolute
    /// `interrupts::ticks()` deadline this process's next `SIGALRM` fires at, `None` while
    /// disarmed. Checked by `interrupts::timer_interrupt_handler` alongside its existing
    /// `BlockReason::Sleeping` scan. Real `alarm(2)` is musl's own `setitimer()` wrapper (see
    /// `external/mit/musl/src/unistd/alarm.c`) — no separate kernel mechanism needed for it.
    /// **Not inherited by `fork`** (`None`/`0` in a freshly forked child) — matches real POSIX
    /// itimer semantics (a child starts with its own disarmed timer, unlike `cwd`/`brk`/`fs_base`,
    /// which *are* copied). `do_execve` leaves both fields untouched (preserved, like `cwd`/`pgid`
    /// — real `execve()` doesn't reset a pending itimer).
    pub real_timer_deadline: Option<u64>,
    /// Reload value in ticks for a periodic (`it_interval != 0`) real-timer; `0` means one-shot —
    /// the expiry handler clears `real_timer_deadline` instead of rearming it. Meaningless while
    /// `real_timer_deadline` is `None`.
    pub real_timer_interval_ticks: u64,
    /// `SYS_TIMER_CREATE`-allocated slots (batch items 6-10, `OxideBSD-doc/MISSING_POSIX_SYSCALLS.md`) —
    /// `None` = free slot; see `PosixTimer`'s own doc comment. Checked by
    /// `interrupts::timer_interrupt_handler` alongside the `real_timer_deadline` scan just above.
    /// **Not inherited by `fork`, disarmed and deleted by `execve`** — real POSIX semantics
    /// (`timer_create(2)`'s own NOTES section: "not inherited... disarmed and deleted during
    /// execve(2)"), the same "starts fresh" story `real_timer_deadline` already tells for `fork`
    /// — though unlike that field, `execve` resets this one too (matching `altstack`'s own reset):
    /// a POSIX timer's whole purpose, notifying the very program that created it, means nothing to
    /// the new image.
    pub posix_timers: [Option<PosixTimer>; MAX_POSIX_TIMERS],
    /// `getrlimit`/`setrlimit`'s limits, one `(rlim_cur, rlim_max)` pair per `RLIMIT_*` resource
    /// (`limits::initial_rlimits`). Per process: `prlimit64` sets them on every thread of the
    /// group. Kept by `fork` and `execve`. Enforced: `STACK`, `DATA`, `FSIZE`, `NPROC`, `NOFILE`,
    /// `MEMLOCK`, `AS` (`limits.rs`, `mm.rs`); `CORE`, `CPU` and `RSS` are stored only (`CLEANUP.md` §3).
    pub rlimits: [(u64, u64); 16],
    /// `setpriority`/`getpriority`'s nice value, `-20..=20` (the BSDs' `PRIO_MIN..=PRIO_MAX`), 0
    /// by default: part of the time-sharing priority (`sched_4bsd::usrpri`). Copied by `fork`;
    /// kept by `execve`.
    pub nice: i32,
    /// `sched_setscheduler`'s policy (`SCHED_OTHER` by default). With `sched_priority` above 0,
    /// `SCHED_FIFO` and `SCHED_RR` run before every time-sharing thread (`sched_4bsd::key`).
    /// Copied by `fork`; kept by `execve`.
    pub sched_policy: i32,
    /// `struct sched_param`'s `sched_priority`, 0 by default: a real-time thread's rank. Copied by
    /// `fork`; kept by `execve`.
    pub sched_priority: i32,
    /// Set when this process transitions into `ProcState::Stopped` (real `SIGSTOP`/`SIGTSTP`),
    /// cleared once a parent's `wait4(WUNTRACED)` observes it — the real POSIX "report a stop
    /// once" contract. Also cleared the moment a `SIGCONT` resumes this process (a deliberate
    /// simplification from real Linux, which would still let a parent observe the stop after the
    /// fact even post-resume): `ProcState::Stopped`'s payload -- the only place the stopping
    /// signal number is stored -- is gone the instant `state` flips back to `Ready`, so reporting
    /// a stop after resume would need a second field just to remember which signal it was. Not
    /// worth it for a real practical shell's own polling cadence (`hush`'s own `checkjobs()`
    /// only reaches `fg`/`bg`'s `SIGCONT` after the user has already seen the job listed as
    /// stopped). Not copied by `fork` (a freshly forked child is never born stopped); not touched
    /// by `execve`.
    pub stop_notify_pending: bool,
    /// Set when a `SIGCONT` actually resumes this process from `Stopped` -- same "report once,
    /// cleared by a matching `wait4(WCONTINUED)`" shape as `stop_notify_pending` above. Not copied
    /// by `fork`; not touched by `execve`.
    pub cont_notify_pending: bool,
    /// `SYS_SIGSUSPEND`'s own transient handoff -- the mask to restore once `do_sigsuspend`'s
    /// temporarily-swapped-in mask has done its job (see that function's own doc comment for why
    /// the restore can't happen inside `do_sigsuspend` itself). `Some` only for the brief window
    /// between `do_sigsuspend` returning `Err(EINTR)` and `deliver_pending_signal` consuming it,
    /// both within the same `syscall_dispatch` call -- never observable at a `fork`/`execve`
    /// boundary (no other syscall can be issued by this process in between), so both just start a
    /// fresh child/keep it `None` rather than threading it through either constructor's own
    /// parent-state tuple.
    pub sigsuspend_restore_mask: Option<u64>,
    /// Real SysV `SEM_UNDO` bookkeeping (`crate::fs::sysv_sem`) -- one accumulated adjustment per
    /// `(semid, semnum)` this process has ever `semop`'d with `SEM_UNDO` set, applied (added back)
    /// automatically on process termination (`terminate_process`, before the table lock is taken --
    /// see that function's own doc comment on why) and cleared afterward. Real POSIX semantics:
    /// **not inherited by `fork`** (a child starts with its own empty undo list -- real Linux's
    /// `semadj` is `fork`-local); **preserved across `execve`** (untouched here since `do_execve`
    /// mutates the live `Process` in place and never assigns this field, the same "leave it alone"
    /// treatment `cwd`/`pgid`/`rlimits` already get).
    pub sysv_sem_undo: Vec<(i32, u16, i32)>,
    /// Real per-standard-signal-number sender identity/payload, indexed `1..=34` same as
    /// `sigactions` (index `0` unused) -- see `QueuedSigInfo`'s own doc comment. Not copied by
    /// `fork` (a forked child starts with `pending_signals == 0` too, so there's nothing
    /// meaningful to carry over); untouched by `execve` (same "leave it alone" treatment
    /// `pending_signals`/`blocked_signals` already get there). Real-time signals use `rt_queue`
    /// below instead -- this array is never indexed past `34` (`record_pending`'s own `sig >=
    /// SIGRTMIN` branch diverts anything `35` or above to `rt_queue` before ever reaching this
    /// one). **Was `32` elements** (valid indices `0..=31`) until a real, kernel-panic-shaped bug
    /// this exact staleness caused: widening `do_kill`/`do_sigaction`/`do_sigqueue`'s own valid
    /// range to include `32..=34` (`SIGTIMER`/`SIGCANCEL`/`SIGSYNCCALL`, see `do_kill`'s own doc
    /// comment for why) without also widening this array would have turned a real
    /// `pthread_cancel(3)` call's `pthread_kill(t, SIGCANCEL=33)` into an out-of-bounds
    /// `pending_siginfo[33]` panic instead of the userspace `EINVAL` it used to (silently) get —
    /// caught before ever shipping, not found live.
    pub pending_siginfo: [QueuedSigInfo; 35],
    /// Real per-real-time-signal-number FIFO queue, indexed `sig - SIGRTMIN` (`0..RT_SIGNAL_COUNT`).
    /// Unlike `pending_siginfo` above, a real-time signal must not collapse multiple queued
    /// instances into one -- POSIX explicitly requires `sigqueue`/`raise` against an already-pending
    /// RT signal number to add a *separate* queued instance, not overwrite it (what
    /// `sigqueue/4-1.c`/`sigwait/2-1.c` in the Open POSIX Test Suite pilot actually check). Each
    /// signal number's own `Vec` is capped at `signals::RT_QUEUE_CAP` -- exceeding it is a real,
    /// documented `sigqueue(2)` `EAGAIN` case, not a soundness concern (small and fixed, same tier
    /// as every other bounded queue in this codebase). Pushed to the back by `signals::
    /// record_pending`, popped from the front (real FIFO delivery order within one signal number)
    /// by `take_deliverable_signal`/`do_sigtimedwait` -- `Process::pending_signals`' own bit for
    /// this signal number stays set as long as this queue is non-empty, only clearing once the last
    /// queued instance is actually consumed. Not copied by `fork`, same reasoning as
    /// `pending_siginfo`; untouched by `execve`.
    pub rt_queue: [Vec<QueuedSigInfo>; RT_SIGNAL_COUNT],
    /// This process's saved `FXSAVE`/`FXRSTOR` (SSE/x87) register state — see `cpu::fpu`'s own
    /// module doc comment for why this exists at all (real preemption, unlike the old
    /// cooperative-only scheduler, can interrupt a process mid-computation with live XMM state the
    /// compiler never spilled). Saved by `scheduler::schedule`/`start` right before switching away
    /// from this process, restored right before switching into it — on *every* switch, not just a
    /// preemptive one, so there's no cooperative/preemptive special case to get wrong. Starts as
    /// `cpu::fpu::clean_state()` (a real CPU-reset image, not zeroed) for a freshly spawned/forked
    /// process; a forked child copies the parent's live state (real `fork()` semantics).
    pub fpu_state: crate::cpu::fpu::FxSaveArea,
    /// Real per-process CPU-time accounting, in `interrupts::TICKS`-cadence ticks (`TIMER_HZ`,
    /// same clock `CLOCK_MONOTONIC` already converts from) -- incremented by exactly `1` on every
    /// timer tick where this process is the one actually `Running` when the tick lands
    /// (`interrupts::timer_interrupt_handler`, right alongside its own preemption check). Backs
    /// `sys_clock_gettime`'s `CLOCK_PROCESS_CPUTIME_ID`/`CLOCK_THREAD_CPUTIME_ID` (no real
    /// threading exists -- a process's only "thread" is itself, same simplification `/proc/<pid>/
    /// task` already uses -- so both clockids read this same counter). Found live: `clock_gettime/
    /// 4-1.c` (the Open POSIX Test Suite pilot) went UNRESOLVED, not the legitimate `UNSUPPORTED`
    /// its own `sysconf(_SC_CPUTIME) == -1` escape hatch would have produced -- musl's own
    /// `sysconf()` unconditionally reports `_SC_CPUTIME` as supported (`external/mit/musl/src/conf/
    /// sysconf.c`, a compile-time claim, not a runtime capability probe), so the test proceeded to
    /// call `clock_gettime(CLOCK_PROCESS_CPUTIME_ID, ...)` and got a real, until-now-unhandled
    /// `EINVAL` instead. Not real, precise CPU-time accounting (it's tick-granularity, and doesn't
    /// distinguish user/kernel time or subtract time spent `Blocked`/`Stopped`) -- but it's the
    /// same honesty tier `ticks()`-derived `CLOCK_MONOTONIC` already sets, and is enough to satisfy
    /// what any real caller here actually checks (this pilot test only requires successive reads to
    /// be non-decreasing under real work, not wall-clock-accurate). Starts at `0` for spawn *and*
    /// a forked child (real POSIX: a process's own CPU time never carries over from a parent);
    /// preserved by `execve` (the same process, still accumulating, just running a new image).
    pub cpu_ticks: u64,
    /// Page faults the kernel resolved for this thread without the disk (minor: a zero page, a
    /// copy on write, a cached file page) and with it (major: a file page read in). Counted by the
    /// fault handler in `mm::FAULTS` and added here at each switch away (`scheduler::schedule`).
    pub minflt: u64,
    pub majflt: u64,
    /// The part of `cpu_ticks` spent in the kernel (ticks that interrupted ring 0): `times`'s
    /// `tms_stime`, `getrusage`'s `ru_stime`; the rest is user time.
    pub sys_ticks: u64,
    /// Real `times(2)`'s `tms_cutime`/`tms_cstime` backing store -- the accumulated `cpu_ticks`
    /// (own plus already-accumulated grandchildren) of every child this process has ever reaped
    /// via `do_wait4` (`sys/process/lifecycle.rs`), folded in at reap time before the child's own
    /// `Process` entry is dropped. Real POSIX semantics: transitive (a reaped child's own
    /// `tms_cutime`/`tms_cstime` -- descendants it had already reaped itself -- count too, not just
    /// its direct `tms_utime`/`tms_stime`), which is exactly what adding `child.cpu_ticks +
    /// child.child_cpu_ticks` at each reap produces without any extra recursion. Not inherited by
    /// `fork` (a fresh child hasn't reaped anything yet); preserved by `execve` (same reasoning as
    /// `cpu_ticks` above -- still the same process, still accumulating). See `sys_times`'s own doc
    /// comment for why this field exists at all: `fork/8-1.c`'s own child busy-loops forever on
    /// `tms_utime + tms_stime > 0`, and its parent separately checks `tms_cutime`/`tms_cstime`
    /// become nonzero after `waitpid` -- both were impossible before `cpu_ticks` (added for
    /// `CLOCK_PROCESS_CPUTIME_ID`, see that field's own doc comment) ever got wired into `times(2)`.
    pub child_cpu_ticks: u64,
    /// The kernel part of `child_cpu_ticks` (`tms_cstime`).
    pub child_sys_ticks: u64,
    /// Real per-process round-robin quantum, replacing a purely global-clock-phase preemption
    /// check (`now.is_multiple_of(PREEMPT_QUANTUM_TICKS)` in `interrupts::timer_interrupt_handler`)
    /// that used to let a process's actual remaining time before preemption be pure luck -- 1 to
    /// `PREEMPT_QUANTUM_TICKS` ticks depending only on the *global* tick counter's phase when it
    /// happened to start running, not on anything about that process itself. Set to
    /// `PREEMPT_QUANTUM_TICKS` whenever a process is (re)activated to `Running`
    /// (`scheduler::activate_and_prepare`); decremented once per tick it's found `Running` in
    /// `timer_interrupt_handler`, preempted at `0`. **Load-bearing for closing a real race**: a
    /// thread that just created another thread (`do_clone`) resets its own remaining quantum back
    /// to a fresh `PREEMPT_QUANTUM_TICKS` right there — real musl's own `pthread_join`/
    /// `pthread_detach` against an already-`PTHREAD_CREATE_DETACHED` thread reads that thread's own
    /// `detach_state` field with zero synchronization (real POSIX documents this exact case as
    /// undefined behavior), and that field lives inside the very stack mapping the detached
    /// thread's own exit path (`__unmapself`) unmaps out from under it — a real race present in
    /// stock musl too, but one a real multi-core machine's own fast, tiny post-`clone()` instruction
    /// window almost never loses. Under this kernel's single-core, QEMU/TCG-emulated execution, that
    /// same handful of instructions can span a whole 10ms tick, making a same-tick preemption to the
    /// freshly-created child (which does almost no work before exiting) landing in the middle of
    /// exactly this window a real, reproducible occurrence — manifesting as either a `SIGSEGV`
    /// reading now-unmapped memory or, worse, a permanent hang reading stale bytes that happen to
    /// look like a still-joinable state and genuinely block on a wake that will never come (the
    /// detached-exit path never calls one). Found chasing `pthread_attr_setdetachstate/2-1.c`'s own
    /// flaky crash-or-hang behavior in the Open POSIX Test Suite pilot. Not inherited across
    /// `fork`/`execve` (a fresh quantum, same as spawn) — this field describes *scheduling*
    /// standing, not process identity.
    pub quantum_ticks_left: u64,
    /// TSC cycles this process has spent switched out, waiting or behind others, while it existed;
    /// the scheduler keeps it, `syscall::stats` subtracts it to get a call's own CPU time.
    pub off_cpu_cycles: u64,
    /// The TSC when it was last switched out; 0 while it runs.
    pub switched_out_at: u64,
    /// Snapshotted budget of signal instances still owed to synchronous `do_sigreturn` chaining
    /// (see "Real signal-stack chaining" -- the mechanism this closes a real gap in) for the
    /// *current* delivery cascade; `None` when no cascade is in progress. Taken fresh every time
    /// `take_deliverable_signal` is called from a genuine return-to-userspace point (a completed
    /// syscall's own tail, or the fault trampoline) -- a real snapshot of what was *already*
    /// pending at that exact moment, not touched again until the next such fresh call.
    ///
    /// **The real bug this closes**: `do_sigreturn`'s chaining used to re-check and redeliver
    /// unconditionally, entirely *inside* the sigreturn syscall itself, before the restored frame
    /// was ever actually resumed as real userspace execution. That's correct for signals that were
    /// already queued *before* the cascade began (the intended case -- see
    /// `sigqueue/4-1.c`/`8-1.c`, which need several already-queued instances all delivered with no
    /// syscall in between an unblock and a check) -- but wrong for a signal that becomes pending
    /// only as a *side effect* of a handler running during this same cascade (e.g. real,
    /// unmodified musl's own `pthread_cancel()` resend: `cancel_handler` issues a raw
    /// `tkill(self, SIGCANCEL)` from inside itself when the interrupted PC isn't a real
    /// cancellation point). Real hardware never hits this, since a genuine `sigreturn` actually
    /// transfers control back to userspace and only rechecks pending signals on the *next* trap --
    /// requiring at least one real instruction of forward progress first. This kernel's own
    /// synchronous chaining had no such gap, so a handler-driven resend loop could spin forever,
    /// redelivering to the exact same restored RIP without that RIP ever executing even once
    /// (found live via `pthread_join/3-1.c`'s real hang: `SYS_SIGRETURN` firing thousands of times
    /// with an identical restored RIP).
    ///
    /// The budget restores real-hardware-equivalent semantics without losing the guarantee
    /// `sigqueue/4-1.c`/`8-1.c` need: chaining may only consume instances that were part of the
    /// snapshot taken at the cascade's own outermost delivery. Once exhausted, `do_sigreturn` stops
    /// chaining and genuinely resumes the restored frame -- any signal that became pending mid-
    /// cascade (including one a handler in this very cascade caused) stays real and pending, and
    /// gets its own fresh, fair snapshot on the *next* genuine return-to-userspace point, exactly
    /// like real hardware.
    pub cascade_budget: Option<CascadeBudget>,
    /// Set when the timer wakes this process from a terminal read at its `VTIME` deadline,
    /// rather than input arriving (`crate::tty::read`).
    pub tty_timed_out: bool,
    /// Set on a vfork child while it borrows its parent's address space: the parent thread that
    /// called vfork, asleep in `WaitingForVforkChild` until this is taken by exec or exit
    /// (`lifecycle::vfork_release`). FreeBSD's `P_PPWAIT`, which `ps` shows as `V`.
    pub vfork_parent: Option<Pid>,
}

impl Process {
    /// The memory bookkeeping of the address space this process runs in (`mm::VmState`). Panics
    /// for a reaped zombie, which has none: only call it for a live process.
    pub fn vm(&self) -> spin::MutexGuard<'_, mm::VmState> {
        self.address_space
            .as_ref()
            .expect("vm: process has no address space")
            .vm()
    }
}

/// See `Process::cascade_budget`'s own doc comment for what this gates and why it exists.
#[derive(Clone, Copy)]
pub struct CascadeBudget {
    /// Bitmask of standard (non-real-time) signal numbers still owed a chained delivery.
    pub(crate) standard: u64,
    /// Remaining real-time-signal instance counts still owed a chained delivery, indexed exactly
    /// like `Process::rt_queue` (`sig - SIGRTMIN`).
    pub(crate) rt: [u16; RT_SIGNAL_COUNT],
}

/// The kernel process's thread-group id (`OxideBSD-doc/KTHREAD.md` §3): the kernel threads'. No
/// entry has pid 0, so none of them is a leader.
pub const KERNEL_TGID: Pid = 0;

/// Whether `p` is a kernel thread.
pub fn is_kernel_thread(p: &Process) -> bool {
    p.tgid == KERNEL_TGID
}

static NEXT_PID: AtomicU64 = AtomicU64::new(1);
static PROCESS_TABLE: Mutex<BTreeMap<Pid, Box<Process>>> = Mutex::new(BTreeMap::new());

fn alloc_pid() -> Pid {
    NEXT_PID.fetch_add(1, Ordering::Relaxed)
}

/// Keeps `alloc_pid` past a pid given out explicitly (pid 1, made by `init`).
fn reserve_pid(pid: Pid) {
    NEXT_PID.fetch_max(pid + 1, Ordering::Relaxed);
}

/// `Box<Process>` (not `Process` by value) is load-bearing, not stylistic: it lets callers pull a
/// raw `*mut Process`/copy out needed fields from under a short-held lock and drop that lock
/// *before* doing anything that might call `scheduler::schedule()` — the `BTreeMap`'s internal
/// tree nodes can move on insert/remove, but a `Box`'s own heap allocation never does. Holding this
/// lock across a context switch would only be released whenever that exact stack next resumes —
/// a real deadlock risk if the switched-to process needs this same lock, which it always will.
/// `(processes, threads)` in the table now: leaders, then every entry, zombies and kernel
/// threads included (`kern.nprocs`, `kern.nthreads`).
pub(crate) fn process_counts() -> (usize, usize) {
    let table = table().lock();
    (table.values().filter(|p| p.pid == p.tgid).count(), table.len())
}

pub(crate) fn table() -> &'static Mutex<BTreeMap<Pid, Box<Process>>> {
    &PROCESS_TABLE
}

/// Makes every process blocked in `poll`/`select` (`BlockReason::Polling`) runnable again, so it
/// re-checks its fds. Called with the table already locked by each wake source.
pub(crate) fn wake_pollers(table: &mut BTreeMap<Pid, Box<Process>>) {
    for (&pid, proc) in table.iter_mut() {
        if let ProcState::Blocked(BlockReason::Polling(_)) = proc.state {
            proc.state = ProcState::Ready;
            scheduler::enqueue_ready(pid);
        }
    }
}
#[derive(Debug)]
pub enum SpawnError {
    Elf(elf::ElfError),
    OutOfMemory,
    /// A dynamically linked program (`PT_INTERP`): the kernel's own spawn doesn't load a dynamic
    /// linker, only `execve` does. pid 1 is linked static for this reason.
    NeedsInterpreter,
}

pub use identity::*;
pub use lifecycle::*;
pub use limits::*;
pub use mm::*;
pub use signals::*;
pub use timers::*;
// `pub(crate) use`, not `pub use`: every item in `procfs` is itself `pub(crate)` (its
// `oxidebsd_proc_*` functions are resolved as `crate::process::oxidebsd_proc_*` by
// `sys/module.rs`'s FFI table, which is in-crate but not `procfs`'s own module) -- matching that
// exact visibility avoids both a hollow `pub` claim (nothing outside the crate can see these
// anyway) and a plain private `use`, which wouldn't re-export far enough for `module.rs` to see.
pub(crate) use procfs::*;

pub mod doom;
pub mod identity;
pub mod init;
pub mod lifecycle;
pub mod limits;
pub mod mm;
pub mod oom;
pub mod procfs;
pub mod signals;
pub mod timers;

// Pre-existing, already-standalone modules moved into this directory unsplit (see the reorg plan)
// -- unlike the seven above, these were never part of process.rs's own namespace, so they keep
// their own explicit submodule path (`crate::process::scheduler::X`, not flattened into
// `crate::process::X`) rather than being re-exported.
pub mod aslr;
pub mod context_switch;
pub mod elf;
pub mod fault_trampoline;
pub mod scheduler;
pub mod sched_4bsd;
pub mod vm_map;
pub mod user_stack;
pub mod usermode;

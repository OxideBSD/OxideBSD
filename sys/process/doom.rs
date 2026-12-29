//! Ending a process that is inside a system call (CLEANUP.md §3, the killed-sleeper leaks).
//!
//! A process asleep in the kernel has live frames on its kernel stack that own things: a heap
//! `Vec`, a vnode reference, a lock. Marking it `Zombie` where it sleeps abandons that stack, and
//! all of it is lost for good. So a fatal signal (or another thread's `exit_group`) doesn't end
//! such a process: it *dooms* it (`Process::doomed`, the exit status) and wakes it. Every sleep
//! site already returns `EINTR` for an interrupting signal (`signals::has_interrupting_signal`,
//! which counts a doomed process), the call unwinds, and at its exit
//! (`syscall::deliver_pending_signal`) the process ends itself (`die`).
//!
//! A process not in a system call (ring 3, never run, stopped at a signal) owns nothing in the
//! kernel and is ended at once, as before. A thread group goes leaf-first, the leader last, so the
//! leader's own death is the one `wait4` sees: a doomed leader waits for its threads (`die`).
//!
//! Backstop: a doomed process that hasn't unwound after `GRACE_TICKS` (a sleep site that doesn't
//! look for signals, or an uninterruptible wait that never ends) is ended where it sleeps, the old
//! way, by the `doomwatch` kernel thread, and logged so the site gets found.

use super::*;
use crate::process::scheduler;

/// How long a doomed process may take to unwind (5 s).
pub(crate) const GRACE_TICKS: u64 = 500;

/// Whether a sleep can be cut short: its site re-checks for signals after waking. The others wait
/// for a lock or the disk, which comes by itself, or for a child that's about to end.
fn interruptible(reason: BlockReason) -> bool {
    !matches!(
        reason,
        BlockReason::WaitingForFsLock
            | BlockReason::WaitingForDisk
            | BlockReason::KernelSleep(..)
            | BlockReason::WaitingForVforkChild(_)
    )
}

/// Whether ending `p` where it stands would abandon a system call's frames.
pub(crate) fn needs_unwind(p: &Process, me: Pid) -> bool {
    // A vfork parent asleep for its child owns nothing there: ended where it sleeps, at once.
    p.pid != me
        && p.in_syscall
        && !matches!(p.state, ProcState::Zombie(_) | ProcState::Blocked(BlockReason::WaitingForVforkChild(_)))
        && !is_kernel_thread(p)
}

/// Dooms `p` (holding the table lock) and wakes it if its sleep can be cut short.
pub(crate) fn doom_locked(pid: Pid, p: &mut Process, code: i32) {
    if p.doomed.is_none() {
        p.doomed = Some(code);
        p.doomed_at = crate::cpu::interrupts::ticks();
    }
    wake(pid, p);
}

/// Makes a doomed process run so its sleep site can see it. Safe from the timer handler.
pub(crate) fn wake(pid: Pid, p: &mut Process) {
    let wake = match p.state {
        ProcState::Blocked(reason) => interruptible(reason),
        ProcState::Stopped(_) => true,
        _ => false,
    };
    if wake {
        p.state = ProcState::Ready;
        scheduler::enqueue_ready(pid);
    }
}

/// Ends `pid` for a termination from outside (`code`, as `terminate_process` takes it): where it
/// stands if it owns nothing in the kernel, else by dooming it. Returns whether it is dying only
/// later (doomed), so a thread group's leader knows to wait.
pub(crate) fn end_or_doom(pid: Pid, code: i32, me: Pid, force_doom: bool) -> bool {
    let doomed = {
        let mut table = PROCESS_TABLE.lock();
        match table.get_mut(&pid) {
            Some(p) if matches!(p.state, ProcState::Zombie(_)) => return false,
            Some(p) if needs_unwind(p, me) || (force_doom && pid != me) => {
                doom_locked(pid, p, code);
                true
            }
            Some(_) => false,
            None => return false,
        }
    };
    if !doomed {
        terminate_process(pid, code);
    }
    doomed
}

/// Yields until no thread of `tgid` but the caller (its leader) is left alive.
pub(crate) fn wait_for_threads(tgid: Pid) {
    loop {
        let others = {
            let table = PROCESS_TABLE.lock();
            table
                .iter()
                .any(|(&other, p)| other != tgid && p.tgid == tgid && !matches!(p.state, ProcState::Zombie(_)))
        };
        if !others {
            break;
        }
        // Asleep for a tick, not a yield: a system call runs with interrupts masked, and a leader
        // that only yielded would be picked again at once while the threads it waits for need a
        // timer tick (or any interrupt) to get going.
        crate::kern::kern_synch::tsleep(&GRACE_TICKS as *const u64 as usize, Some(1));
    }
}

/// The calling process, doomed, ends itself: its system call has unwound. A leader waits first
/// for the rest of its thread group to go (the leader must die last, so `wait4` hears of it).
pub(crate) fn die(pid: Pid, code: i32) -> ! {
    let tgid = {
        let table = PROCESS_TABLE.lock();
        table.get(&pid).map_or(pid, |p| p.tgid)
    };
    if tgid == pid {
        wait_for_threads(tgid);
    }
    terminate_process(pid, code);
    scheduler::schedule();
    unreachable!("doom::die: an ended process ran again");
}

/// Records whether `pid` is inside a system call (`Process::in_syscall`).
pub(crate) fn set_in_syscall(pid: Pid, on: bool) {
    if let Some(p) = PROCESS_TABLE.lock().get_mut(&pid) {
        p.in_syscall = on;
    }
}

/// Whether `pid` is inside a system call.
pub(crate) fn in_syscall(pid: Pid) -> bool {
    PROCESS_TABLE.lock().get(&pid).is_some_and(|p| p.in_syscall)
}

/// The doomed process's exit status, if the current process is doomed.
pub(crate) fn pending(pid: Pid) -> Option<i32> {
    PROCESS_TABLE.lock().get(&pid).and_then(|p| p.doomed)
}

/// The timer's scan: wakes a doomed sleeper that is Blocked again after its wake (a site that
/// went back to sleep), so it looks once more; the grace backstop is `doomwatch`'s.
pub(crate) fn rewake(pid: Pid, p: &mut Process) {
    if p.doomed.is_some() {
        wake(pid, p);
    }
}

/// `doomwatch`: once a second, ends every process doomed longer than `GRACE_TICKS` where it
/// sleeps (non-leaders first), and says which sleep it was in.
extern "C" fn doomwatch(_: usize) {
    use crate::kern::kern_synch::tsleep;
    let chan = &GRACE_TICKS as *const u64 as usize;
    loop {
        tsleep(chan, Some(100));
        let now = crate::cpu::interrupts::ticks();
        let mut overdue: Vec<(Pid, Pid, i32, ProcState)> = {
            let table = PROCESS_TABLE.lock();
            table
                .iter()
                .filter_map(|(&pid, p)| {
                    let code = p.doomed?;
                    if matches!(p.state, ProcState::Zombie(_)) || now.saturating_sub(p.doomed_at) < GRACE_TICKS {
                        return None;
                    }
                    Some((pid, p.tgid, code, p.state))
                })
                .collect()
        };
        // Leaders last, so a leader's death is still the one the parent hears.
        overdue.sort_by_key(|&(pid, tgid, ..)| pid == tgid);
        for (pid, _, code, state) in overdue {
            crate::serial_println!("[doom] pid {} didn't unwind in {} ticks ({:?}): ended where it sleeps", pid, GRACE_TICKS, state);
            terminate_process(pid, code);
        }
    }
}

/// Starts `doomwatch`.
pub fn start_watch() {
    if crate::kern::kern_kthread::kthread_add(doomwatch, 0, "doomwatch").is_err() {
        crate::serial_println!("[boot] no memory for doomwatch: a killed process that won't unwind stays");
    }
}

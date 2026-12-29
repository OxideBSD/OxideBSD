//! Real pipes — `src/fd.rs`'s registry gains two new kinds of registered fd (a pipe's read end and
//! write end), backed by an actual, blocking, in-kernel buffer. Added specifically because `sh`
//! (BusyBox's `hush` — see CLAUDE.md's BusyBox section) needs real `cmd1 | cmd2` pipeline support,
//! which `pipe(2)`/`dup2(2)` alone can't provide without something to actually hold the bytes in
//! flight between the two processes.
//!
//! **A pipe read has to genuinely block, not just return `Ok(0)`/`EAGAIN` the way stdin's own
//! non-blocking `sys_read` does.** This kernel is single-core and purely cooperatively scheduled
//! (see `src/scheduler.rs`'s own doc comment) — nothing preempts a running process. If a
//! pipeline's reader (say `cmd2` in `cmd1 | cmd2`) polled an empty pipe and got `Ok(0)`/`EAGAIN`
//! back immediately instead of actually yielding the CPU, it would spin forever on its own kernel
//! stack: `cmd1` (the writer) would never get a chance to run and produce the data `cmd2` is
//! waiting for, since nothing else can interrupt `cmd2`'s busy loop. `pipe_read` below instead
//! blocks for real — `process::BlockReason::WaitingForPipeData`, the exact same
//! block-then-`scheduler::schedule()` pattern `process::do_wait4` already established for blocking
//! on a child process — and `pipe_write`/`pipe_close` wake any process blocked on the pipe they
//! just touched, the same way `process::do_exit` wakes a parent blocked in `wait4`.
//!
//! **Bounded at `PIPE_CAPACITY` (64 KiB, matching real Linux's default pipe size), with a real
//! blocking writer.** Earlier revisions left the buffer an unboundedly-growable `VecDeque<u8>`, so
//! `pipe_write` always succeeded immediately and completely — fine for a shell's own interactive
//! pipeline commands, but a real, live bug for a producer that never yields on its own (`yes |
//! head`: `yes` has no blocking syscall in its write loop, so with no preemption `head` never gets
//! scheduled to read its three lines and close its end, and the buffer grew without limit until
//! the kernel heap allocator itself panicked — see CLAUDE.md's BusyBox section). `write_into` now
//! blocks (`BlockReason::WaitingForPipeSpace`, the write-side mirror of `WaitingForPipeData`) once
//! the buffer is full, writing what fits and looping rather than requiring the whole call to land
//! in one shot — the same partial-write-then-block shape a real blocking pipe write has.

use alloc::collections::{BTreeMap, VecDeque};

use spin::Mutex;

use super::Readiness;
use crate::kern::subr_uio::Uio;
use crate::process::scheduler;
use crate::process::{self, BlockReason, ProcState};
use crate::syscall::{EAGAIN, EPIPE};

struct PipeBuffer {
    data: VecDeque<u8>,
    read_closed: bool,
    write_closed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum End {
    Read,
    Write,
}

static NEXT_PIPE_ID: Mutex<u64> = Mutex::new(1);
static PIPES: Mutex<BTreeMap<u64, PipeBuffer>> = Mutex::new(BTreeMap::new());
/// Keyed by a pipe end's own `real_fd` (see `src/fd.rs`'s module doc comment) — stable across any
/// `dup2` alias of that end, since `crate::fs::fd::read`/`write`/`close` always invoke a registered
/// callback with `real_fd`, never whichever fd was actually looked up.
static PIPE_ENDS: Mutex<BTreeMap<u64, (u64, End)>> = Mutex::new(BTreeMap::new());
const EBADF: i64 = 9;

/// Matches real Linux's default pipe capacity — chosen for authenticity as much as for the fix
/// itself; any small-ish bound closes the unbounded-growth panic (see this module's own doc
/// comment).
const PIPE_CAPACITY: usize = 65536;

/// Allocates a fresh, empty pipe buffer and returns its id — the shared first step `do_pipe` and
/// FIFOs both need.
fn new_pipe_buffer() -> u64 {
    let pipe_id = {
        let mut next = NEXT_PIPE_ID.lock();
        let id = *next;
        *next += 1;
        id
    };
    PIPES.lock().insert(
        pipe_id,
        PipeBuffer {
            data: VecDeque::new(),
            read_closed: false,
            write_closed: false,
        },
    );
    pipe_id
}

/// Shared blocking-read body for a plain pipe's read end (`pipe_read`) and a FIFO — see this module's own doc comment for why a real block,
/// not `Ok(0)`/`EAGAIN`, is required by default here. `real_fd` is the *caller's own* fd (not
/// necessarily `pipe_id`'s only reader, though today it always is) -- consulted against
/// `crate::fd`'s own `O_NONBLOCK` tracking (`syscall::sys_fcntl`) so a real `fcntl(F_SETFL,
/// O_NONBLOCK)` caller gets real `EAGAIN` instead of blocking, matching what BusyBox's `wget`
/// (`ndelay_on`/`ndelay_off` around its own progress-bar/timeout loop) actually needs.
fn blocking_read(pipe_id: u64, uio: &mut Uio, real_fd: u64) -> i64 {
    loop {
        {
            let mut pipes = PIPES.lock();
            let Some(pipe) = pipes.get_mut(&pipe_id) else {
                // Buffer already fully torn down -- only reachable if this same fd previously
                // shut down its own read side (see `close_direction`'s own doc comment) and then
                // read anyway. Treat it the same as an ordinary EOF.
                return 0;
            };
            if !pipe.data.is_empty() {
                let n = (uio.resid() as usize).min(pipe.data.len());
                // The ring buffer's two contiguous runs, front first.
                let (front, back) = pipe.data.as_slices();
                let first = n.min(front.len());
                let mut moved = 0;
                let mut result = uio.uiomove_out(&front[..first]);
                if let Ok(m) = result {
                    moved = m;
                    if m == first && n > first {
                        result = uio.uiomove_out(&back[..n - first]);
                        if let Ok(m) = result {
                            moved += m;
                        }
                    }
                }
                pipe.data.drain(..moved);
                drop(pipes); // must drop before waking -- see process::table()'s own doc comment
                if moved > 0 {
                    wake_blocked_writers(pipe_id);
                }
                return match result {
                    Ok(_) => moved as i64,
                    Err(e) => -(e as i64),
                };
            }
            if pipe.write_closed {
                return 0; // EOF: no data, and nothing left to ever write more
            }
            if crate::fs::fd::is_nonblocking(real_fd) {
                return -(EAGAIN as i64);
            }
            // Empty, write end still open -- block and let something else run (see this module's
            // own doc comment for why this can't just return Ok(0)/EAGAIN instead).
            let caller = scheduler::current_pid();
            let mut table = process::table().lock();
            if table.get(&caller).unwrap().doomed.is_some() {
                return -(crate::syscall::EINTR as i64); // a fatal signal: unwind (`process::doom`)
            }
            table.get_mut(&caller).unwrap().state =
                ProcState::Blocked(BlockReason::WaitingForPipeData(pipe_id));
        } // every lock dropped before schedule() -- see process::table()'s own doc comment
        scheduler::schedule();
        // Woken by write_into/close_direction (write end closing counts too) -- loop back and
        // re-check from the top.
    }
}

/// Shared write body for a plain pipe's write end (`pipe_write`) and a FIFO. Blocks (writing what fits first) once the buffer is at
/// `PIPE_CAPACITY` — see this module's own doc comment for why an unbounded buffer here was a
/// real, live bug. `real_fd` is consulted the same way `blocking_read`'s own is, for a real
/// `O_NONBLOCK` writer.
fn write_into(pipe_id: u64, uio: &mut Uio, real_fd: u64) -> i64 {
    let mut written = 0usize;
    loop {
        {
            let mut pipes = PIPES.lock();
            let Some(pipe) = pipes.get_mut(&pipe_id) else {
                // Already fully torn down -- only reachable the same way `blocking_read`'s own
                // missing case is (a prior partial `shutdown()` on this same direction, now
                // written to anyway).
                return if written > 0 {
                    written as i64
                } else {
                    -(EPIPE as i64)
                };
            };
            if pipe.read_closed || pipe.write_closed {
                // `read_closed`: the peer doesn't want any more data. `write_closed`: *this* end
                // already called `shutdown(SHUT_WR)` on itself (`syscall::sys_shutdown`) -- real
                // `write()` after your own half-close fails the same way.
                return if written > 0 {
                    written as i64
                } else {
                    -(EPIPE as i64)
                };
            }
            let available = PIPE_CAPACITY.saturating_sub(pipe.data.len());
            if available > 0 {
                let mut left = (uio.resid() as usize).min(available);
                let mut chunk = [0u8; 512];
                let mut fault = None;
                while left > 0 {
                    let k = left.min(chunk.len());
                    match uio.uiomove_in(&mut chunk[..k]) {
                        Ok(m) => {
                            pipe.data.extend(chunk[..m].iter().copied());
                            written += m;
                            left -= m;
                        }
                        Err(e) => {
                            fault = Some(e);
                            break;
                        }
                    }
                }
                drop(pipes); // must drop before waking -- see process::table()'s own doc comment
                wake_blocked_readers(pipe_id);
                if let Some(e) = fault {
                    return -(e as i64);
                }
                if uio.resid() == 0 {
                    return written as i64;
                }
                continue; // more to write -- buffer is now full, loop back and block below
            }
            if crate::fs::fd::is_nonblocking(real_fd) {
                return if written > 0 {
                    written as i64
                } else {
                    -(EAGAIN as i64)
                };
            }
            // Full, read end still open -- block and let something else run (e.g. the reader
            // that'll drain space) instead of growing the buffer without limit.
            let caller = scheduler::current_pid();
            let mut table = process::table().lock();
            if table.get(&caller).unwrap().doomed.is_some() {
                // A fatal signal: unwind (`process::doom`), keeping what was already written.
                return if written > 0 { written as i64 } else { -(crate::syscall::EINTR as i64) };
            }
            table.get_mut(&caller).unwrap().state =
                ProcState::Blocked(BlockReason::WaitingForPipeSpace(pipe_id));
        } // every lock dropped before schedule() -- see process::table()'s own doc comment
        scheduler::schedule();
        // Woken by blocking_read draining space or close_direction closing the read side -- loop
        // back and re-check from the top.
    }
}

/// Marks one direction of `pipe_id`'s buffer closed, removing the buffer entirely once both
/// directions are. A buffer already gone is a no-op. Wakes whichever side (if any) is blocked on
/// the closed direction: a write close wakes a blocked reader (waiting to see EOF), a read close
/// wakes a blocked writer (waiting to see `EPIPE`, now that closing the read side can never free
/// space).
fn close_direction(pipe_id: u64, dir: End) {
    {
        let mut pipes = PIPES.lock();
        let Some(pipe) = pipes.get_mut(&pipe_id) else {
            return;
        };
        match dir {
            End::Read => pipe.read_closed = true,
            End::Write => pipe.write_closed = true,
        }
        if pipe.read_closed && pipe.write_closed {
            pipes.remove(&pipe_id);
        }
    } // must drop before waking -- see process::table()'s own doc comment
    match dir {
        End::Write => wake_blocked_readers(pipe_id),
        End::Read => wake_blocked_writers(pipe_id),
    }
}

/// `SYS_PIPE`'s real logic. Allocates a fresh pipe id and buffer, allocates two fds
/// (`crate::fs::fd::oxidebsd_alloc_fd`) and registers each end's own callbacks against them, then
/// writes `[read_fd, write_fd]` at `fds_ptr` as two `i32`s — matching real `pipe(2)`'s exact wire
/// format (a pointer to `int pipefd[2]`), since nothing about this call's shape needed inventing
/// the way `open`/`execve` did (see `sys/syscall.rs`'s own doc comment on `sys_pipe`).
pub(crate) fn do_pipe(fds_ptr: u64) -> Result<u64, u64> {
    let (read_fd, write_fd) = create_pipe()?;
    copyout_fds(read_fd, write_fd, fds_ptr)?;
    Ok(0)
}

/// Writes a new pipe's two descriptors to `fds_ptr`; when that fails, closes them (as FreeBSD's
/// `pipe2` does) and returns the error.
pub(crate) fn copyout_fds(read_fd: u64, write_fd: u64, fds_ptr: u64) -> Result<(), u64> {
    use crate::memory::usercopy::{UserPtr, copyout_val};
    let fds = [read_fd as i32, write_fd as i32];
    copyout_val(&fds, UserPtr::new(fds_ptr)).inspect_err(|_| {
        let _ = crate::fs::fd::close_range(read_fd, read_fd, 0);
        let _ = crate::fs::fd::close_range(write_fd, write_fd, 0);
    })
}

/// Creates a pipe: its read and write ends as the caller's descriptors.
pub(crate) fn create_pipe() -> Result<(u64, u64), u64> {
    crate::fs::fd::check_room(2).map_err(|e| e as u64)?;
    let pipe_id = new_pipe_buffer();

    let read_fd = crate::fs::fd::oxidebsd_alloc_fd();
    let write_fd = crate::fs::fd::oxidebsd_alloc_fd();
    PIPE_ENDS.lock().insert(read_fd, (pipe_id, End::Read));
    PIPE_ENDS.lock().insert(write_fd, (pipe_id, End::Write));
    // Can't fail: `check_room(2)` above, and nothing opens files in between.
    use crate::fs::fd::{FREAD, FWRITE, FdKind, finstall};
    let read_user_fd = finstall(read_fd, &PIPE_READ_OPS, pipe_id, FREAD, FdKind::Pipe(pipe_id));
    let write_user_fd = finstall(write_fd, &PIPE_WRITE_OPS, pipe_id, FWRITE, FdKind::Pipe(pipe_id));

    Ok((read_user_fd as u64, write_user_fd as u64))
}

/// A pipe's read end and write end. Neither seeks (`lseek` and `pread` are `ESPIPE`).
static PIPE_READ_OPS: crate::fs::fd::FileOps = crate::fs::fd::FileOps {
    read: Some(pipe_read),
    close: Some(pipe_close),
    ioctl: Some(pipe_ioctl),
    poll: Some(pipe_poll),
    ..NO_OPS
};
static PIPE_WRITE_OPS: crate::fs::fd::FileOps = crate::fs::fd::FileOps {
    write: Some(pipe_write),
    close: Some(pipe_close),
    ioctl: Some(pipe_ioctl),
    poll: Some(pipe_poll),
    ..NO_OPS
};
/// A FIFO's end, read, write or both: the open's access mode says which the kernel allows.
static FIFO_OPS: crate::fs::fd::FileOps = crate::fs::fd::FileOps {
    read: Some(fifo_read),
    write: Some(fifo_write),
    close: Some(fifo_close),
    ioctl: Some(pipe_ioctl),
    poll: Some(pipe_poll),
    ..NO_OPS
};

/// `FileOps::ioctl` for pipes and FIFOs: `FIONREAD`, the bytes waiting to be read (as on the
/// BSDs); any other request is `ENOTTY`.
extern "C" fn pipe_ioctl(real_fd: u64, request: u64, argp: u64) -> i64 {
    const FIONREAD: u64 = 0x541B;
    if request != FIONREAD {
        return -(crate::syscall::ENOTTY as i64);
    }
    let n = queued(real_fd) as i32;
    match crate::memory::usercopy::copyout_val(&n, crate::memory::usercopy::UserPtr::new(argp)) {
        Ok(()) => 0,
        Err(e) => -(e as i64),
    }
}

/// `FileOps::poll` for both pipe ends and FIFOs (`readiness`).
extern "C" fn pipe_poll(real_fd: u64, _events: u64) -> i64 {
    readiness(real_fd).map_or(crate::fs::fd::POLL_READABLE | crate::fs::fd::POLL_WRITABLE, |r| {
        crate::fs::fd::poll_bits(r, false)
    })
}
const NO_OPS: crate::fs::fd::FileOps = crate::fs::fd::FileOps::NONE;

extern "C" fn pipe_read(real_fd: u64, uio: *mut Uio, _flags: u64) -> i64 {
    let Some(&(pipe_id, end)) = PIPE_ENDS.lock().get(&real_fd) else {
        return -EBADF;
    };
    debug_assert_eq!(
        end,
        End::Read,
        "pipe_read called against a pipe's write end"
    );
    // SAFETY: the fd layer passes the live transfer of this call.
    blocking_read(pipe_id, unsafe { &mut *uio }, real_fd)
}

extern "C" fn pipe_write(real_fd: u64, uio: *mut Uio, _flags: u64) -> i64 {
    let Some(&(pipe_id, end)) = PIPE_ENDS.lock().get(&real_fd) else {
        return -EBADF;
    };
    debug_assert_eq!(
        end,
        End::Write,
        "pipe_write called against a pipe's read end"
    );
    // SAFETY: as in pipe_read.
    write_into(pipe_id, unsafe { &mut *uio }, real_fd)
}

extern "C" fn pipe_close(real_fd: u64) -> i64 {
    let Some((pipe_id, end)) = PIPE_ENDS.lock().remove(&real_fd) else {
        return -EBADF;
    };
    // A blocked reader needs to wake up and re-check even without new data if this was the write
    // end (waiting to see write_closed flip to true, i.e. EOF) -- and symmetrically a blocked
    // writer needs waking if this was the read end (waiting to see read_closed, i.e. EPIPE, now
    // that the buffer can never drain further). `close_direction` wakes whichever applies.
    close_direction(pipe_id, end);
    0
}

// `readiness` below reports `poll`/`select` state for a pipe or FIFO fd; `None` if `real_fd`
// isn't one.
/// POSIX's atomic-write size; Linux likewise reports a pipe writable only with this much room.
const PIPE_BUF: usize = 4096;

fn read_side(pipes: &BTreeMap<u64, PipeBuffer>, pipe_id: u64) -> (bool, bool) {
    match pipes.get(&pipe_id) {
        Some(p) => (!p.data.is_empty() || p.write_closed, p.write_closed),
        None => (true, true), // fully torn down: reads see EOF
    }
}

fn write_side(pipes: &BTreeMap<u64, PipeBuffer>, pipe_id: u64) -> (bool, bool) {
    match pipes.get(&pipe_id) {
        Some(p) if p.read_closed || p.write_closed => (false, true),
        Some(p) => (PIPE_CAPACITY - p.data.len() >= PIPE_BUF, false),
        None => (false, true),
    }
}

/// The bytes waiting in the buffer behind pipe end or FIFO end `real_fd` (`FIONREAD`).
fn queued(real_fd: u64) -> usize {
    let pipe_id = if let Some(end) = FIFO_ENDS.lock().get(&real_fd).copied() {
        FIFOS.lock().get(&end.key).map(|f| f.pipe_id)
    } else {
        PIPE_ENDS.lock().get(&real_fd).map(|&(id, _)| id)
    };
    pipe_id.and_then(|id| PIPES.lock().get(&id).map(|p| p.data.len())).unwrap_or(0)
}

pub(crate) fn readiness(real_fd: u64) -> Option<Readiness> {
    if let Some(end) = FIFO_ENDS.lock().get(&real_fd).copied() {
        let pipe_id = FIFOS.lock().get(&end.key)?.pipe_id;
        let pipes = PIPES.lock();
        let mut r = Readiness::default();
        if end.read {
            (r.readable, r.hangup) = read_side(&pipes, pipe_id);
        }
        if end.write {
            (r.writable, r.error) = write_side(&pipes, pipe_id);
        }
        return Some(r);
    }
    if let Some(&(pipe_id, end)) = PIPE_ENDS.lock().get(&real_fd) {
        let pipes = PIPES.lock();
        return Some(match end {
            End::Read => {
                let (readable, hangup) = read_side(&pipes, pipe_id);
                Readiness { readable, hangup, ..Default::default() }
            }
            End::Write => {
                let (writable, error) = write_side(&pipes, pipe_id);
                Readiness { writable, error, ..Default::default() }
            }
        });
    }
    None
}

fn wake_blocked_readers(pipe_id: u64) {
    let mut table = process::table().lock();
    for (&pid, proc) in table.iter_mut() {
        if proc.state == ProcState::Blocked(BlockReason::WaitingForPipeData(pipe_id)) {
            proc.state = ProcState::Ready;
            scheduler::enqueue_ready(pid);
        }
    }
    process::wake_pollers(&mut table);
}

fn wake_blocked_writers(pipe_id: u64) {
    let mut table = process::table().lock();
    for (&pid, proc) in table.iter_mut() {
        if proc.state == ProcState::Blocked(BlockReason::WaitingForPipeSpace(pipe_id)) {
            proc.state = ProcState::Ready;
            scheduler::enqueue_ready(pid);
        }
    }
    process::wake_pollers(&mut table);
}

// Named pipes (FIFOs). oxfs owns the inode; `open()` of one lands in `fifo_open` below, keyed by
// inode number. The data lives in an ordinary `PipeBuffer` shared by every open of that FIFO, whose
// `read_closed`/`write_closed` flags track "no readers"/"no writers" -- unlike a plain pipe they
// can clear again when someone reopens. The buffer (and any unread data) goes away when the last
// open end closes, as POSIX requires.

struct Fifo {
    pipe_id: u64,
    readers: u32,
    writers: u32,
    /// Bumped on every open for reading/writing, so a blocked `open()` notices a peer that opened
    /// and closed again before it got to run.
    reader_opens: u64,
    writer_opens: u64,
}

#[derive(Clone, Copy)]
struct FifoEnd {
    key: u64,
    read: bool,
    write: bool,
}

static FIFOS: Mutex<BTreeMap<u64, Fifo>> = Mutex::new(BTreeMap::new());
/// Keyed by `real_fd`, like `PIPE_ENDS`.
static FIFO_ENDS: Mutex<BTreeMap<u64, FifoEnd>> = Mutex::new(BTreeMap::new());
/// Opens blocked in `oxidebsd_fifo_open`, by pid: they already count as a reader/writer, which
/// `abandon_fifo_open` gives back if the process dies before the open returns.
static FIFO_OPENING: Mutex<BTreeMap<process::Pid, FifoEnd>> = Mutex::new(BTreeMap::new());

/// Syncs a FIFO's buffer flags with its open counts and wakes everything that might care: blocked
/// readers/writers and anyone waiting in `fifo_open` or `poll` (both block as `Polling`).
fn fifo_changed(fifo: &Fifo) {
    if let Some(pipe) = PIPES.lock().get_mut(&fifo.pipe_id) {
        pipe.read_closed = fifo.readers == 0;
        pipe.write_closed = fifo.writers == 0;
    }
    wake_blocked_readers(fifo.pipe_id);
    wake_blocked_writers(fifo.pipe_id);
}

/// Real `open(2)` of a FIFO: `O_RDONLY` waits for a writer and `O_WRONLY` for a reader, unless
/// `O_NONBLOCK` (then a write-only open with no reader fails `ENXIO`). `O_RDWR` never waits, as on
/// Linux and the BSDs. Returns the new fd or `-errno`. Exported to modules as
/// `oxidebsd_fifo_open`.
pub(crate) extern "C" fn oxidebsd_fifo_open(key: u64, flags: u64) -> i64 {
    const O_ACCMODE: u64 = 3;
    const O_WRONLY: u64 = 1;
    const O_RDWR: u64 = 2;
    const O_NONBLOCK: u64 = 0o4000;
    let (read, write) = match flags & O_ACCMODE {
        O_WRONLY => (false, true),
        O_RDWR => (true, true),
        _ => (true, false),
    };
    let nonblock = flags & O_NONBLOCK != 0;
    if let Err(e) = crate::fs::fd::check_room(1) {
        return -e;
    }

    let (wait_for_writer, wait_for_reader, seen) = {
        let mut fifos = FIFOS.lock();
        if !read && nonblock && fifos.get(&key).is_none_or(|f| f.readers == 0) {
            return -(crate::syscall::ENXIO as i64);
        }
        let fifo = fifos.entry(key).or_insert_with(|| Fifo {
            pipe_id: new_pipe_buffer(),
            readers: 0,
            writers: 0,
            reader_opens: 0,
            writer_opens: 0,
        });
        if read {
            fifo.readers += 1;
            fifo.reader_opens += 1;
        }
        if write {
            fifo.writers += 1;
            fifo.writer_opens += 1;
        }
        fifo_changed(fifo);
        (
            read && !write && !nonblock && fifo.writers == 0,
            write && !read && fifo.readers == 0,
            (fifo.reader_opens, fifo.writer_opens),
        )
    };

    if wait_for_writer || wait_for_reader {
        let caller = scheduler::current_pid();
        FIFO_OPENING.lock().insert(caller, FifoEnd { key, read, write });
        loop {
            {
                let fifos = FIFOS.lock();
                let fifo = fifos.get(&key).expect("a FIFO with an opener waiting on it exists");
                if (wait_for_writer && fifo.writer_opens != seen.1)
                    || (wait_for_reader && fifo.reader_opens != seen.0)
                {
                    break;
                }
            }
            if process::signals::has_interrupting_signal_now(caller) {
                FIFO_OPENING.lock().remove(&caller);
                fifo_release(key, read, write);
                return -(crate::syscall::EINTR as i64);
            }
            process::table().lock().get_mut(&caller).unwrap().state =
                ProcState::Blocked(BlockReason::Polling(u64::MAX));
            // Opened through the filesystem, which holds its lock: the other end's open needs it.
            let held = crate::fs::fslock::release_for_sleep();
            scheduler::schedule();
            crate::fs::fslock::reacquire(held);
        }
        FIFO_OPENING.lock().remove(&caller);
    }

    let real_fd = crate::fs::fd::oxidebsd_alloc_fd();
    FIFO_ENDS.lock().insert(real_fd, FifoEnd { key, read, write });
    use crate::fs::fd::{FNONBLOCK, FREAD, FWRITE};
    let flag = if read { FREAD } else { 0 } | if write { FWRITE } else { 0 } | if nonblock { FNONBLOCK } else { 0 };
    let fd = crate::fs::fd::finstall(real_fd, &FIFO_OPS, key, flag, crate::fs::fd::FdKind::Fifo(key));
    if fd < 0 {
        // Files were opened elsewhere while this open waited for the other end.
        FIFO_ENDS.lock().remove(&real_fd);
        fifo_release(key, read, write);
        return fd;
    }
    fd
}

/// Called when `pid` terminates: undoes a FIFO open it was still blocked in.
pub(crate) fn abandon_fifo_open(pid: process::Pid) {
    let opening = FIFO_OPENING.lock().remove(&pid);
    if let Some(end) = opening {
        fifo_release(end.key, end.read, end.write);
    }
}

/// Drops one open end's counts; the last one out takes the buffer with it.
fn fifo_release(key: u64, read: bool, write: bool) {
    let mut fifos = FIFOS.lock();
    let Some(fifo) = fifos.get_mut(&key) else {
        return;
    };
    if read {
        fifo.readers -= 1;
    }
    if write {
        fifo.writers -= 1;
    }
    fifo_changed(fifo);
    if fifo.readers == 0 && fifo.writers == 0 {
        let pipe_id = fifo.pipe_id;
        fifos.remove(&key);
        PIPES.lock().remove(&pipe_id);
    }
}

fn fifo_pipe(real_fd: u64) -> Option<u64> {
    let key = FIFO_ENDS.lock().get(&real_fd)?.key;
    Some(FIFOS.lock().get(&key)?.pipe_id)
}

extern "C" fn fifo_read(real_fd: u64, uio: *mut Uio, _flags: u64) -> i64 {
    match fifo_pipe(real_fd) {
        // SAFETY: as in pipe_read.
        Some(pipe_id) => blocking_read(pipe_id, unsafe { &mut *uio }, real_fd),
        None => -EBADF,
    }
}

extern "C" fn fifo_write(real_fd: u64, uio: *mut Uio, _flags: u64) -> i64 {
    match fifo_pipe(real_fd) {
        // SAFETY: as in pipe_read.
        Some(pipe_id) => write_into(pipe_id, unsafe { &mut *uio }, real_fd),
        None => -EBADF,
    }
}

extern "C" fn fifo_close(real_fd: u64) -> i64 {
    let Some(end) = FIFO_ENDS.lock().remove(&real_fd) else {
        return -EBADF;
    };
    fifo_release(end.key, end.read, end.write);
    0
}

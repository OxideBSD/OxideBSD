//! The hostile-pointer sweep: every system call number, called with arguments that are pointers a
//! program should never get the kernel to follow.
//!
//! A system call that trusts a user pointer is how a local program makes the kernel write (or read)
//! memory of its choosing, and that is arbitrary code execution. So each call here gets four
//! arguments drawn from a pool of the worst values: kernel text, data, heap and stack addresses and
//! two canary blocks in kernel memory (from the kernel half, `SYS_TEST_FUZZ` step 0), the physical
//! memory window, the user/kernel boundary and addresses that wrap, read-only and `PROT_NONE` pages,
//! the end of a mapping with nothing after it, lengths that overflow, and real descriptors of every
//! kind. After every call the child checks that:
//!
//!  - the kernel's canaries are unchanged (`SYS_TEST_FUZZ` step 1): nothing wrote kernel memory
//!    through a user pointer;
//!  - the read-only pages (an anonymous one, and a private mapping of a file page the page cache
//!    shares) still hold what they did: nothing wrote through a read-only mapping;
//!  - no byte of the child's buffers or scratch file holds the canaries' magic string: nothing read
//!    kernel memory through a user pointer and handed it back.
//!
//! And the parent checks the canaries again after the child has exited (what the kernel does at
//! exit with `set_tid_address` and the robust list it was given), kills a child that stops making
//! progress (a call that blocks for good) and reports which call it was in, and fails on a child
//! killed by a signal. A kernel fault or panic fails the test outright, with the call that did it
//! the last line printed: every call is printed before it is made.
//!
//! Two more things make the arguments hostile *inside* a structure: before each call the child refills
//! its buffers with hostile words (`hostile_fill`: every word a kernel address, a huge length, a
//! negative count), so a call that takes a pointer to an `iovec`, a `msghdr`, an `argv` array, a
//! timespec or a `select` request finds its nested pointers and counts hostile, not zero. And the
//! calls the main sweep skips because they can block (`BLOCKING`: `wait4`, `poll`, `select`, `futex`,
//! `msgrcv`, `nanosleep`, `execve`, ...) run in `run_blocking`, one child per call and attempt, with a
//! short watchdog: a child that blocks is killed and that is fine (the leak check and the kernel's
//! `doomwatch` catch what it leaves behind); a kernel fault, a canary change or a signal death is not.

use super::*;

const SYS_CLOCK_GETTIME: u64 = 138;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_PIPE: u64 = 105;
const SYS_SOCKET: u64 = 140;
const SYS_FCNTL: u64 = 151;
const SYS_DUP2: u64 = 106;
const SYS_KILL: u64 = 116;
const SYS_SET_FS_BASE: u64 = 103;
const SYS_TEST_FUZZ: u64 = 9994;

const SWEEP_ROUNDS: u64 = 4;
const BLOCK_ATTEMPTS: u64 = 8;
const BLOCK_CALLS: u64 = 160;
/// A blocking-sweep child quiet for this long is blocked in its call (which is no finding).
const BLOCK_STUCK_MS: u64 = 400;
const BLOCK_SEED_BASE: u64 = 0xB10C_0000_0000_0001;
const TRUE_PATH: &[u8] = b"/bin/true";
const CALLS_PER_NR: u64 = 24;
const MAX_NR: u64 = 600;
const SWEEP_SEED_BASE: u64 = 0xACE0_0000_0000_0001;
/// A child that makes no progress for this long is stuck in a call that does not return.
const STUCK_MS: u64 = 8000;
const MAGIC: &[u8; 8] = b"KSECRET!";
const KERNEL_TARGETS: usize = 16;
const WNOHANG: u64 = 1;
const SIGKILL: u64 = 9;
const SIGPIPE: u64 = 13;

/// Calls the sweep does not make, and why.
fn skipped(nr: u64) -> bool {
    matches!(
        nr,
        1 | 556 // exit, exit_group: ends the child
        | 2 | 555 | 586 // fork, clone, vfork: the processes stage
        | 6 | 106 | 436 // close, dup2, close_range: would close this program's own descriptors
        | 7 // wait4: blocks
        | 23 | 148 | 575 // select, poll, ppoll: block
        | 59 | 574 // execve, execveat: replace the child
        | 116 | 200 | 496 // kill, tkill, sigqueue: could hit the parent
        | 119 // sigreturn: a forged frame is its own test
        | 139 | 230 | 202 | 557 // nanosleep, clock_nanosleep, futex, futex_requeue: block
        | 176 | 584 // unmount, nmount: the file systems the test runs on
        | 227 | 576 // clock_settime, sethostname
        | 486 // reboot
        | 495 | 529 | 530 // sigtimedwait, pause, sigsuspend: block
        | 538 | 539 | 547 | 549 | 551 | 552 // mq_timedsend/receive, semop, semtimedop, msgsnd, msgrcv: block
        | 558 // get_keyevent: blocks
    )
}

/// What `run_blocking` runs: the calls the main sweep skips that a disposable child can make.
/// Left out for good: exit/exit_group (nothing to learn), kill/tkill/sigqueue (could hit the parent),
/// reboot, clock_settime, unmount, nmount (system-wide), close/dup2/close_range (the child's own
/// descriptors; their arguments are plain integers, fuzzed by the unit tests).
const BLOCKING: [u64; 25] = [
    7, 23, 148, 575, 202, 557, 139, 230, 495, 529, 530, 538, 539, 547, 549, 551, 552, 558, 59, 574, 119, 576, 2, 555, 586,
];

#[repr(C, align(4096))]
struct Page([u8; 4096]);

/// Ordinary writable buffers in the child's own memory: valid pointers for calls to use.
static mut BUFS: [Page; 4] = [const { Page([0; 4096]) }; 4];

const PATHS: [&[u8]; 7] = [b"/tmp/sw.dat", b"/tmp", b"/dev/zero", b".", b"/tmp/sw.dir/x", b"/", b""];
const LENS: [u64; 22] = [
    0, 1, 2, 4, 8, 16, 24, 64, 255, 256, 4095, 4096, 4097, 65536, 1 << 20, 1 << 31, (1 << 31) - 1, 1 << 32, (1 << 32) + 1,
    u64::MAX, u64::MAX - 1, i64::MAX as u64,
];

struct Pool {
    /// The slave end of a pseudo-terminal the child uses as its descriptors 1 and 2.
    slave: u64,
    kern: [u64; KERNEL_TARGETS],
    ptrs: [u64; 24],
    n_ptrs: usize,
    fds: [u64; 12],
    n_fds: usize,
    ro_anon: u64,
    ro_file: u64,
}

struct Sweep {
    rng: Rng,
    pool: Pool,
    round: u64,
    hb: u64,
}

fn step(step: u64, a1: u64) -> i64 {
    match unsafe { syscall(SYS_TEST_FUZZ, step, a1, 0) } {
        Ok(v) => v as i64,
        Err(e) => -(e as i64),
    }
}

pub(crate) fn now_ms() -> u64 {
    let mut ts = [0u64; 2];
    let _ = unsafe { syscall(SYS_CLOCK_GETTIME, 0, ts.as_mut_ptr() as u64, 0) };
    ts[0] * 1000 + ts[1] / 1_000_000
}

fn hex_into(buf: &mut [u8], pos: &mut usize, v: u64) {
    buf[*pos] = b' ';
    *pos += 1;
    for i in 0..16 {
        let d = ((v >> (60 - 4 * i)) & 0xf) as u8;
        buf[*pos] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
        *pos += 1;
    }
}

fn mmap(addr: u64, len: u64, prot: u64, flags: u64, fd: u64, off: u64) -> bool {
    let packed = (fd & 0xffff_ffff) | off << 32;
    let r = unsafe { syscall4(SYS_MMAP, addr, len, prot | flags << 8, packed) };
    r == Ok(addr)
}

fn nonblocking(fd: u64) {
    let _ = unsafe { syscall(SYS_FCNTL, fd, 4, 0o4000) };
}

/// Children share the parent's open file descriptions, so a hostile `fcntl(F_SETFL)` in one round can
/// leave a descriptor blocking for the next: every child sets the pool's pipes, socket and terminal
/// non-blocking again before it starts (a `read` that then blocks is the sweep's own doing).
fn renew_nonblocking(pool: &Pool) {
    for &i in &[4usize, 5, 6, 8, 9] {
        nonblocking(pool.fds[i]);
    }
}

/// Builds the pool in the parent, so every child inherits the same mappings and descriptors.
fn build_pool(fds: (u64, u64, u64)) -> Pool {
    let base = SCRATCH_BASE + 0x70_0000;
    let (anon, file, none, edge, gone) = (base, base + 0x1000, base + 0x2000, base + 0x3000, base + 0x8000);
    fill_scratch(fds.0);
    if !mmap(anon, PAGE, PROT_READ, MAP_FIXED | MAP_ANON | MAP_PRIVATE, 0xffff_ffff, 0)
        || !mmap(file, PAGE, PROT_READ, MAP_FIXED | MAP_PRIVATE, fds.0, 2 * PAGE)
        || !mmap(none, PAGE, 0, MAP_FIXED | MAP_ANON | MAP_PRIVATE, 0xffff_ffff, 0)
        || !mmap(edge, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_ANON | MAP_PRIVATE, 0xffff_ffff, 0)
    {
        fail(b"sweep: could not make the pool's pages");
    }
    // The second page of `edge` goes: a range from the first page's end runs into nothing.
    let _ = unsafe { syscall(SYS_MUNMAP, edge + PAGE, PAGE, 0) };
    // Touch the file page so it is mapped before the checks compare it.
    let _ = unsafe { read_volatile(file as *const u8) };

    let mut kern = [0u64; KERNEL_TARGETS];
    if step(0, kern.as_mut_ptr() as u64) != KERNEL_TARGETS as i64 {
        fail(b"sweep: the kernel half gave no targets");
    }

    let mut ptrs = [0u64; 24];
    let mut n = 0;
    let bufs = (&raw mut BUFS) as u64;
    let mut push = |v: u64| {
        ptrs[n] = v;
        n += 1;
    };
    for i in 0..4 {
        push(bufs + i * PAGE);
    }
    push(bufs + PAGE - 8); // 8 bytes before the next buffer: valid for 8, a longer range reads on
    push(anon);
    push(file);
    push(none);
    push(edge + PAGE - 8); // the last 8 bytes before nothing
    push(gone);
    push(0);
    push(1);
    push(0xfff);
    push(0x1000);
    push(0x7fff_ffff_f000);
    for p in PATHS {
        push(p.as_ptr() as u64);
    }
    let n_ptrs = n;

    // Descriptors: real ones of every kind, and 0 is /dev/null so a read of it ends.
    let mut pipefd = [0i32; 2];
    let _ = unsafe { syscall(SYS_PIPE, pipefd.as_mut_ptr() as u64, 0, 0) };
    let sock = unsafe { syscall(SYS_SOCKET, 2, 2, 0) }.unwrap_or(0xffff);
    let dir = open(b"/tmp", 0, 0).unwrap_or(0xffff);
    let null = open(b"/dev/null", O_RDWR, 0).unwrap_or(0xffff);
    let _ = unsafe { syscall(SYS_DUP2, null, 0, 0) };
    // A pseudo-terminal of the child's own: /dev/ptmx, its number (TIOCGPTN), unlocked
    // (TIOCSPTLCK), and its slave /dev/pts/N.
    let master = open(b"/dev/ptmx", O_RDWR, 0).unwrap_or(0xffff);
    let (mut n, zero) = (0u32, 0u32);
    let _ = unsafe { syscall(124, master, 0x8004_5430, (&raw mut n) as u64) };
    let _ = unsafe { syscall(124, master, 0x4004_5431, (&raw const zero) as u64) };
    let mut path = *b"/dev/pts/\0\0\0\0\0\0\0\0";
    let mut len = 9;
    let mut digits = [0u8; 8];
    let (mut m, mut d) = (n, 0);
    loop {
        digits[d] = b'0' + (m % 10) as u8;
        m /= 10;
        d += 1;
        if m == 0 {
            break;
        }
    }
    while d > 0 {
        d -= 1;
        path[len] = digits[d];
        len += 1;
    }
    let slave = open(&path[..len], O_RDWR, 0).unwrap_or_else(|_| fail(b"sweep: could not open a pseudo-terminal slave"));
    let fds = [fds.0, fds.1, fds.2, dir, pipefd[0] as u64, pipefd[1] as u64, sock, null, slave, master, 0xffff_ffff, 1000];
    for fd in [pipefd[0] as u64, pipefd[1] as u64, sock, slave, master] {
        nonblocking(fd);
    }
    Pool { slave, kern, ptrs, n_ptrs, fds, n_fds: fds.len(), ro_anon: anon, ro_file: file }
}

impl Sweep {
    fn pick(&mut self, list: &[u64]) -> u64 {
        list[self.rng.below(list.len() as u64) as usize]
    }

    fn pointer(&mut self) -> u64 {
        let v = if self.rng.chance(2) {
            let k = self.pool.kern;
            self.pick(&k)
        } else {
            let p = self.pool.ptrs;
            p[self.rng.below(self.pool.n_ptrs as u64) as usize]
        };
        match self.rng.below(8) {
            0 => v.wrapping_add(self.rng.below(64)),
            1 => v.wrapping_sub(self.rng.below(64)),
            _ => v,
        }
    }

    fn arg(&mut self, index: usize) -> u64 {
        match self.rng.below(100) {
            0..=44 => self.pointer(),
            45..=64 => self.pick(&LENS),
            65..=89 => {
                let fds = self.pool.fds;
                fds[self.rng.below(self.pool.n_fds as u64) as usize]
            }
            90..=96 if index > 0 => self.pointer(),
            _ => self.rng.next(),
        }
    }

    /// One hostile word: a pointer, a length, a negative number, or a small count.
    fn word(&mut self) -> u64 {
        match self.rng.below(10) {
            0..=4 => self.pointer(),
            5 | 6 => self.pick(&LENS),
            7 => (self.rng.below(64) as i64).wrapping_neg() as u64,
            8 => self.rng.below(16),
            _ => self.rng.next(),
        }
    }

    /// Refills one of the buffers (or leaves them as the last call did) so a structure a call reads
    /// from it has hostile fields: mostly all hostile, or mostly zero with a few hostile words.
    fn hostile_fill(&mut self) {
        let mode = self.rng.below(8);
        if mode >= 6 {
            return;
        }
        let page = self.rng.below(4) as usize;
        // SAFETY: BUFS is this program's own static, four pages; the words are written volatile so the
        // compiler cannot see them as dead.
        let base = unsafe { (&raw mut BUFS).cast::<Page>().add(page).cast::<u64>() };
        let words = PAGE as usize / 8;
        match mode {
            0 | 1 => {
                for i in 0..words {
                    let w = self.word();
                    unsafe { write_volatile(base.add(i), w) };
                }
            }
            2 | 3 => {
                // A structure of a few words at the start, zeros after (a call that reads `len`
                // entries of a table walks into the zeros).
                let head = 2 + self.rng.below(14) as usize;
                for i in 0..words {
                    let w = if i < head { self.word() } else { 0 };
                    unsafe { write_volatile(base.add(i), w) };
                }
            }
            _ => {
                for i in 0..words {
                    unsafe { write_volatile(base.add(i), 0) };
                }
                for _ in 0..1 + self.rng.below(4) {
                    let at = self.rng.below(32) as usize;
                    let w = self.word();
                    unsafe { write_volatile(base.add(at), w) };
                }
            }
        }
    }

    /// Prints a call before it is made: a kernel fault leaves it as the last line.
    fn announce(&self, nr: u64, a: &[u64; 4]) {
        let mut buf = [0u8; 128];
        let mut pos = 0;
        for &b in b"  sweep call " {
            buf[pos] = b;
            pos += 1;
        }
        // The call number in decimal.
        let mut digits = [0u8; 4];
        let (mut n, mut d) = (nr, 0);
        loop {
            digits[d] = b'0' + (n % 10) as u8;
            n /= 10;
            d += 1;
            if n == 0 {
                break;
            }
        }
        while d > 0 {
            d -= 1;
            buf[pos] = digits[d];
            pos += 1;
        }
        for v in a {
            hex_into(&mut buf, &mut pos, *v);
        }
        buf[pos] = b'\n';
        pos += 1;
        write_bytes(&buf[..pos]);
    }

    fn finding(&self, what: &[u8]) -> ! {
        write_bytes(b"syscall-fuzz-smoke: FINDING (sweep round ");
        write_num(self.round);
        write_bytes(b"): ");
        write_bytes(what);
        write_bytes(b" (the call above)\n");
        exit(2)
    }

    /// The checks after every call.
    fn check(&self) {
        if step(1, 0) != 0 {
            self.finding(b"kernel memory changed: a system call wrote through a user pointer");
        }
        let ro = unsafe { core::slice::from_raw_parts(self.pool.ro_anon as *const u8, PAGE as usize) };
        if ro.iter().any(|&b| b != 0) {
            self.finding(b"a read-only anonymous page was written");
        }
        let rf = unsafe { core::slice::from_raw_parts(self.pool.ro_file as *const u8, PAGE as usize) };
        if rf.iter().any(|&b| b != 0xA2) {
            self.finding(b"a read-only mapping of a file page was written");
        }
        let bufs = unsafe { core::slice::from_raw_parts((&raw const BUFS).cast::<u8>(), 4 * PAGE as usize) };
        if bufs.windows(MAGIC.len()).any(|w| w == MAGIC) {
            self.finding(b"kernel memory was copied into a user buffer");
        }
    }

    /// The scratch file read back, for the magic: a call that wrote kernel memory into the file.
    fn check_files(&self, fd: u64) {
        let mut page = [0u8; PAGE as usize];
        for i in 0..FILE_PAGES as u64 {
            let n = unsafe { syscall4(SYS_PREAD, fd, page.as_mut_ptr() as u64, PAGE, i * PAGE) }.unwrap_or(0) as usize;
            if page[..n.min(page.len())].windows(MAGIC.len()).any(|w| w == MAGIC) {
                self.finding(b"kernel memory was written into the scratch file");
            }
        }
    }
}

/// Memory this program lives on: its image, the sweep's pool and progress page, its stack. A call
/// that maps, unmaps or protects a range overlapping them would be doing what it was asked (a valid
/// `munmap` of the program's own pages), and end the program, which is no finding. Such a call gets a
/// harmless page instead; ranges that start anywhere else, kernel addresses included, are left alone.
fn tame(nr: u64, a: &mut [u64; 4]) {
    const PROTECTED: [(u64, u64); 3] = [
        (0x1340_0000, 0x1350_0000),
        (SCRATCH_BASE + 0x70_0000, SCRATCH_BASE + 0x80_0000),
        (0x7fff_f000_0000, 0x8000_0000_0000),
    ];
    // prlimit64's first argument is a process: given 1 it set the limits of this program's parent
    // (it is root, so that is allowed), which every later child inherited (no address space at all).
    // The caller only: pid 0.
    if nr == 478 {
        a[0] = 0;
    }
    if matches!(nr, 100 | 101 | 492) {
        let end = a[0].saturating_add(a[1]);
        if PROTECTED.iter().any(|&(lo, hi)| a[0] < hi && end > lo) {
            a[0] = 0x1000;
            a[1] = PAGE;
        }
    }
}

/// The child: every call number, `CALLS_PER_NR` times.
fn child(round: u64, pool: Pool, hb: u64, fd_file: u64) -> ! {
    // Output moves to descriptor 50 (the console); descriptors 1 and 2 become the pseudo-terminal's
    // slave, so a small integer a call gets for a descriptor lands there, not on the console.
    const OUT: u64 = 50;
    let _ = unsafe { syscall(SYS_DUP2, STDOUT, OUT, 0) };
    OUT_FD.store(OUT, core::sync::atomic::Ordering::Relaxed);
    let _ = unsafe { syscall(SYS_DUP2, pool.slave, 1, 0) };
    let _ = unsafe { syscall(SYS_DUP2, pool.slave, 2, 0) };
    renew_nonblocking(&pool);
    let mut sw = Sweep { rng: Rng((SWEEP_SEED_BASE + round) | 1), pool, round, hb };
    let mut calls: u64 = 0;
    let mut free_before = mem_free_kib();
    for nr in 1..=MAX_NR {
        if skipped(nr) {
            continue;
        }
        // Can memory still be had? Fresh pages mapped and touched: a call that leaves the system
        // unable to give a process a frame (with memory free) kills this child here, and the call
        // above is the last of the group that did it.
        let probe = SCRATCH_BASE + 0x7c_0000;
        if mmap(probe, 16 * PAGE, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_ANON | MAP_PRIVATE, 0xffff_ffff, 0) {
            for i in 0..16 {
                unsafe { write_volatile((probe + i * PAGE) as *mut u8, 1) };
            }
            let _ = unsafe { syscall(SYS_MUNMAP, probe, 16 * PAGE, 0) };
        }
        // Memory a call group took (the child's own mappings come back when it exits; what a
        // persistent kernel object takes does not): reported when large, to find what takes it.
        let free = mem_free_kib();
        if free_before > free + 16 * 1024 {
            write_bytes(b"  (sweep: free memory fell by ");
            write_num(free_before - free);
            write_bytes(b" KiB during the calls before call ");
            write_num(nr);
            write_bytes(b")\n");
        }
        free_before = free;
        for _ in 0..CALLS_PER_NR {
            sw.hostile_fill();
            let mut a = [sw.arg(0), sw.arg(1), sw.arg(2), sw.arg(3)];
            tame(nr, &mut a);
            calls += 1;
            // Progress for the parent's watchdog: the call number and how many calls so far.
            unsafe {
                write_volatile(sw.hb as *mut u64, calls);
                write_volatile((sw.hb + 8) as *mut u64, nr);
            }
            sw.announce(nr, &a);
            let r = unsafe { syscall4(nr, a[0], a[1], a[2], a[3]) };
            // A new thread-pointer base must be a user address: a kernel one would let user code
            // read kernel memory through %fs.
            if nr == SYS_SET_FS_BASE && r.is_ok() && a[0] >= 0x8000_0000_0000 {
                sw.finding(b"set_fs_base accepted an address outside the user range");
            }
            sw.check();
            if calls % 128 == 0 {
                sw.check_files(fd_file);
            }
        }
    }
    sw.check_files(fd_file);
    exit(0)
}

/// The child of the blocking sweep: one call number, `BLOCK_CALLS` hostile calls.
fn blocking_child(nr: u64, attempt: u64, pool: Pool, hb: u64, fd_file: u64) -> ! {
    const OUT: u64 = 50;
    let _ = unsafe { syscall(SYS_DUP2, STDOUT, OUT, 0) };
    OUT_FD.store(OUT, core::sync::atomic::Ordering::Relaxed);
    let _ = unsafe { syscall(SYS_DUP2, pool.slave, 1, 0) };
    let _ = unsafe { syscall(SYS_DUP2, pool.slave, 2, 0) };
    renew_nonblocking(&pool);
    let mut sw = Sweep { rng: Rng((BLOCK_SEED_BASE + nr * 1000 + attempt) | 1), pool, round: nr, hb };
    for i in 0..BLOCK_CALLS {
        sw.hostile_fill();
        let mut a = [sw.arg(0), sw.arg(1), sw.arg(2), sw.arg(3)];
        tame(nr, &mut a);
        match nr {
            7 => {
                // A zombie to reap, so the status and rusage pointers are written, not just parsed.
                if let Ok(0) = unsafe { syscall(SYS_FORK, 0, 0, 0) } {
                    exit(0);
                }
                for _ in 0..4 {
                    let _ = unsafe { syscall(SYS_SCHED_YIELD, 0, 0, 0) };
                }
                if sw.rng.chance(2) {
                    a[0] = u64::MAX;
                }
                a[2] |= WNOHANG;
            }
            // A thread (CLONE_VM, CLONE_THREAD) would run on the hostile stack this call names.
            555 => a[0] &= !(0x100 | 0x10000),
            59 if sw.rng.chance(2) => {
                a[0] = TRUE_PATH.as_ptr() as u64;
                a[1] = TRUE_PATH.len() as u64;
            }
            _ => {}
        }
        unsafe {
            write_volatile(sw.hb as *mut u64, i + 1);
            write_volatile((sw.hb + 8) as *mut u64, nr);
        }
        sw.announce(nr, &a);
        let r = unsafe { syscall4(nr, a[0], a[1], a[2], a[3]) };
        if r == Ok(0) && matches!(nr, 2 | 555 | 586) {
            exit(0); // the new process
        }
        sw.check();
    }
    sw.check_files(fd_file);
    exit(0)
}

/// Runs the calls the main sweep skips (`BLOCKING`), each in disposable children.
fn run_blocking(pool: &Pool, hb: u64, fd_file: u64) {
    let free_before = mem_free_kib();
    for &nr in BLOCKING.iter() {
        let mut blocked = 0u64;
        for attempt in 0..BLOCK_ATTEMPTS {
            unsafe {
                write_volatile(hb as *mut u64, 0);
                write_volatile((hb + 8) as *mut u64, 0);
            }
            let pid = match unsafe { syscall(SYS_FORK, 0, 0, 0) } {
                Ok(0) => blocking_child(nr, attempt, build_copy(pool), hb, fd_file),
                Ok(pid) => pid,
                Err(_) => fail(b"blocking sweep: fork"),
            };
            let (mut last, mut since) = (0u64, now_ms());
            let mut status: i32 = 0;
            let mut killed = false;
            loop {
                match unsafe { syscall(SYS_WAIT4, pid, &mut status as *mut i32 as u64, WNOHANG) } {
                    Ok(0) => {}
                    Ok(_) => break,
                    Err(_) => fail(b"blocking sweep: wait4"),
                }
                let progress = unsafe { read_volatile(hb as *const u64) };
                if progress != last {
                    (last, since) = (progress, now_ms());
                } else if now_ms().saturating_sub(since) > BLOCK_STUCK_MS {
                    let _ = unsafe { syscall(SYS_KILL, pid, SIGKILL, 0) };
                    let _ = unsafe { syscall(SYS_WAIT4, pid, &mut status as *mut i32 as u64, 0) };
                    killed = true;
                    blocked += 1;
                    break;
                }
                let _ = unsafe { syscall(SYS_SCHED_YIELD, 0, 0, 0) };
            }
            let status = status as u64;
            if !killed && status & 0x7f != 0 && status & 0x7f != SIGPIPE {
                write_bytes(b"syscall-fuzz-smoke: the blocking sweep's child was killed by signal ");
                write_num(status & 0x7f);
                write_bytes(b" in system call ");
                write_num(nr);
                write_bytes(b" (the call above)\n");
                fail(b"a hostile call killed its caller");
            }
            if !killed && status & 0x7f == 0 && (status >> 8) & 0xff != 0 {
                fail(b"the blocking sweep reported a finding (above)");
            }
            if step(1, 0) != 0 {
                write_bytes(b"syscall-fuzz-smoke: kernel memory changed in the blocking sweep, system call ");
                write_num(nr);
                write_bytes(b" (the call above)\n");
                fail(b"kernel memory changed");
            }
            // Strays (zombies from wait4's helper, forks, a successful exec) are ours now.
            while let Ok(n) = unsafe { syscall(SYS_WAIT4, u64::MAX, 0, WNOHANG) } {
                if n == 0 {
                    break;
                }
            }
        }
        write_bytes(b"  blocking sweep: call ");
        write_num(nr);
        write_bytes(b", blocked in ");
        write_num(blocked);
        write_bytes(b" of ");
        write_num(BLOCK_ATTEMPTS);
        write_bytes(b" children\n");
    }
    write_bytes(b"syscall-fuzz-smoke: free memory across the blocking sweep ");
    write_num(free_before);
    write_bytes(b" KiB -> ");
    write_num(mem_free_kib());
    write_bytes(b" KiB\n");
}

/// Runs the sweep: `SWEEP_ROUNDS` children, each watched.
pub fn run(fds: (u64, u64, u64)) {
    let pool = build_pool(fds);
    // A page the parent and the child share, for the child's progress.
    let hb = SCRATCH_BASE + 0x78_0000;
    if !mmap(hb, PAGE, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_ANON | MAP_SHARED, 0xffff_ffff, 0) {
        fail(b"sweep: no shared page for the watchdog");
    }
    for round in 0..SWEEP_ROUNDS {
        write_bytes(b"syscall-fuzz-smoke: sweep round ");
        write_num(round);
        write_bytes(b"\n");
        unsafe {
            write_volatile(hb as *mut u64, 0);
            write_volatile((hb + 8) as *mut u64, 0);
        }
        let pid = match unsafe { syscall(SYS_FORK, 0, 0, 0) } {
            Ok(0) => child(round, build_copy(&pool), hb, fds.0),
            Ok(pid) => pid,
            Err(_) => fail(b"sweep: fork"),
        };
        let (mut last, mut since) = (0u64, now_ms());
        let mut beat = now_ms();
        let mut status: i32 = 0;
        loop {
            match unsafe { syscall(SYS_WAIT4, pid, &mut status as *mut i32 as u64, WNOHANG) } {
                Ok(0) => {}
                Ok(_) => break,
                Err(_) => fail(b"sweep: wait4"),
            }
            let progress = unsafe { read_volatile(hb as *const u64) };
            if progress != last {
                (last, since) = (progress, now_ms());
                beat = now_ms();
            } else if now_ms().saturating_sub(beat) > 2000 {
                // The child is quiet: say the parent is still running, and where the child is.
                beat = now_ms();
                write_bytes(b"  (sweep watchdog: child still in call ");
                write_num(unsafe { read_volatile((hb + 8) as *const u64) });
                write_bytes(b", ");
                write_num(now_ms().saturating_sub(since));
                write_bytes(b" ms without progress)\n");
            }
            if progress == last && now_ms().saturating_sub(since) > STUCK_MS {
                let nr = unsafe { read_volatile((hb + 8) as *const u64) };
                let _ = unsafe { syscall(SYS_KILL, pid, SIGKILL, 0) };
                let _ = unsafe { syscall(SYS_WAIT4, pid, &mut status as *mut i32 as u64, 0) };
                write_bytes(b"syscall-fuzz-smoke: the sweep's child made no progress for ");
                write_num(STUCK_MS);
                write_bytes(b" ms, in system call ");
                write_num(nr);
                write_bytes(b" (the call above)\n");
                fail(b"a system call did not return");
            }
            let _ = unsafe { syscall(SYS_SCHED_YIELD, 0, 0, 0) };
        }
        write_bytes(b"syscall-fuzz-smoke: free memory after the round ");
        write_num(mem_free_kib());
        write_bytes(b" KiB\n");
        let status = status as u64;
        if status & 0x7f != 0 && status & 0x7f != SIGPIPE {
            write_bytes(b"syscall-fuzz-smoke: the sweep's child was killed by signal ");
            write_num(status & 0x7f);
            write_bytes(b" in the call above\n");
            fail(b"a hostile call killed its caller");
        }
        if status & 0x7f == 0 && (status >> 8) & 0xff != 0 {
            fail(b"the sweep reported a finding (above)");
        }
        // After the child is gone: what the kernel did at exit with the pointers it had been given
        // (set_tid_address, the robust list).
        if step(1, 0) != 0 {
            fail(b"kernel memory changed when the sweep's child exited (set_tid_address or the robust list)");
        }
    }
    write_bytes(b"syscall-fuzz-smoke: the hostile-pointer sweep found nothing\n");
    run_blocking(&pool, hb, fds.0);
    write_bytes(b"syscall-fuzz-smoke: the blocking-call sweep found nothing\n");
    post_probe(fds);
}

/// After the sweep: can a fresh process still be given an anonymous page, and a private page of a
/// file from the page cache? (The memory rounds that ran after the sweep once died of a false "out
/// of memory" with gigabytes free; each is tried alone, in a child, and what ended it is said.)
fn post_probe(fds: (u64, u64, u64)) {
    for (what, file) in [(&b"an anonymous page"[..], false), (b"a private file page", true)] {
        let base = SCRATCH_BASE + 0x7d_0000;
        let pid = match unsafe { syscall(SYS_FORK, 0, 0, 0) } {
            Ok(0) => {
                if file {
                    if !mmap(base, PAGE, PROT_READ, MAP_FIXED | MAP_PRIVATE, fds.0, 3 * PAGE) {
                        exit(3);
                    }
                    let _ = unsafe { read_volatile(base as *const u8) };
                } else {
                    if !mmap(base, PAGE, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_ANON | MAP_PRIVATE, 0xffff_ffff, 0) {
                        exit(3);
                    }
                    unsafe { write_volatile(base as *mut u8, 1) };
                }
                exit(0)
            }
            Ok(pid) => pid,
            Err(_) => fail(b"post-sweep probe: fork"),
        };
        let mut status: i32 = 0;
        let _ = unsafe { syscall(SYS_WAIT4, pid, &mut status as *mut i32 as u64, 0) };
        write_bytes(b"syscall-fuzz-smoke: after the sweep, ");
        write_bytes(what);
        write_bytes(if status == 0 { b": ok\n" } else { b": FAILED (the child was killed or failed)\n" });
    }
}

/// The pool is plain data, copied for the child (it is built once, before the fork).
fn build_copy(p: &Pool) -> Pool {
    Pool { slave: p.slave, kern: p.kern, ptrs: p.ptrs, n_ptrs: p.n_ptrs, fds: p.fds, n_fds: p.n_fds, ro_anon: p.ro_anon, ro_file: p.ro_file }
}

//! The userland half of `tests/syscall_fuzz_smoke.rs`: a structure-aware system call fuzzer that
//! runs on the real, fully booted kernel.
//!
//! pid 1 (the parent) makes a scratch file and runs `ROUNDS` rounds. Each round forks a child that
//! runs `OPS` random operations from a fixed seed (`SEED_BASE + round`, so a run repeats exactly)
//! and then exits; the parent checks how it ended. A child killed by a signal is replayed once with
//! the same seed and a trace on, so the last operations before the fault are on the serial log. Free
//! memory (`/proc/meminfo`) must come back to where it started once the children are gone.
//!
//! The memory area (this file's `Fuzz`): a window of `PAGES` pages at `WIN` holds a *model*, the
//! state of every page as far as this program can know it (unmapped, mapped with a protection, or
//! unknown after a failure that may have changed it). Operations are `mmap` (anonymous and file,
//! shared and private, `MAP_FIXED` over whatever is there), `munmap`, `mprotect`, `mlock`/`munlock`,
//! `msync`, `brk`, and hostile variants (huge lengths, kernel addresses, unaligned arguments), plus
//! touching pages: directly from ring 3, and through the kernel's copy routines (`read` from
//! `/dev/zero` into a mapping, `pwrite` of a mapping to a sink file, `pread` from the scratch file into
//! it). A page the model knows to be mapped and readable must read back what was last written; one it
//! knows to be writable must take a write. What fails a round:
//!
//!  - a writable and executable mapping is created (W^X),
//!  - the kernel writes through, or reads from, a page the model knows it may not (`read` into a
//!    read-only page that succeeds),
//!  - a page does not hold what was written to it,
//!  - a valid access faults (the child is killed by SIGSEGV: found by the parent),
//!  - the kernel panics, hangs, or loses memory (the test's own guards).
//!
//! Constants shared with the kernel half (`SYS_TEST_EXIT`) must match `tests/syscall_fuzz_smoke.rs`;
//! there is no shared crate across this boundary.
#![no_std]
#![no_main]

pub(crate) mod sweep;

use core::arch::asm;
use core::hint::spin_loop;
use core::panic::PanicInfo;
use core::ptr::{read_volatile, write_volatile};

const SYS_EXIT: u64 = 1;
const SYS_FORK: u64 = 2;
const SYS_READ: u64 = 3;
const SYS_WRITE: u64 = 4;
const SYS_OPEN: u64 = 5;
const SYS_CLOSE: u64 = 6;
const SYS_WAIT4: u64 = 7;
const SYS_PREAD: u64 = 17;
const SYS_PWRITE: u64 = 18;
const SYS_MSYNC: u64 = 26;
const SYS_MMAP: u64 = 100;
const SYS_MUNMAP: u64 = 101;
const SYS_BRK: u64 = 102;
const SYS_FTRUNCATE: u64 = 473;
const SYS_MPROTECT: u64 = 492;
const SYS_MLOCK: u64 = 509;
const SYS_MUNLOCK: u64 = 510;
const SYS_TEST_EXIT: u64 = 9999;

const STDOUT: u64 = 1;
const PAGE: u64 = 4096;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;
const MAP_ANON: u64 = 0x20;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const ENOMEM: u64 = 12;

/// The model's window: `PAGES` pages at `WIN`, well clear of the program, its stack and where the
/// kernel puts a mapping that names no address.
const WIN: u64 = 0x0000_2000_0000_0000;
const PAGES: usize = 128;
const FILE_PAGES: usize = 16;
const FLOATING: usize = 12;

const ROUNDS: u64 = 12;
const OPS: u64 = 2500;
const SEED_BASE: u64 = 0x5EED_F00D_0000_0001;
/// What free memory may be lower by once every child is gone, in KiB (the page cache grows).
const LEAK_SLACK_KIB: u64 = 4096;

const SCRATCH: &[u8] = b"/tmp/syscall-fuzz.dat";
const DEV_ZERO: &[u8] = b"/dev/zero";
const SINK: &[u8] = b"/tmp/syscall-fuzz-sink.dat";

#[inline(always)]
unsafe fn syscall(number: u64, a0: u64, a1: u64, a2: u64) -> Result<u64, u64> {
    unsafe { syscall4(number, a0, a1, a2, 0) }
}

#[inline(always)]
unsafe fn syscall4(number: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> Result<u64, u64> {
    let ret: u64;
    let failed: u8;
    unsafe {
        asm!(
            "syscall",
            "setc {failed}",
            inlateout("rax") number => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            failed = out(reg_byte) failed,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    if failed != 0 { Err(ret) } else { Ok(ret) }
}

/// Where this program's own output goes: descriptor 1, until the sweep's child moves it (it gives
/// descriptors 1 and 2 to a pseudo-terminal, so that what it does to "the terminal" is not done to
/// the console its parent prints on).
static OUT_FD: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(STDOUT);

fn write_bytes(s: &[u8]) {
    unsafe {
        let _ = syscall(SYS_WRITE, OUT_FD.load(core::sync::atomic::Ordering::Relaxed), s.as_ptr() as u64, s.len() as u64);
    }
}

fn write_num(mut n: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    write_bytes(&buf[i..]);
}

fn write_hex(n: u64) {
    let mut buf = [0u8; 18];
    buf[0] = b'0';
    buf[1] = b'x';
    for i in 0..16 {
        let d = ((n >> (60 - 4 * i)) & 0xf) as u8;
        buf[2 + i] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
    }
    write_bytes(&buf);
}

fn test_exit(pass: bool) -> ! {
    unsafe {
        let _ = syscall(SYS_TEST_EXIT, if pass { 0 } else { 1 }, 0, 0);
    }
    loop {
        spin_loop();
    }
}

fn fail(msg: &[u8]) -> ! {
    write_bytes(b"syscall-fuzz-smoke: FAIL: ");
    write_bytes(msg);
    write_bytes(b"\n");
    test_exit(false)
}

fn exit(code: u64) -> ! {
    unsafe {
        let _ = syscall(SYS_EXIT, code, 0, 0);
    }
    loop {
        spin_loop();
    }
}

fn open(path: &[u8], flags: u64, mode: u64) -> Result<u64, u64> {
    unsafe { syscall4(SYS_OPEN, path.as_ptr() as u64, path.len() as u64, flags, mode) }
}

fn close(fd: u64) {
    unsafe {
        let _ = syscall(SYS_CLOSE, fd, 0, 0);
    }
}

/// `MemFree` from `/proc/meminfo`, in KiB.
fn mem_free_kib() -> u64 {
    let fd = open(b"/proc/meminfo", 0, 0).unwrap_or_else(|_| fail(b"open /proc/meminfo"));
    let mut buf = [0u8; 1024];
    let n = unsafe { syscall(SYS_READ, fd, buf.as_mut_ptr() as u64, buf.len() as u64) }
        .unwrap_or_else(|_| fail(b"read /proc/meminfo")) as usize;
    close(fd);
    let text = &buf[..n];
    let key = b"MemFree:";
    let at = text.windows(key.len()).position(|w| w == key).unwrap_or_else(|| fail(b"no MemFree"));
    let mut value = 0u64;
    let mut seen = false;
    for &c in &text[at + key.len()..] {
        match c {
            b'0'..=b'9' => {
                value = value * 10 + (c - b'0') as u64;
                seen = true;
            }
            b' ' | b'\t' if !seen => {}
            _ => break,
        }
    }
    if !seen {
        fail(b"MemFree has no number");
    }
    value
}

// -- the model -------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum St {
    Unmapped,
    Mapped,
    /// A failure may have changed it: never touched, never checked.
    Unknown,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Anon,
    /// A page of the scratch file mapped `MAP_SHARED`: its content is the file page's.
    FileShared,
    FilePrivate,
}

#[derive(Clone, Copy)]
struct Pg {
    st: St,
    prot: u64,
    kind: Kind,
    file_page: usize,
    /// The byte the page's first byte holds, `-1` when not known.
    expect: i16,
}

const FRESH: Pg = Pg { st: St::Unmapped, prot: 0, kind: Kind::Anon, file_page: 0, expect: 0 };

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
}

struct Fuzz {
    rng: Rng,
    pgs: [Pg; PAGES],
    /// The scratch file's pages, first byte of each (`-1`: not known).
    file: [i16; FILE_PAGES],
    floating: [(u64, u64); FLOATING],
    fd_file: u64,
    fd_zero: u64,
    fd_sink: u64,
    seed: u64,
    op: u64,
    trace: bool,
}

fn pg_addr(i: usize) -> u64 {
    WIN + i as u64 * PAGE
}

fn in_window(addr: u64) -> bool {
    addr >= WIN && addr < WIN + PAGES as u64 * PAGE
}

impl Fuzz {
    fn finding(&self, what: &[u8]) -> ! {
        write_bytes(b"syscall-fuzz-smoke: FINDING (seed ");
        write_hex(self.seed);
        write_bytes(b", op ");
        write_num(self.op);
        write_bytes(b"): ");
        write_bytes(what);
        write_bytes(b"\n");
        exit(2)
    }

    /// Passes a result through, printing it in a trace.
    fn traced(&self, r: Result<u64, u64>) -> Result<u64, u64> {
        if self.trace {
            match r {
                Ok(v) => {
                    write_bytes(b"      -> ok ");
                    write_hex(v);
                }
                Err(e) => {
                    write_bytes(b"      -> error ");
                    write_num(e);
                }
            }
            write_bytes(b"\n");
        }
        r
    }

    fn say(&self, what: &[u8], a: u64, b: u64, c: u64) {
        if self.trace {
            write_bytes(b"  op ");
            write_num(self.op);
            write_bytes(b": ");
            write_bytes(what);
            write_bytes(b" ");
            write_hex(a);
            write_bytes(b" ");
            write_hex(b);
            write_bytes(b" ");
            write_hex(c);
            write_bytes(b"\n");
        }
    }

    /// Pages `[p, p+n)`, clamped to the window.
    fn range(&mut self) -> (usize, usize) {
        let p = self.rng.below(PAGES as u64) as usize;
        let n = 1 + self.rng.below(8) as usize;
        (p, n.min(PAGES - p))
    }

    fn set_range(&mut self, p: usize, n: usize, f: impl Fn(&mut Pg)) {
        for i in p..p + n {
            f(&mut self.pgs[i]);
        }
    }

    fn unknown(&mut self, p: usize, n: usize) {
        for i in p..(p + n).min(self.pgs.len()) {
            self.forget(i);
        }
    }

    /// Page `i` may hold anything now. A shared file page is the file's page: what the model knows
    /// of the file at that page goes too, or another mapping of it is checked against a stale record.
    fn forget(&mut self, i: usize) {
        if self.pgs[i].kind == Kind::FileShared && self.pgs[i].st != St::Unmapped {
            self.file[self.pgs[i].file_page] = -1;
        }
        self.pgs[i].st = St::Unknown;
    }

    /// A pick among the protections, W|X (a request that must fail) one time in six.
    fn prot(&mut self) -> u64 {
        if self.rng.chance(6) { PROT_WRITE | PROT_EXEC | self.rng.below(2) } else { self.rng.below(8) }
    }

    // -- mmap -----------------------------------------------------------------------------

    fn mmap_fixed_anon(&mut self) {
        let (p, n) = self.range();
        let prot = self.prot();
        let kind = if self.rng.chance(2) { MAP_SHARED } else { MAP_PRIVATE };
        let flags = MAP_FIXED | MAP_ANON | kind;
        self.say(b"mmap anon fixed", pg_addr(p), n as u64 * PAGE, prot | flags << 8);
        let r = self.traced(unsafe { syscall4(SYS_MMAP, pg_addr(p), n as u64 * PAGE, prot | flags << 8, 0xffff_ffff) });
        match r {
            Ok(addr) => {
                if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0 {
                    self.finding(b"a writable and executable mapping was created");
                }
                if addr != pg_addr(p) {
                    self.finding(b"MAP_FIXED returned another address");
                }
                self.set_range(p, n, |pg| *pg = Pg { st: St::Mapped, prot, kind: Kind::Anon, file_page: 0, expect: 0 });
            }
            Err(ENOMEM) => self.unknown(p, n),
            Err(_) => {}
        }
    }

    fn mmap_fixed_file(&mut self) {
        let (p, n) = self.range();
        let n = n.min(FILE_PAGES);
        let first = self.rng.below((FILE_PAGES - n + 1) as u64) as usize;
        let shared = self.rng.chance(2);
        let prot = self.prot();
        let flags = MAP_FIXED | if shared { MAP_SHARED } else { MAP_PRIVATE };
        let off = first as u64 * PAGE;
        self.say(b"mmap file fixed", pg_addr(p), n as u64 * PAGE, prot | flags << 8);
        self.say(b"  (the file page it starts at)", first as u64, 0, 0);
        let packed = (self.fd_file & 0xffff_ffff) | (off << 32);
        let r = self.traced(unsafe { syscall4(SYS_MMAP, pg_addr(p), n as u64 * PAGE, prot | flags << 8, packed) });
        match r {
            Ok(addr) => {
                if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0 {
                    self.finding(b"a writable and executable mapping was created");
                }
                if addr != pg_addr(p) {
                    self.finding(b"MAP_FIXED returned another address");
                }
                for k in 0..n {
                    self.pgs[p + k] = Pg {
                        st: St::Mapped,
                        prot,
                        kind: if shared { Kind::FileShared } else { Kind::FilePrivate },
                        file_page: first + k,
                        expect: -1,
                    };
                }
            }
            Err(ENOMEM) => self.unknown(p, n),
            Err(_) => {}
        }
    }

    /// A mapping that names no address (or a hint of 0), kept in `floating` and unmapped later. If
    /// the kernel puts it inside the window, the pages it covers become unknown.
    fn mmap_floating(&mut self) {
        let pages = 1 + self.rng.below(32);
        let prot = self.rng.below(4);
        let flags = MAP_ANON | if self.rng.chance(2) { MAP_SHARED } else { MAP_PRIVATE };
        self.say(b"mmap anon", 0, pages * PAGE, prot | flags << 8);
        if let Ok(addr) = unsafe { syscall4(SYS_MMAP, 0, pages * PAGE, prot | flags << 8, 0xffff_ffff) } {
            let slot = self.rng.below(FLOATING as u64) as usize;
            let (old, olen) = self.floating[slot];
            if old != 0 {
                let _ = unsafe { syscall(SYS_MUNMAP, old, olen, 0) };
            }
            self.floating[slot] = (addr, pages * PAGE);
            if addr < WIN + PAGES as u64 * PAGE && addr + pages * PAGE > WIN {
                for i in 0..PAGES {
                    if pg_addr(i) + PAGE > addr && pg_addr(i) < addr + pages * PAGE {
                        self.forget(i);
                    }
                }
            }
        }
    }

    /// Requests that are wrong in some way. None of them may crash the kernel; a MAP_FIXED one at an
    /// address outside the user range must fail.
    fn mmap_hostile(&mut self) {
        const KERNEL_HALF: u64 = 0xffff_8000_0000_0000;
        let choice = self.rng.below(9);
        let (addr, len, prot, flags, must_fail): (u64, u64, u64, u64, bool) = match choice {
            0 => (0, 0, PROT_READ, MAP_ANON | MAP_PRIVATE, true),
            1 => (0, u64::MAX, PROT_READ, MAP_ANON | MAP_PRIVATE, true),
            2 => (0, 1 << 46, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, true),
            3 => (KERNEL_HALF, PAGE, PROT_READ, MAP_ANON | MAP_PRIVATE | MAP_FIXED, true),
            4 => (KERNEL_HALF + 0x1000_0000, PAGE, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE | MAP_FIXED, true),
            5 => (0x7fff_ffff_f000, 4 * PAGE, PROT_READ, MAP_ANON | MAP_PRIVATE | MAP_FIXED, true),
            6 => (WIN + 1, PAGE, PROT_READ, MAP_ANON | MAP_PRIVATE | MAP_FIXED, true),
            7 => (0, PAGE, PROT_READ, 0, true),
            _ => (u64::MAX - PAGE + 1, 2 * PAGE, PROT_READ, MAP_ANON | MAP_PRIVATE | MAP_FIXED, true),
        };
        self.say(b"mmap hostile", addr, len, prot | flags << 8);
        if let Ok(got) = unsafe { syscall4(SYS_MMAP, addr, len, prot | flags << 8, 0xffff_ffff) } {
            if must_fail && flags & MAP_FIXED != 0 {
                self.finding(b"a MAP_FIXED request outside the user range succeeded");
            }
            if got < WIN + PAGES as u64 * PAGE && got + len > WIN && len < (1 << 40) {
                self.unknown(0, PAGES);
            }
            let _ = unsafe { syscall(SYS_MUNMAP, got, len, 0) };
        }
    }

    // -- munmap, mprotect, locks, sync, brk --------------------------------------------------------

    fn munmap(&mut self) {
        let (p, n) = self.range();
        self.say(b"munmap", pg_addr(p), n as u64 * PAGE, 0);
        match self.traced(unsafe { syscall(SYS_MUNMAP, pg_addr(p), n as u64 * PAGE, 0) }) {
            Ok(_) => self.set_range(p, n, |pg| pg.st = St::Unmapped),
            Err(ENOMEM) => self.unknown(p, n),
            Err(_) => {}
        }
        // Unaligned and empty ranges are errors, and change nothing.
        if self.rng.chance(8) {
            let _ = unsafe { syscall(SYS_MUNMAP, pg_addr(p) + 1, PAGE, 0) };
            let _ = unsafe { syscall(SYS_MUNMAP, pg_addr(p), 0, 0) };
        }
    }

    fn mprotect(&mut self) {
        let (p, n) = self.range();
        let prot = self.prot();
        self.say(b"mprotect", pg_addr(p), n as u64 * PAGE, prot);
        match self.traced(unsafe { syscall(SYS_MPROTECT, pg_addr(p), n as u64 * PAGE, prot) }) {
            Ok(_) => {
                if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0 {
                    self.finding(b"mprotect made a page writable and executable");
                }
                self.set_range(p, n, |pg| {
                    if pg.st == St::Mapped {
                        pg.prot = prot;
                    }
                });
            }
            Err(ENOMEM) => self.unknown(p, n),
            Err(_) => {}
        }
    }

    fn lock_sync(&mut self) {
        let (p, n) = self.range();
        self.say(b"mlock/msync", pg_addr(p), n as u64 * PAGE, 0);
        let len = n as u64 * PAGE;
        match self.rng.below(4) {
            0 => {
                let _ = unsafe { syscall(SYS_MLOCK, pg_addr(p), len, 0) };
            }
            1 => {
                let _ = unsafe { syscall(SYS_MUNLOCK, pg_addr(p), len, 0) };
            }
            2 => {
                let flags = 1 + self.rng.below(7);
                let _ = unsafe { syscall(SYS_MSYNC, pg_addr(p), len, flags) };
            }
            _ => {
                let _ = unsafe { syscall(SYS_MSYNC, pg_addr(p) + 1, len, 4) };
            }
        }
    }

    fn brk(&mut self) {
        let cur = unsafe { syscall(SYS_BRK, 0, 0, 0) }.unwrap_or(0);
        let target = match self.rng.below(6) {
            0 => cur.wrapping_add(self.rng.below(64) * PAGE),
            1 => cur.wrapping_sub(self.rng.below(64) * PAGE),
            2 => u64::MAX,
            3 => 0xffff_8000_0000_0000,
            4 => WIN,
            _ => 1 + self.rng.below(PAGE),
        };
        self.say(b"brk", target, 0, 0);
        let _ = unsafe { syscall(SYS_BRK, target, 0, 0) };
        if in_window(unsafe { syscall(SYS_BRK, 0, 0, 0) }.unwrap_or(0)) {
            self.unknown(0, PAGES);
        }
    }

    // -- touching pages -----------------------------------------------------------------------

    fn readable(pg: &Pg) -> bool {
        pg.st == St::Mapped && pg.prot & PROT_READ != 0
    }

    fn writable(pg: &Pg) -> bool {
        pg.st == St::Mapped && pg.prot & PROT_WRITE != 0
    }

    /// Not `PROT_NONE`: on x86 a page that is only writable or only executable is readable too, and
    /// POSIX lets an implementation grant more than was asked, so the kernel reading one is not a
    /// finding. Only unmapped and `PROT_NONE` pages must refuse a read.
    fn some_access(pg: &Pg) -> bool {
        pg.st == St::Mapped && pg.prot != 0
    }

    /// What a page's first byte should be, if known: a private or anonymous page's own record, a
    /// shared file page's file record.
    fn expected(&self, i: usize) -> i16 {
        let pg = &self.pgs[i];
        match pg.kind {
            Kind::FileShared => self.file[pg.file_page],
            _ => pg.expect,
        }
    }

    fn record(&mut self, i: usize, value: u8) {
        let pg = self.pgs[i];
        match pg.kind {
            Kind::FileShared => self.file[pg.file_page] = value as i16,
            _ => self.pgs[i].expect = value as i16,
        }
    }

    fn check(&self, i: usize) {
        let want = self.expected(i);
        if want >= 0 && Self::readable(&self.pgs[i]) {
            let got = unsafe { read_volatile(pg_addr(i) as *const u8) };
            if got as i16 != want {
                write_bytes(b"  page ");
                write_num(i as u64);
                write_bytes(b" holds ");
                write_num(got as u64);
                write_bytes(b", expected ");
                write_num(want as u64);
                write_bytes(b" (");
                let pg = &self.pgs[i];
                write_bytes(match pg.kind {
                    Kind::Anon => b"anonymous",
                    Kind::FileShared => b"shared file page ",
                    Kind::FilePrivate => b"private file page ",
                });
                if pg.kind != Kind::Anon {
                    write_num(pg.file_page as u64);
                }
                write_bytes(b", prot ");
                write_num(pg.prot);
                write_bytes(b")\n");
                self.finding(b"a page does not hold what was written to it");
            }
        }
    }

    fn touch_direct(&mut self) {
        let i = self.rng.below(PAGES as u64) as usize;
        let pg = self.pgs[i];
        if Self::readable(&pg) {
            self.say(b"read", pg_addr(i), 0, 0);
            self.check(i);
        }
        if Self::writable(&pg) {
            let v = (self.rng.next() & 0xff) as u8;
            self.say(b"write", pg_addr(i), v as u64, 0);
            unsafe { write_volatile(pg_addr(i) as *mut u8, v) };
            self.record(i, v);
            self.check(i);
        }
    }

    /// How many bytes of `[p, p+n)` pages the model says `ok` for, from the start, and whether every
    /// page is known (none unknown).
    fn prefix(&self, p: usize, n: usize, ok: fn(&Pg) -> bool) -> (u64, bool) {
        let mut bytes = 0;
        let mut known = true;
        let mut stop = false;
        for i in p..p + n {
            if self.pgs[i].st == St::Unknown {
                known = false;
            }
            if !stop && ok(&self.pgs[i]) {
                bytes += PAGE;
            } else {
                stop = true;
            }
        }
        (bytes, known)
    }

    /// `read(2)` from `/dev/zero` into pages: the kernel writes user memory (copyout), faulting in
    /// what is demand-paged, breaking copy-on-write.
    fn kernel_writes(&mut self) {
        let (p, n) = self.range();
        let len = n as u64 * PAGE - self.rng.below(PAGE);
        self.say(b"read /dev/zero ->", pg_addr(p), len, 0);
        let (ok_bytes, known) = self.prefix(p, n, Self::writable);
        let r = unsafe { syscall(SYS_READ, self.fd_zero, pg_addr(p), len) };
        match r {
            Ok(got) => {
                if got > len {
                    self.finding(b"read returned more than asked");
                }
                if known && got > ok_bytes {
                    self.finding(b"the kernel wrote through a page that is not writable");
                }
                if known && ok_bytes >= len && got != len {
                    self.finding(b"read from /dev/zero into writable pages was short");
                }
                for i in p..p + n {
                    if got > (i - p) as u64 * PAGE && Self::writable(&self.pgs[i]) {
                        self.record(i, 0);
                    } else if got > (i - p) as u64 * PAGE {
                        self.forget(i);
                    }
                }
            }
            Err(_) => {
                if known && ok_bytes >= len {
                    self.finding(b"read into writable, mapped pages failed");
                }
                // A read that fails with EFAULT may have filled the pages before the bad one.
                self.unknown(p, n);
            }
        }
    }

    /// `pwrite(2)` of pages to a sink file: the kernel reads user memory (copyin). (`/dev/null` would
    /// not do: its write never touches the buffer.)
    fn kernel_reads(&mut self) {
        let (p, n) = self.range();
        let len = n as u64 * PAGE - self.rng.below(PAGE);
        self.say(b"pwrite -> sink", pg_addr(p), len, 0);
        let (ok_bytes, known) = self.prefix(p, n, Self::readable);
        let (bound, _) = self.prefix(p, n, Self::some_access);
        if let Ok(got) = unsafe { syscall4(SYS_PWRITE, self.fd_sink, pg_addr(p), len, 0) } {
            if known && got > bound {
                self.finding(b"the kernel read an unmapped or PROT_NONE page");
            }
        } else if known && ok_bytes >= len {
            self.finding(b"write of readable, mapped pages failed");
        }
    }

    /// `pread(2)` of the scratch file into pages, and `pwrite(2)` of a fixed buffer over its pages
    /// (changing what a shared mapping of them holds).
    fn file_io(&mut self) {
        if self.rng.chance(2) {
            let (p, n) = self.range();
            let n = n.min(FILE_PAGES);
            let first = self.rng.below((FILE_PAGES - n + 1) as u64);
            self.say(b"pread file ->", pg_addr(p), n as u64 * PAGE, first);
            let (ok_bytes, known) = self.prefix(p, n, Self::writable);
            let r = unsafe { syscall4(SYS_PREAD, self.fd_file, pg_addr(p), n as u64 * PAGE, first * PAGE) };
            if r.is_err() {
                // As for `read`: a failed transfer may have written the pages in front of the bad one.
                self.unknown(p, n);
            }
            if let Ok(got) = r {
                if known && got > ok_bytes {
                    self.finding(b"the kernel wrote through a page that is not writable (pread)");
                }
                for k in 0..n {
                    if got > k as u64 * PAGE {
                        let want = self.file[first as usize + k];
                        let pgi = p + k;
                        // Known gap (CLEANUP.md §4): `pread` doesn't see a store through a shared
                        // mapping that is still mapped (no unified buffer cache), only after the
                        // mapping goes or is `msync`ed. What it returned is not predictable then.
                        let live = self
                            .pgs
                            .iter()
                            .any(|g| g.kind == Kind::FileShared && g.st != St::Unmapped && g.file_page == first as usize + k);
                        if Self::writable(&self.pgs[pgi]) && want >= 0 && !live {
                            self.record(pgi, want as u8);
                        } else {
                            self.forget(pgi);
                        }
                    }
                }
            }
        } else {
            static BUF: [u8; PAGE as usize * 2] = [0x77; PAGE as usize * 2];
            let first = self.rng.below(FILE_PAGES as u64 - 1) as usize;
            self.say(b"pwrite file", first as u64, 0, 0);
            if unsafe { syscall4(SYS_PWRITE, self.fd_file, BUF.as_ptr() as u64, BUF.len() as u64, first as u64 * PAGE) }.is_ok() {
                // Whether a shared mapping sees it at once is for the file system to say (a page
                // cache without a unified buffer cache may not): not known until written through
                // the mapping again.
                for k in 0..2 {
                    self.file[first + k] = -1;
                }
            }
        }
    }

    fn verify_all(&self) {
        for i in 0..PAGES {
            self.check(i);
        }
    }

    fn step(&mut self) {
        self.op += 1;
        match self.rng.below(100) {
            0..=14 => self.mmap_fixed_anon(),
            15..=22 => self.mmap_fixed_file(),
            23..=26 => self.mmap_floating(),
            27..=31 => self.mmap_hostile(),
            32..=39 => self.munmap(),
            40..=49 => self.mprotect(),
            50..=52 => self.lock_sync(),
            53..=55 => self.brk(),
            56..=75 => self.touch_direct(),
            76..=83 => self.kernel_writes(),
            84..=89 => self.kernel_reads(),
            _ => self.file_io(),
        }
    }
}

// -- a round ---------------------------------------------------------------------------------

fn fill_scratch(fd: u64) {
    let mut page = [0u8; PAGE as usize];
    for i in 0..FILE_PAGES {
        page.fill(0xA0 + i as u8);
        let r = unsafe { syscall4(SYS_PWRITE, fd, page.as_ptr() as u64, PAGE, i as u64 * PAGE) };
        if r.is_err() {
            fail(b"writing the scratch file");
        }
    }
}

/// A private file mapping, written, must neither change the file nor follow it afterwards. Four
/// ways to write it: the kernel (`read` from `/dev/zero`) or ring 3, each with the page not yet
/// faulted in or already read (so mapped read-only from the page cache). Returns what was wrong, if
/// anything. A fixed sequence, not random: the fuzz found this one (a private page showing file
/// bytes written long after the page had been written to).
fn directed_private_file(variant: u64, fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    static NEW: [u8; PAGE as usize] = [0x77; PAGE as usize];
    fill_scratch(fds.0);
    let packed = (fds.0 & 0xffff_ffff) | (2 * PAGE) << 32;
    let wire = (PROT_READ | PROT_WRITE) | (MAP_PRIVATE << 8);
    let addr = unsafe { syscall4(SYS_MMAP, 0, PAGE, wire, packed) }.ok()?;
    let p = addr as *mut u8;
    let (read_first, kernel_write) = (variant & 1 != 0, variant & 2 != 0);
    if read_first && unsafe { read_volatile(p) } != 0xA2 {
        return Some(b"a fresh private mapping does not show the file");
    }
    let written = if kernel_write {
        if unsafe { syscall(SYS_READ, fds.1, addr, 100) } != Ok(100) {
            return Some(b"read from /dev/zero into a private file page failed");
        }
        0
    } else {
        unsafe { write_volatile(p, 0x11) };
        0x11
    };
    let mut result = None;
    if unsafe { read_volatile(p) } != written {
        result = Some(&b"the page does not hold what was written to it"[..]);
    }
    let mut back = [0u8; 1];
    let _ = unsafe { syscall4(SYS_PREAD, fds.0, back.as_mut_ptr() as u64, 1, 2 * PAGE) };
    if result.is_none() && back[0] != 0xA2 {
        result = Some(b"a write to a private mapping changed the file");
    }
    let _ = unsafe { syscall4(SYS_PWRITE, fds.0, NEW.as_ptr() as u64, PAGE, 2 * PAGE) };
    if result.is_none() && unsafe { read_volatile(p) } != written {
        result = Some(b"a private page that had been written followed a later change of the file");
    }
    let _ = unsafe { syscall(SYS_MUNMAP, addr, PAGE, 0) };
    result
}

/// Outside the fuzz window, for the directed tests below.
const SCRATCH_BASE: u64 = WIN + 0x20_0000;

/// A `MAP_FIXED` request the kernel refuses (here: writable and executable) must leave what was
/// mapped there alone. Four pages, written; a refused fixed mapping over the middle two; every page
/// must still be there and still hold what was written. `shared_file`: the refused request is a
/// shared mapping of the scratch file rather than anonymous memory.
fn directed_refused_fixed(shared_file: bool, fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    let base = SCRATCH_BASE;
    let rw = PROT_READ | PROT_WRITE;
    if unsafe { syscall4(SYS_MMAP, base, 4 * PAGE, rw | (MAP_FIXED | MAP_ANON | MAP_PRIVATE) << 8, 0xffff_ffff) } != Ok(base) {
        return Some(b"could not map the four pages");
    }
    for i in 0..4u64 {
        unsafe { write_volatile((base + i * PAGE) as *mut u8, 1 + i as u8) };
    }
    let (flags, packed) = if shared_file {
        (MAP_FIXED | MAP_SHARED, fds.0 & 0xffff_ffff)
    } else {
        (MAP_FIXED | MAP_ANON | MAP_PRIVATE, 0xffff_ffff)
    };
    let wire = (rw | PROT_EXEC) | flags << 8;
    if unsafe { syscall4(SYS_MMAP, base + PAGE, 2 * PAGE, wire, packed) }.is_ok() {
        return Some(b"a writable and executable mapping was created");
    }
    // A missing page is a fault here, which kills this child: the parent reports it.
    for i in 0..4u64 {
        if unsafe { read_volatile((base + i * PAGE) as *const u8) } != 1 + i as u8 {
            return Some(b"a page changed after the refused request");
        }
    }
    None
}

/// `mprotect` over a range with an unmapped page in it must fail (POSIX: `ENOMEM`), and a mapped
/// page of the range keeps working afterwards.
fn directed_mprotect_hole(_fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    let base = SCRATCH_BASE + 0x10_0000;
    let rw = PROT_READ | PROT_WRITE;
    if unsafe { syscall4(SYS_MMAP, base, 4 * PAGE, rw | (MAP_FIXED | MAP_ANON | MAP_PRIVATE) << 8, 0xffff_ffff) } != Ok(base) {
        return Some(b"could not map the four pages");
    }
    unsafe { write_volatile(base as *mut u8, 7) };
    if unsafe { syscall(SYS_MUNMAP, base + 2 * PAGE, PAGE, 0) }.is_err() {
        return Some(b"munmap of one page failed");
    }
    if unsafe { syscall(SYS_MPROTECT, base, 4 * PAGE, PROT_READ) }.is_ok() {
        return Some(b"mprotect over an unmapped page succeeded");
    }
    if unsafe { read_volatile(base as *const u8) } != 7 {
        return Some(b"a mapped page changed");
    }
    None
}

/// A private file page nobody has touched yet, whose protection is `first` when mapped and `then`
/// after an `mprotect` (0 = none), must take a write when `then` includes `PROT_WRITE`: the kernel
/// maps it in on the fault (a copy of the page cache page), whatever else the protection says.
/// (The fuzz found a write fault, "not present", on such a page after `PROT_NONE` then `PROT_WRITE`.)
fn directed_file_prot(first: u64, then: u64, fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    fill_scratch(fds.0);
    let base = SCRATCH_BASE + 0x20_0000;
    let packed = (fds.0 & 0xffff_ffff) | (3 * PAGE) << 32;
    if unsafe { syscall4(SYS_MMAP, base, PAGE, first | (MAP_FIXED | MAP_PRIVATE) << 8, packed) } != Ok(base) {
        return Some(b"could not map the file page");
    }
    if then != first && unsafe { syscall(SYS_MPROTECT, base, PAGE, then) }.is_err() {
        return Some(b"mprotect of the file page failed");
    }
    unsafe { write_volatile(base as *mut u8, 0x5a) };
    // Readable again to look at it.
    if unsafe { syscall(SYS_MPROTECT, base, PAGE, PROT_READ) }.is_err() {
        return Some(b"mprotect to read failed");
    }
    if unsafe { read_volatile(base as *const u8) } != 0x5a {
        return Some(b"the page does not hold what was written to it");
    }
    None
}

/// A file mapped `PROT_NONE` (private or shared) and then granted access: reading it shows the
/// file's content, and a write through a shared one reaches the file (written back at `munmap`).
fn directed_none_file(shared: bool, write: bool, fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    fill_scratch(fds.0);
    let area = SCRATCH_BASE + 0x30_0000;
    // A shared mapping is written back only when it covers the whole file from the start
    // (`writeback_region`), so a shared write test maps all of it and looks at page 3 in it; the
    // others map just page 3.
    let whole = shared && write;
    let (base, len, packed) = if whole {
        (area, FILE_PAGES as u64 * PAGE, fds.0 & 0xffff_ffff)
    } else {
        (area, PAGE, (fds.0 & 0xffff_ffff) | (3 * PAGE) << 32)
    };
    let page3 = if whole { base + 3 * PAGE } else { base };
    let flags = MAP_FIXED | if shared { MAP_SHARED } else { MAP_PRIVATE };
    if unsafe { syscall4(SYS_MMAP, base, len, flags << 8, packed) } != Ok(base) {
        return Some(b"could not map the file");
    }
    let prot = if write { PROT_READ | PROT_WRITE } else { PROT_READ };
    if unsafe { syscall(SYS_MPROTECT, page3, PAGE, prot) }.is_err() {
        return Some(b"mprotect of the file page failed");
    }
    if unsafe { read_volatile(page3 as *const u8) } != 0xA3 {
        return Some(b"the page does not show the file's content");
    }
    if write {
        unsafe { write_volatile(page3 as *mut u8, 0x5a) };
        let _ = unsafe { syscall(SYS_MUNMAP, base, len, 0) };
        let mut back = [0u8; 1];
        let _ = unsafe { syscall4(SYS_PREAD, fds.0, back.as_mut_ptr() as u64, 1, 3 * PAGE) };
        let want = if shared { 0x5a } else { 0xA3 };
        if back[0] != want {
            return Some(if shared {
                b"a write through a shared mapping did not reach the file"
            } else {
                b"a write to a private mapping reached the file"
            });
        }
    }
    None
}

/// A shared file mapping written and unmapped: the write is in the file. Known not to hold for a
/// mapping of part of a file (`partial`): `writeback_region` writes the whole file in one call and so
/// skips any mapping that does not cover all of it from offset 0, which loses every write through
/// such a mapping.
fn directed_shared_write(partial: bool, fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    fill_scratch(fds.0);
    let base = SCRATCH_BASE + 0x40_0000;
    // The whole file from the start, or just its page 3 (which `writeback_region` does not write back).
    let (len, packed, page3) = if partial {
        (PAGE, (fds.0 & 0xffff_ffff) | (3 * PAGE) << 32, base)
    } else {
        (FILE_PAGES as u64 * PAGE, fds.0 & 0xffff_ffff, base + 3 * PAGE)
    };
    let wire = (PROT_READ | PROT_WRITE) | (MAP_FIXED | MAP_SHARED) << 8;
    if unsafe { syscall4(SYS_MMAP, base, len, wire, packed) } != Ok(base) {
        return Some(b"could not map the file");
    }
    unsafe { write_volatile(page3 as *mut u8, 0x5a) };
    let _ = unsafe { syscall(SYS_MUNMAP, base, len, 0) };
    let mut back = [0u8; 1];
    let _ = unsafe { syscall4(SYS_PREAD, fds.0, back.as_mut_ptr() as u64, 1, 3 * PAGE) };
    if back[0] != 0x5a {
        return Some(b"a write through a shared mapping did not reach the file");
    }
    None
}

/// One byte of the scratch file: the first byte of file page `page`.
fn file_byte(fd: u64, page: u64) -> u8 {
    let mut b = [0u8; 1];
    let _ = unsafe { syscall4(SYS_PREAD, fd, b.as_mut_ptr() as u64, 1, page * PAGE) };
    b[0]
}

/// A store through a `MAP_SHARED` mapping of a file page is what `read`/`pread` returns next, with
/// the mapping still there, after a `pwrite` of the same page, and after the mapping is replaced or
/// made inaccessible (found by the memory fuzzer on a fresh seed: a `pread` returned what a
/// `pwrite` had left, not the later store through the mapping).
fn directed_shared_coherence(how: u64, fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    fill_scratch(fds.0);
    static PATTERN: [u8; PAGE as usize] = [0x77; PAGE as usize];
    let base = SCRATCH_BASE + 0x58_0000;
    let packed = (fds.0 & 0xffff_ffff) | (3 * PAGE) << 32;
    let wire = (PROT_READ | PROT_WRITE) | (MAP_FIXED | MAP_SHARED) << 8;
    if unsafe { syscall4(SYS_MMAP, base, PAGE, wire, packed) } != Ok(base) {
        return Some(b"could not map the file page");
    }
    let pwrite_pattern = || unsafe {
        let _ = syscall4(SYS_PWRITE, fds.0, PATTERN.as_ptr() as u64, PAGE, 3 * PAGE);
    };
    if how == 1 || how == 4 {
        pwrite_pattern();
    }
    if how == 5 || how == 6 || how == 7 {
        // Touch the mapping first, so it holds the page; then the file is written under it.
        let _ = unsafe { read_volatile(base as *const u8) };
        pwrite_pattern();
    }
    unsafe { write_volatile(base as *mut u8, 0xD7) };
    match how {
        2 => {
            let anon = (PROT_READ | PROT_WRITE) | (MAP_FIXED | MAP_ANON | MAP_SHARED) << 8;
            let _ = unsafe { syscall4(SYS_MMAP, base, PAGE, anon, 0xffff_ffff) };
        }
        3 => {
            let _ = unsafe { syscall(SYS_MPROTECT, base, PAGE, 0) };
        }
        4 | 6 => {
            let _ = unsafe { syscall(SYS_MUNMAP, base, PAGE, 0) };
        }
        7 => {
            let _ = unsafe { syscall(SYS_MSYNC, base, PAGE, 4) };
        }
        _ => {}
    }
    let got = file_byte(fds.0, 3);
    if how != 2 && how != 3 && how != 4 && how != 6 {
        let _ = unsafe { syscall(SYS_MUNMAP, base, PAGE, 0) };
    }
    if got == 0xD7 {
        return None;
    }
    Some(match how {
        0 => b"pread missed a store through a shared mapping that is still mapped",
        1 => b"pread missed a store through a shared mapping made after a pwrite",
        2 => b"a shared file mapping replaced by MAP_FIXED lost its store",
        3 => b"a shared file mapping made PROT_NONE hid its store from pread",
        4 => b"pread missed a store through a shared mapping after a pwrite and munmap",
        6 => b"a store through a shared mapping that was touched before a pwrite never reached the file (munmap)",
        7 => b"a store through a shared mapping that was touched before a pwrite never reached the file (msync)",
        _ => b"pread missed a store after a pwrite under a touched shared mapping",
    })
}

/// After writes through a shared mapping of file pages 2-5, file pages 2 and 5 hold them and every
/// other page of the file is as it was (the write must reach only the mapped pages, at the right
/// offset). `how`: 0 `munmap`, 1 `msync` with the mapping still there, 2 the mapping left to exit.
fn directed_shared_offset(how: u64, fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    fill_scratch(fds.0);
    let base = SCRATCH_BASE + 0x50_0000;
    let packed = (fds.0 & 0xffff_ffff) | (2 * PAGE) << 32;
    let wire = (PROT_READ | PROT_WRITE) | (MAP_FIXED | MAP_SHARED) << 8;
    let write = |addr: u64| -> bool {
        if unsafe { syscall4(SYS_MMAP, addr, 4 * PAGE, wire, packed) } != Ok(addr) {
            return false;
        }
        unsafe {
            write_volatile(addr as *mut u8, 0x61);
            write_volatile((addr + 3 * PAGE) as *mut u8, 0x62);
        }
        true
    };
    match how {
        0 | 1 => {
            if !write(base) {
                return Some(b"could not map the file pages");
            }
            if how == 0 {
                let _ = unsafe { syscall(SYS_MUNMAP, base, 4 * PAGE, 0) };
            } else {
                let _ = unsafe { syscall(SYS_MSYNC, base, 4 * PAGE, 4) };
            }
        }
        _ => match unsafe { syscall(SYS_FORK, 0, 0, 0) } {
            Ok(0) => exit(if write(base) { 0 } else { 3 }),
            Ok(pid) => {
                let mut status: i32 = 0;
                let _ = unsafe { syscall(SYS_WAIT4, pid, &mut status as *mut i32 as u64, 0) };
                if status != 0 {
                    return Some(b"the writing child did not exit cleanly");
                }
            }
            Err(_) => return Some(b"fork failed"),
        },
    }
    let want = |page: u64| -> u8 {
        match page {
            2 => 0x61,
            5 => 0x62,
            p => 0xA0 + p as u8,
        }
    };
    for page in 0..FILE_PAGES as u64 {
        if file_byte(fds.0, page) != want(page) {
            return Some(if (2..=5).contains(&page) {
                b"a write through a shared mapping did not reach the file"
            } else {
                b"a shared mapping's writeback changed a page it does not map"
            });
        }
    }
    if how == 1 {
        let _ = unsafe { syscall(SYS_MUNMAP, base, 4 * PAGE, 0) };
    }
    None
}

/// Mapping a file `PROT_NONE` and private, many times over, must not use up memory: nothing is
/// mapped, so nothing may be kept.
fn directed_none_leak(_fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    let (fd, base) = (_fds.0, SCRATCH_BASE + 0x60_0000);
    fill_scratch(fd);
    let before = mem_free_kib();
    for _ in 0..200 {
        let wire = (MAP_FIXED | MAP_PRIVATE) << 8;
        if unsafe { syscall4(SYS_MMAP, base, FILE_PAGES as u64 * PAGE, wire, fd & 0xffff_ffff) } != Ok(base) {
            return Some(b"could not map the file");
        }
        let _ = unsafe { syscall(SYS_MUNMAP, base, FILE_PAGES as u64 * PAGE, 0) };
    }
    let lost = before.saturating_sub(mem_free_kib());
    if lost > 1024 {
        write_bytes(b"lost ");
        write_num(lost);
        write_bytes(b" KiB; ");
        return Some(b"PROT_NONE private file mappings kept memory");
    }
    None
}

/// A `MAP_SHARED|MAP_ANON` page made before `fork` is the same memory in both processes: what the
/// child writes, the parent reads. (The sweep's watchdog relies on it.)
fn directed_shared_anon_fork(_fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    let base = SCRATCH_BASE + 0x80_0000;
    let rw = PROT_READ | PROT_WRITE;
    if unsafe { syscall4(SYS_MMAP, base, PAGE, rw | (MAP_FIXED | MAP_ANON | MAP_SHARED) << 8, 0xffff_ffff) } != Ok(base) {
        return Some(b"could not map the shared page");
    }
    unsafe { write_volatile(base as *mut u8, 1) };
    match unsafe { syscall(SYS_FORK, 0, 0, 0) } {
        Ok(0) => {
            unsafe { write_volatile(base as *mut u8, 2) };
            exit(0)
        }
        Ok(pid) => {
            let mut status: i32 = 0;
            let _ = unsafe { syscall(SYS_WAIT4, pid, &mut status as *mut i32 as u64, 0) };
            if unsafe { read_volatile(base as *const u8) } != 2 {
                return Some(b"a write by the child to a shared anonymous page is not seen by the parent");
            }
        }
        Err(_) => return Some(b"fork failed"),
    }
    None
}

/// Shared anonymous memory is freed when the last process using it is gone: many rounds of map,
/// fork, write in the child, exit, unmap must not use up memory.
fn directed_shared_anon_leak(_fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    let base = SCRATCH_BASE + 0x90_0000;
    let rw = PROT_READ | PROT_WRITE;
    let before = mem_free_kib();
    for _ in 0..100 {
        if unsafe { syscall4(SYS_MMAP, base, 64 * PAGE, rw | (MAP_FIXED | MAP_ANON | MAP_SHARED) << 8, 0xffff_ffff) } != Ok(base) {
            return Some(b"could not map the shared pages");
        }
        for i in 0..64 {
            unsafe { write_volatile((base + i * PAGE) as *mut u8, 1) };
        }
        match unsafe { syscall(SYS_FORK, 0, 0, 0) } {
            Ok(0) => {
                for i in 0..64 {
                    unsafe { write_volatile((base + i * PAGE) as *mut u8, 2) };
                }
                exit(0)
            }
            Ok(pid) => {
                let mut status: i32 = 0;
                let _ = unsafe { syscall(SYS_WAIT4, pid, &mut status as *mut i32 as u64, 0) };
            }
            Err(_) => return Some(b"fork failed"),
        }
        let _ = unsafe { syscall(SYS_MUNMAP, base, 64 * PAGE, 0) };
    }
    let lost = before.saturating_sub(mem_free_kib());
    if lost > 1024 {
        write_bytes(b"lost ");
        write_num(lost);
        write_bytes(b" KiB; ");
        return Some(b"shared anonymous memory was not freed");
    }
    None
}

/// A shared anonymous mapping made `PROT_NONE` and then writable is real memory, shared across
/// fork like any other: a write by the child shows in the parent.
fn directed_shared_anon_none(_fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    let base = SCRATCH_BASE + 0xa0_0000;
    if unsafe { syscall4(SYS_MMAP, base, PAGE, (MAP_FIXED | MAP_ANON | MAP_SHARED) << 8, 0xffff_ffff) } != Ok(base) {
        return Some(b"could not map the shared page");
    }
    if unsafe { syscall(SYS_MPROTECT, base, PAGE, PROT_READ | PROT_WRITE) }.is_err() {
        return Some(b"mprotect failed");
    }
    unsafe { write_volatile(base as *mut u8, 1) };
    match unsafe { syscall(SYS_FORK, 0, 0, 0) } {
        Ok(0) => {
            unsafe { write_volatile(base as *mut u8, 2) };
            exit(0)
        }
        Ok(pid) => {
            let mut status: i32 = 0;
            let _ = unsafe { syscall(SYS_WAIT4, pid, &mut status as *mut i32 as u64, 0) };
            if unsafe { read_volatile(base as *const u8) } != 2 {
                return Some(b"a write by the child to a shared anonymous page is not seen by the parent");
            }
        }
        Err(_) => return Some(b"fork failed"),
    }
    None
}

/// A range that starts in user space and runs across the non-canonical hole, or into the kernel half,
/// is an error for every call that takes one, and never a panic: `munmap(user_addr,
/// 0xffffc10000000000)` rebooted the machine (the page walk stepped across the hole).
fn directed_straddling_ranges(_fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    let base = SCRATCH_BASE + 0xb0_0000;
    let rw = PROT_READ | PROT_WRITE;
    if unsafe { syscall4(SYS_MMAP, base, PAGE, rw | (MAP_FIXED | MAP_ANON | MAP_PRIVATE) << 8, 0xffff_ffff) } != Ok(base) {
        return Some(b"could not map a page");
    }
    let lens: [u64; 6] = [
        0xffff_c100_0000_0000,
        0xffff_8000_0000_0000,
        0x8000_0000_0000,
        0x7fff_ffff_f000 - base + 2 * PAGE, // one page past the top of user space
        u64::MAX - base + 1,
        u64::MAX - PAGE,
    ];
    for len in lens {
        for (name, nr, a2) in [
            (&b"munmap"[..], SYS_MUNMAP, 0),
            (b"mprotect", SYS_MPROTECT, rw),
            (b"mlock", SYS_MLOCK, 0),
            (b"munlock", SYS_MUNLOCK, 0),
            (b"msync", SYS_MSYNC, 4),
        ] {
            if unsafe { syscall(nr, base, len, a2) }.is_ok() {
                write_bytes(name);
                write_bytes(b" succeeded on ");
                write_hex(len);
                write_bytes(b" bytes from a user address; ");
                return Some(b"a range past the user range was accepted");
            }
        }
    }
    // The page is still there.
    unsafe { write_volatile(base as *mut u8, 1) };
    None
}

/// A mapping whose last page is the last page of the user range (`VM_MAXUSER` is one past it, and
/// the next page up is not a canonical address): every path that walks its pages must stop at the
/// last one, not step over it (`Page::range_inclusive` does, and panics in `VirtAddr`). Anonymous,
/// shared anonymous, file and SysV shared memory mappings, and the calls that then walk them.
fn directed_top_of_user_range(fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    const TOP: u64 = 0x7fff_ffff_f000;
    let rw = PROT_READ | PROT_WRITE;
    for (npages, flags, fd) in [
        (1, MAP_FIXED | MAP_ANON | MAP_PRIVATE, 0xffff_ffffu64),
        (2, MAP_FIXED | MAP_ANON | MAP_PRIVATE, 0xffff_ffff),
        (1, MAP_FIXED | MAP_ANON | MAP_SHARED, 0xffff_ffff),
        (1, MAP_FIXED | MAP_PRIVATE, fds.0),
        (2, MAP_FIXED | MAP_SHARED, fds.0),
    ] {
        let base = TOP + PAGE - npages * PAGE;
        let len = npages * PAGE;
        if unsafe { syscall4(SYS_MMAP, base, len, rw | flags << 8, fd) } == Ok(base) {
            unsafe {
                write_volatile(base as *mut u8, 1);
                write_volatile((base + len - 1) as *mut u8, 2);
                let _ = syscall(SYS_MPROTECT, base, len, PROT_READ);
                let _ = syscall(SYS_MLOCK, base, len, 0);
                let _ = syscall(SYS_MSYNC, base, len, 4);
                let _ = syscall(SYS_MUNLOCK, base, len, 0);
                let _ = syscall(SYS_MUNMAP, base, len, 0);
            }
        }
    }
    // SysV shared memory at an address of the caller's choosing (shmat takes one).
    const SYS_SHMGET: u64 = 542;
    const SYS_SHMAT: u64 = 543;
    const SYS_SHMCTL: u64 = 544;
    const SYS_SHMDT: u64 = 545;
    for npages in [1u64, 3] {
        let Ok(id) = (unsafe { syscall(SYS_SHMGET, 0, npages * PAGE, 0o1000 | 0o600) }) else {
            continue;
        };
        let base = TOP + PAGE - npages * PAGE;
        if unsafe { syscall(SYS_SHMAT, id, base, 0) } == Ok(base) {
            unsafe {
                write_volatile(base as *mut u8, 1);
                write_volatile((base + npages * PAGE - 1) as *mut u8, 2);
                let _ = syscall(SYS_SHMDT, base, 0, 0);
            }
        }
        unsafe {
            let _ = syscall(SYS_SHMCTL, id, 0, 0); // IPC_RMID
        }
    }
    None
}

/// Forks a child that makes one system call and reports whether it came back (and with what errno);
/// the parent gives it a moment and kills it. `blocks` is what a correct kernel does with the call:
/// a sleep for a huge time must still be asleep, not have wrapped round to an instant timeout.
/// A kernel panic (an overflow in the kernel's deadline arithmetic) fails the whole test.
fn timeout_probe(nr: u64, a: [u64; 4], blocks: bool) -> Option<&'static [u8]> {
    const SYS_KILL: u64 = 116;
    let pid = match unsafe { syscall(SYS_FORK, 0, 0, 0) } {
        Ok(0) => {
            let r = unsafe { syscall4(nr, a[0], a[1], a[2], a[3]) };
            if !blocks {
                // Stay alive while an armed timer's first expiry and its re-arm run.
                let t0 = sweep::now_ms();
                while sweep::now_ms().saturating_sub(t0) < 40 {
                    spin_loop();
                }
            }
            exit(match r {
                Ok(_) => 0,
                Err(e) => e.clamp(1, 255),
            })
        }
        Ok(pid) => pid,
        Err(_) => return Some(b"fork failed"),
    };
    let start = sweep::now_ms();
    let mut status: i32 = 0;
    let mut done = false;
    while sweep::now_ms().saturating_sub(start) < 80 {
        if let Ok(p) = unsafe { syscall(SYS_WAIT4, pid, &mut status as *mut i32 as u64, 1) }
            && p != 0
        {
            done = true;
            break;
        }
        let _ = unsafe { syscall(24, 0, 0, 0) }; // sched_yield
    }
    if !done {
        let _ = unsafe { syscall(SYS_KILL, pid, 9, 0) };
        let _ = unsafe { syscall(SYS_WAIT4, pid, &mut status as *mut i32 as u64, 0) };
        return None;
    }
    if blocks && status & 0x7f == 0 {
        write_bytes(b"system call ");
        write_num(nr);
        write_bytes(b" args ");
        write_hex(a[0]);
        write_bytes(b" ");
        write_hex(a[1]);
        write_bytes(b" returned with errno ");
        write_num(((status >> 8) & 0xff) as u64);
        write_bytes(b" for a timeout of years; ");
        return Some(b"a huge timeout was cut short (the deadline wrapped)");
    }
    None
}

/// Timeouts a program chooses: `tv_sec` is any `i64`. The kernel turns them into tick and cycle
/// deadlines with multiplications and additions that overflow (a kernel panic with overflow checks
/// on, a deadline in the past without): every sleep, wait and timer call is made with huge values.
fn directed_huge_timeouts(_fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    const SYS_NANOSLEEP: u64 = 139;
    const SYS_CLOCK_NANOSLEEP: u64 = 230;
    const SYS_SETITIMER: u64 = 156;
    const SYS_TIMER_CREATE: u64 = 531;
    const SYS_TIMER_SETTIME: u64 = 532;
    const SYS_SELECT: u64 = 23;
    const SYS_PPOLL: u64 = 575;
    const SYS_FUTEX: u64 = 202;
    const SYS_SEMGET: u64 = 546;
    const SYS_SEMTIMEDOP: u64 = 549;
    const SYS_SIGTIMEDWAIT: u64 = 495;
    const SYS_CLOCK_SETTIME: u64 = 227;
    let secs: [i64; 10] = [
        i64::MAX,
        i64::MAX / 1000,
        i64::MAX / 1_000_000,
        i64::MAX / 1_000_000_000,
        i64::MAX / 100 + 1,
        (u64::MAX / 100) as i64 + 1,
        1 << 50,
        1 << 40,
        0x0100_0000_0000_0000,
        10_000_000_000,
    ];
    let semid = unsafe { syscall(SYS_SEMGET, 0, 1, 0o1000 | 0o600) }.unwrap_or(0);
    let word = 0u32;
    let sembuf: [u16; 3] = [0, (-1i16) as u16, 0];
    let sigmask: u64 = 1 << 9; // SIGUSR1
    let mut siginfo = [0u64; 16];
    for sec in secs {
        for nsec in [0i64, 999_999_999] {
            let ts = [sec, nsec];
            let tp = ts.as_ptr() as u64;
            let sel = [0u64, 0, 0, 0, sec as u64, (nsec / 1000) as u64]; // n=0 + pad, no sets, tv
            let itv = [sec, nsec / 1000, 0, 10_000]; // interval huge, first expiry in 10 ms
            let itv_big = [sec, nsec / 1000, sec, nsec / 1000];
            let its = [sec, nsec, sec, nsec];
            let its_fast = [sec, nsec, 0, 10_000_000]; // interval huge, first expiry in 10 ms
            let mut r = None;
            let mut check = |x: Option<&'static [u8]>| {
                if r.is_none() {
                    r = x;
                }
            };
            check(timeout_probe(SYS_NANOSLEEP, [tp, 0, 0, 0], true));
            check(timeout_probe(SYS_CLOCK_NANOSLEEP, [1, 0, tp, 0], true));
            check(timeout_probe(SYS_CLOCK_NANOSLEEP, [1, 1, tp, 0], true)); // absolute, monotonic
            check(timeout_probe(SYS_CLOCK_NANOSLEEP, [0, 1, tp, 0], true)); // absolute, realtime
            check(timeout_probe(SYS_SELECT, [sel.as_ptr() as u64, 0, 0, 0], true));
            check(timeout_probe(SYS_PPOLL, [0, 0, tp, 0], true));
            check(timeout_probe(SYS_FUTEX, [&word as *const u32 as u64, 128, 0, tp], true));
            check(timeout_probe(SYS_SEMTIMEDOP, [semid, sembuf.as_ptr() as u64, 1, tp], true));
            check(timeout_probe(SYS_SIGTIMEDWAIT, [(&sigmask as *const u64) as u64, siginfo.as_mut_ptr() as u64, tp, 8], true));
            // Arming timers returns at once; the periodic re-arm runs in the timer interrupt.
            check(timeout_probe(SYS_SETITIMER, [0, itv.as_ptr() as u64, 0, 0], false));
            check(timeout_probe(SYS_SETITIMER, [0, itv_big.as_ptr() as u64, 0, 0], false));
            for (clock, flags, spec) in [(1u64, 0u64, &its), (1, 0, &its_fast), (1, 1, &its), (0, 1, &its), (0, 0, &its_fast)] {
                let mut id = 0u64;
                if unsafe { syscall(SYS_TIMER_CREATE, clock, 0, (&mut id) as *mut u64 as u64) }.is_ok() {
                    let _ = timeout_probe(SYS_TIMER_SETTIME, [id, flags, spec.as_ptr() as u64, 0], false);
                }
            }
            // Setting a clock: root here, so it is parsed. CLOCK_REALTIME only with a time the
            // kernel must refuse (an accepted one would move this machine's clock for every probe
            // after it); the CPU-time clocks only change this child's own accounting.
            for clock in [2u64, 3] {
                check(timeout_probe(SYS_CLOCK_SETTIME, [clock, tp, 0, 0], false));
            }
            if sec.unsigned_abs() > 1 << 40 {
                check(timeout_probe(SYS_CLOCK_SETTIME, [0, tp, 0, 0], false));
            }
            if r.is_some() {
                write_bytes(b"seconds ");
                write_hex(sec as u64);
                write_bytes(b": ");
                return r;
            }
        }
    }
    // The periodic timers armed above fire in the timer interrupt with their huge intervals.
    let start = sweep::now_ms();
    while sweep::now_ms().saturating_sub(start) < 120 {
        let _ = unsafe { syscall(24, 0, 0, 0) };
    }
    None
}

/// A program whose one PT_LOAD segment ends exactly at the top of user space (`VM_MAXUSER`): the
/// loader's bounds check allows it, and it used to panic the kernel stepping past the last page.
/// Three shapes (file-backed, bss, writable bss); the program may not run (it is one zero page), but
/// exec must answer, not die.
fn directed_elf_at_top(_fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    const TOP: u64 = 0x7fff_ffff_f000;
    for (i, (flags, filesz)) in [(4u32, 120u64), (4, 0), (6, 0)].into_iter().enumerate() {
        let mut elf = [0u8; 120];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little endian
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86-64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&TOP.to_le_bytes()); // entry
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
        let ph = &mut elf[64..120];
        ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        ph[4..8].copy_from_slice(&flags.to_le_bytes());
        ph[16..24].copy_from_slice(&TOP.to_le_bytes()); // vaddr
        ph[24..32].copy_from_slice(&TOP.to_le_bytes()); // paddr
        ph[32..40].copy_from_slice(&filesz.to_le_bytes());
        ph[40..48].copy_from_slice(&PAGE.to_le_bytes()); // memsz: to the very top
        ph[48..56].copy_from_slice(&PAGE.to_le_bytes());
        let mut path = *b"/tmp/syscall-fuzz-top-0";
        path[22] = b'0' + i as u8;
        let fd = open(&path, O_RDWR | O_CREAT | O_TRUNC, 0o755).ok()?;
        let _ = unsafe { syscall(SYS_WRITE, fd, elf.as_ptr() as u64, elf.len() as u64) };
        close(fd);
        match unsafe { syscall(SYS_FORK, 0, 0, 0) } {
            Ok(0) => {
                let _ = unsafe { syscall4(59, path.as_ptr() as u64, path.len() as u64, 0, 0) };
                exit(0)
            }
            Ok(pid) => {
                let mut status: i32 = 0;
                let _ = unsafe { syscall(SYS_WAIT4, pid, &mut status as *mut i32 as u64, 0) };
            }
            Err(_) => return Some(b"fork failed"),
        }
    }
    None
}

/// Files are sparse: making one longer, or writing far past its end, allocates nothing and takes no
/// time (it used to fill every block in between in one uninterruptible system call: `ftruncate(fd,
/// 1 << 46)` froze the machine for minutes); the hole reads as zeros, also through a mapping; a file
/// made shorter and longer again shows zeros where it was cut, not what was there; and a size no file
/// can have is `EFBIG`.
fn directed_sparse_file(_fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    let fd = open(b"/tmp/syscall-fuzz-sparse.dat", O_RDWR | O_CREAT | O_TRUNC, 0o600).ok()?;
    let page = [0x77u8; PAGE as usize];
    for i in 0..3u64 {
        if unsafe { syscall4(SYS_PWRITE, fd, page.as_ptr() as u64, PAGE, i * PAGE) }.is_err() {
            return Some(b"could not write the file");
        }
    }
    // Cut to 100 bytes, then made 3 pages long again: nothing of the old content past byte 100.
    if unsafe { syscall(SYS_FTRUNCATE, fd, 100, 0) }.is_err() || unsafe { syscall(SYS_FTRUNCATE, fd, 3 * PAGE, 0) }.is_err() {
        return Some(b"ftruncate failed");
    }
    let mut b = [0xffu8; 1];
    for off in [100u64, 101, PAGE - 1, PAGE, 2 * PAGE + 7] {
        let _ = unsafe { syscall4(SYS_PREAD, fd, b.as_mut_ptr() as u64, 1, off) };
        if b[0] != 0 {
            return Some(b"a file cut short and made longer again shows what was cut off");
        }
        b[0] = 0xff;
    }
    let _ = unsafe { syscall4(SYS_PREAD, fd, b.as_mut_ptr() as u64, 1, 99) };
    if b[0] != 0x77 {
        return Some(b"the part of the file kept by the cut changed");
    }
    // Made 3 GiB long: at once.
    let start = sweep::now_ms();
    if unsafe { syscall(SYS_FTRUNCATE, fd, 3 << 30, 0) }.is_err() {
        return Some(b"ftruncate to 3 GiB failed");
    }
    // And a byte written 1 GiB in.
    let one = [0x42u8; 1];
    if unsafe { syscall4(SYS_PWRITE, fd, one.as_ptr() as u64, 1, 1 << 30) }.is_err() {
        return Some(b"a write 1 GiB into the file failed");
    }
    if sweep::now_ms().saturating_sub(start) > 3000 {
        return Some(b"making a file 3 GiB long took seconds: it is not sparse");
    }
    for (off, want) in [(0u64, 0x77u8), (1 << 20, 0), ((1 << 30) - 1, 0), (1 << 30, 0x42), ((2 << 30) + 5, 0)] {
        b[0] = 0xaa;
        let _ = unsafe { syscall4(SYS_PREAD, fd, b.as_mut_ptr() as u64, 1, off) };
        if b[0] != want {
            return Some(b"the file does not read back as written, with zeros in the hole");
        }
    }
    // A hole, mapped and read.
    let base = SCRATCH_BASE + 0xc0_0000;
    let packed = (fd & 0xffff_ffff) | ((1u64 << 20) & 0xffff_ffff) << 32;
    if unsafe { syscall4(SYS_MMAP, base, PAGE, PROT_READ | (MAP_FIXED | MAP_PRIVATE) << 8, packed) } != Ok(base) {
        return Some(b"could not map a hole");
    }
    if unsafe { read_volatile(base as *const u8) } != 0 {
        return Some(b"a mapped hole does not read as zeros");
    }
    // A length no file can have.
    if unsafe { syscall(SYS_FTRUNCATE, fd, 1 << 46, 0) }.is_ok() {
        return Some(b"ftruncate to 64 TiB succeeded");
    }
    close(fd);
    None
}

/// Mapping one page near the end of a large sparse file costs a few pages, not the file: the shared
/// mapping cache once held every page from the file's start to the mapping's end, so a one-page
/// `mmap` took gigabytes nothing was charged for, and the OOM killer shot bystanders.
fn directed_far_shared_page(_fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    const SIZE: u64 = 1 << 31;
    let fd = open(b"/tmp/syscall-fuzz-far.dat", O_RDWR | O_CREAT | O_TRUNC, 0o600).ok()?;
    if unsafe { syscall(SYS_FTRUNCATE, fd, SIZE, 0) }.is_err() {
        return Some(b"ftruncate failed");
    }
    let base = SCRATCH_BASE + 0xd0_0000;
    let packed = (fd & 0xffff_ffff) | (SIZE - PAGE) << 32;
    let before = mem_free_kib();
    if unsafe { syscall4(SYS_MMAP, base, PAGE, PROT_READ | PROT_WRITE | (MAP_FIXED | MAP_SHARED) << 8, packed) } != Ok(base) {
        return Some(b"could not map the last page");
    }
    let used = before.saturating_sub(mem_free_kib());
    if used > 4096 {
        write_num(used);
        write_bytes(b" KiB for one page: ");
        return Some(b"a one-page shared mapping took memory for the whole file");
    }
    unsafe { write_volatile(base as *mut u8, 0x5a) };
    if unsafe { syscall(SYS_MUNMAP, base, PAGE, 0) }.is_err() {
        return Some(b"munmap failed");
    }
    let mut b = [0u8; 1];
    let _ = unsafe { syscall4(SYS_PREAD, fd, b.as_mut_ptr() as u64, 1, SIZE - PAGE) };
    if b[0] != 0x5a {
        return Some(b"the page's write did not reach the file");
    }
    close(fd);
    None
}

/// A writable private mapping of a large sparse file succeeds or fails with an error: it once read
/// the whole range into one kernel heap buffer.
fn directed_large_private(_fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    const SIZE: u64 = 1 << 30;
    let fd = open(b"/tmp/syscall-fuzz-large.dat", O_RDWR | O_CREAT | O_TRUNC, 0o600).ok()?;
    if unsafe { syscall(SYS_FTRUNCATE, fd, SIZE, 0) }.is_err() {
        return Some(b"ftruncate failed");
    }
    let base = 0x2100_0000_0000u64;
    let packed = fd & 0xffff_ffff;
    if unsafe { syscall4(SYS_MMAP, base, SIZE, PROT_READ | PROT_WRITE | (MAP_FIXED | MAP_PRIVATE) << 8, packed) } == Ok(base) {
        if unsafe { read_volatile((base + SIZE - 1) as *const u8) } != 0 {
            return Some(b"the hole did not read as zeros");
        }
        unsafe { write_volatile(base as *mut u8, 1) };
        let _ = unsafe { syscall(SYS_MUNMAP, base, SIZE, 0) };
    }
    close(fd);
    None
}

/// Writing a file someone maps keeps their old contents without turning its holes into memory: the
/// page cache once read every page of the file at that write, so one mapped page of a large sparse
/// file cost the whole file, charged to no process, and the OOM killer shot bystanders.
fn directed_write_under_sparse_mapping(_fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    const SIZE: u64 = 256 << 20;
    let fd = open(b"/tmp/syscall-fuzz-hole.dat", O_RDWR | O_CREAT | O_TRUNC, 0o600).ok()?;
    let data = [0x31u8; 1];
    if unsafe { syscall(SYS_FTRUNCATE, fd, SIZE, 0) }.is_err() || unsafe { syscall4(SYS_PWRITE, fd, data.as_ptr() as u64, 1, 0) }.is_err() {
        return Some(b"making the file failed");
    }
    let base = SCRATCH_BASE + 0xe0_0000;
    let packed = fd & 0xffff_ffff;
    if unsafe { syscall4(SYS_MMAP, base, 4 * PAGE, PROT_READ | (MAP_FIXED | MAP_PRIVATE) << 8, packed) } != Ok(base) {
        return Some(b"mmap failed");
    }
    let before = mem_free_kib();
    // Into a page the mapping hasn't touched, which was a hole.
    let new = [0x77u8; 1];
    if unsafe { syscall4(SYS_PWRITE, fd, new.as_ptr() as u64, 1, 2 * PAGE) }.is_err() {
        return Some(b"the write failed");
    }
    let used = before.saturating_sub(mem_free_kib());
    if used > 4096 {
        write_num(used);
        write_bytes(b" KiB for a one-byte write: ");
        return Some(b"a write under a mapping of a sparse file took memory for its holes");
    }
    if unsafe { read_volatile(base as *const u8) } != 0x31 {
        return Some(b"the mapping lost the file's old data");
    }
    if unsafe { read_volatile((base + 2 * PAGE) as *const u8) } != 0 {
        return Some(b"the mapping shows what was written after it into a hole");
    }
    close(fd);
    None
}

/// `fallocate` (mode 0, as `posix_fallocate` calls it) allocates the range, extends a file that
/// ends before it, and leaves what is there alone; any other mode is refused.
fn directed_fallocate(_fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    const SYS_FALLOCATE: u64 = 474;
    let fd = open(b"/tmp/syscall-fuzz-falloc.dat", O_RDWR | O_CREAT | O_TRUNC, 0o600).ok()?;
    let page = [0x77u8; PAGE as usize];
    let _ = unsafe { syscall4(SYS_PWRITE, fd, page.as_ptr() as u64, PAGE, PAGE) };
    if unsafe { syscall4(SYS_FALLOCATE, fd, 1, 0, 3 * PAGE) }.is_ok() {
        return Some(b"fallocate with a mode it does not support succeeded");
    }
    if unsafe { syscall4(SYS_FALLOCATE, fd, 0, 0, 4 * PAGE) }.is_err() {
        return Some(b"fallocate failed");
    }
    let mut b = [0xffu8; 1];
    // The file is 4 pages long now, and what was written is still there.
    if unsafe { syscall4(SYS_PREAD, fd, b.as_mut_ptr() as u64, 1, 4 * PAGE - 1) } != Ok(1) || b[0] != 0 {
        return Some(b"fallocate did not extend the file with zeros");
    }
    let _ = unsafe { syscall4(SYS_PREAD, fd, b.as_mut_ptr() as u64, 1, PAGE + 5) };
    if b[0] != 0x77 {
        return Some(b"fallocate changed data that was there");
    }
    close(fd);
    None
}

/// A process blocked in a read of the console can be killed: SIGKILL ends it, whatever the buffer
/// it passed (a valid one, or a kernel address, which must fail with `EFAULT` once input arrives and
/// not stop the kill). The sweep found a child it could not kill. `kernel_buf`: the buffer is a
/// kernel address.
fn directed_kill_console_read(kernel_buf: bool, _fds: (u64, u64, u64)) -> Option<&'static [u8]> {
    const SYS_KILL: u64 = 116;
    let buf = [0u8; 16];
    let target = if kernel_buf { 0xffff_c080_000f_cfff } else { buf.as_ptr() as u64 };
    let pid = match unsafe { syscall(SYS_FORK, 0, 0, 0) } {
        Ok(0) => {
            // Reads the console (descriptor 2), as the sweep's child did; if it comes back at once,
            // that is a result too (exit 7).
            let _ = unsafe { syscall(SYS_READ, 2, target, 16) };
            exit(7)
        }
        Ok(pid) => pid,
        Err(_) => return Some(b"fork failed"),
    };
    let mut status: i32 = 0;
    let wait = |status: &mut i32, ms: u64| -> bool {
        let start = sweep::now_ms();
        while sweep::now_ms().saturating_sub(start) < ms {
            if matches!(unsafe { syscall(SYS_WAIT4, pid, status as *mut i32 as u64, 1) }, Ok(p) if p == pid) {
                return true;
            }
            let _ = unsafe { syscall(24, 0, 0, 0) };
        }
        false
    };
    if wait(&mut status, 1500) {
        write_bytes(if (status as u64 >> 8) & 0xff == 7 { b"the read returned at once; " } else { b"the child ended on its own; " });
        return None;
    }
    let _ = unsafe { syscall(SYS_KILL, pid, 9, 0) };
    if !wait(&mut status, 4000) {
        return Some(b"SIGKILL did not end a process blocked in a console read");
    }
    None
}

/// Runs a directed test in a child (a fault in it is a result, not the end of the run) and reports it.
fn directed(name: &[u8], known_bug: bool, test: fn((u64, u64, u64)) -> Option<&'static [u8]>, fds: (u64, u64, u64)) -> bool {
    write_bytes(b"syscall-fuzz-smoke: ");
    write_bytes(name);
    write_bytes(b": ");
    let ok = match unsafe { syscall(SYS_FORK, 0, 0, 0) } {
        Ok(0) => match test(fds) {
            None => exit(0),
            Some(what) => {
                write_bytes(what);
                write_bytes(b"\n");
                exit(2)
            }
        },
        Ok(pid) => {
            let mut status: i32 = 0;
            if unsafe { syscall(SYS_WAIT4, pid, &mut status as *mut i32 as u64, 0) }.is_err() {
                fail(b"wait4");
            }
            let status = status as u64;
            if status & 0x7f != 0 {
                write_bytes(b"killed by signal ");
                write_num(status & 0x7f);
                if known_bug {
                    write_bytes(b" (a page that should be there was not) -- KNOWN BUG, not failing\n");
                    true
                } else {
                    write_bytes(b" (a page that should be there was not) -- WRONG\n");
                    false
                }
            } else if (status >> 8) & 0xff != 0 {
                if known_bug {
                    write_bytes(b"  -- KNOWN BUG, not failing\n");
                    true
                } else {
                    write_bytes(b"  -- WRONG\n");
                    false
                }
            } else {
                write_bytes(if known_bug { b"ok -- the known bug is FIXED: drop its allowance\n" } else { b"ok\n" });
                true
            }
        }
        Err(_) => fail(b"fork"),
    };
    ok
}

/// One child's run: `OPS` operations, then a check of every page.
fn run_round(seed: u64, trace: bool, fds: (u64, u64, u64)) -> ! {
    fill_scratch(fds.0);
    let mut fz = Fuzz {
        rng: Rng(seed | 1),
        pgs: [FRESH; PAGES],
        file: [0; FILE_PAGES],
        floating: [(0, 0); FLOATING],
        fd_file: fds.0,
        fd_zero: fds.1,
        fd_sink: fds.2,
        seed,
        op: 0,
        trace,
    };
    for i in 0..FILE_PAGES {
        fz.file[i] = 0xA0 + i as i16;
    }
    for _ in 0..OPS {
        fz.step();
    }
    fz.verify_all();
    exit(0)
}

/// Forks a child for `run_round` and returns how it ended: (exit code, signal).
fn run_child(seed: u64, trace: bool, fds: (u64, u64, u64)) -> (u64, u64) {
    match unsafe { syscall(SYS_FORK, 0, 0, 0) } {
        Ok(0) => run_round(seed, trace, fds),
        Ok(pid) => {
            let mut status: i32 = 0;
            if unsafe { syscall(SYS_WAIT4, pid, &mut status as *mut i32 as u64, 0) }.is_err() {
                fail(b"wait4");
            }
            let status = status as u64;
            if status & 0x7f != 0 { (0, status & 0x7f) } else { ((status >> 8) & 0xff, 0) }
        }
        Err(_) => fail(b"fork"),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    write_bytes(b"syscall-fuzz-smoke: starting\n");
    let file = open(SCRATCH, O_RDWR | O_CREAT | O_TRUNC, 0o600).unwrap_or_else(|_| fail(b"creating the scratch file"));
    if unsafe { syscall(SYS_FTRUNCATE, file, FILE_PAGES as u64 * PAGE, 0) }.is_err() {
        fail(b"sizing the scratch file");
    }
    let zero = open(DEV_ZERO, O_RDWR, 0).unwrap_or_else(|_| fail(b"opening /dev/zero"));
    let sink = open(SINK, O_RDWR | O_CREAT | O_TRUNC, 0o600).unwrap_or_else(|_| fail(b"creating the sink file"));
    let fds = (file, zero, sink);

    let names: [&[u8]; 4] = [b"user write", b"read then user write", b"kernel write", b"read then kernel write"];
    let mut directed_bad = false;
    for variant in 0..4u64 {
        let r = directed_private_file(variant, fds);
        write_bytes(b"syscall-fuzz-smoke: private file page, ");
        write_bytes(names[variant as usize]);
        write_bytes(b": ");
        match r {
            None => write_bytes(b"ok\n"),
            Some(what) => {
                write_bytes(what);
                write_bytes(b" -- WRONG\n");
                directed_bad = true;
            }
        }
    }
    if directed_bad {
        fail(b"a private file mapping misbehaved (above)");
    }
    let mut ok = true;
    ok &= directed(b"a refused W+X MAP_FIXED over anonymous pages leaves them alone", false, |f| directed_refused_fixed(false, f), fds);
    ok &= directed(b"a refused W+X MAP_FIXED of a file over anonymous pages leaves them alone", false, |f| directed_refused_fixed(true, f), fds);
    ok &= directed(b"mprotect over an unmapped page fails", false, directed_mprotect_hole, fds);
    ok &= directed(b"a write-only private file page takes a write", false, |f| directed_file_prot(PROT_WRITE, PROT_WRITE, f), fds);
    ok &= directed(b"a read-write private file page takes a write", false, |f| directed_file_prot(PROT_READ | PROT_WRITE, PROT_READ | PROT_WRITE, f), fds);
    ok &= directed(b"a PROT_NONE private file page made read-write takes a write", false, |f| directed_file_prot(0, PROT_READ | PROT_WRITE, f), fds);
    ok &= directed(b"a PROT_NONE private file page made write-only takes a write", false, |f| directed_file_prot(0, PROT_WRITE, f), fds);
    ok &= directed(b"a PROT_NONE private file page made readable shows the file", false, |f| directed_none_file(false, false, f), fds);
    ok &= directed(b"a PROT_NONE shared file page made readable shows the file", false, |f| directed_none_file(true, false, f), fds);
    ok &= directed(b"a PROT_NONE private file page made writable keeps its writes to itself", false, |f| directed_none_file(false, true, f), fds);
    ok &= directed(b"a PROT_NONE shared file page made writable writes the file", false, |f| directed_none_file(true, true, f), fds);
    ok &= directed(b"a MAP_SHARED|MAP_ANON page is shared across fork", false, directed_shared_anon_fork, fds);
    ok &= directed(b"shared anonymous memory is freed with its last user", false, directed_shared_anon_leak, fds);
    ok &= directed(b"a PROT_NONE shared anonymous page made writable is shared across fork", false, directed_shared_anon_none, fds);
    ok &= directed(b"SIGKILL ends a process blocked in a console read (valid buffer)", false, |f| directed_kill_console_read(false, f), fds);
    ok &= directed(b"SIGKILL ends a process blocked in a console read (kernel-address buffer)", false, |f| directed_kill_console_read(true, f), fds);
    ok &= directed(b"ranges that run past the user range fail cleanly in every memory call", false, directed_straddling_ranges, fds);
    ok &= directed(b"a store through a live shared file mapping is what pread returns (case 0; known gap, no unified buffer cache)", true, |f| directed_shared_coherence(0, f), fds);
    ok &= directed(b"a store through a live shared file mapping is what pread returns (case 1; known gap, no unified buffer cache)", true, |f| directed_shared_coherence(1, f), fds);
    ok &= directed(b"a store through a shared file mapping survives its replacement or unmapping (case 2)", false, |f| directed_shared_coherence(2, f), fds);
    ok &= directed(b"a store through a live shared file mapping is what pread returns (case 3; known gap, no unified buffer cache)", true, |f| directed_shared_coherence(3, f), fds);
    ok &= directed(b"a store through a shared file mapping survives its replacement or unmapping (case 4)", false, |f| directed_shared_coherence(4, f), fds);
    ok &= directed(b"a store through a live shared file mapping is what pread returns (case 5; known gap, no unified buffer cache)", true, |f| directed_shared_coherence(5, f), fds);
    ok &= directed(b"a store through a shared file mapping made after a pwrite under it reaches the file at munmap", false, |f| directed_shared_coherence(6, f), fds);
    ok &= directed(b"the same at msync", false, |f| directed_shared_coherence(7, f), fds);
    ok &= directed(b"a mapping that ends at the top of the user range can be made, walked and unmapped", false, directed_top_of_user_range, fds);
    ok &= directed(b"a program whose segment ends at the top of user space is loaded or refused, not fatal", false, directed_elf_at_top, fds);
    ok &= directed(b"huge timeouts in every sleep, wait and timer call neither panic nor wrap", false, directed_huge_timeouts, fds);
    ok &= directed(b"files are sparse: growing is instant, holes read as zeros, cuts stay cut", false, directed_sparse_file, fds);
    ok &= directed(b"fallocate allocates, extends, keeps data, and refuses other modes", false, directed_fallocate, fds);
    ok &= directed(b"one shared page far into a sparse file costs a few pages", false, directed_far_shared_page, fds);
    ok &= directed(b"a writable private mapping of a large sparse file doesn't hurt the kernel", false, directed_large_private, fds);
    ok &= directed(b"a write under a mapping of a sparse file costs a few pages", false, directed_write_under_sparse_mapping, fds);
    ok &= directed(b"a shared mapping of a whole file writes it at munmap", false, |f| directed_shared_write(false, f), fds);
    ok &= directed(b"a shared mapping of part of a file writes it at munmap", false, |f| directed_shared_write(true, f), fds);
    ok &= directed(b"a shared mapping at an offset writes only its pages (munmap)", false, |f| directed_shared_offset(0, f), fds);
    ok &= directed(b"the same at msync, the mapping still there", false, |f| directed_shared_offset(1, f), fds);
    ok &= directed(b"the same when the writer exits with the mapping", false, |f| directed_shared_offset(2, f), fds);
    ok &= directed(b"PROT_NONE private file mappings keep no memory", false, directed_none_leak, fds);
    ok &= directed(b"a read-only private file page made write-only takes a write", false, |f| directed_file_prot(PROT_READ, PROT_WRITE, f), fds);
    if !ok {
        fail(b"a directed memory test failed (above)");
    }

    // One round first, so the page cache and whatever else warms up has before the baseline.
    let mut free_before = 0;
    for round in 0..ROUNDS {
        let seed = SEED_BASE + round;
        let (code, signal) = run_child(seed, false, fds);
        write_bytes(b"syscall-fuzz-smoke: round ");
        write_num(round);
        write_bytes(b" seed ");
        write_hex(seed);
        write_bytes(b": ");
        if signal != 0 {
            write_bytes(b"killed by signal ");
            write_num(signal);
            write_bytes(b"; replaying with a trace\n");
            let _ = run_child(seed, true, fds);
            fail(b"a fuzz child was killed by a signal (the trace above ends at its last operation)");
        }
        if code != 0 {
            write_bytes(b"exit ");
            write_num(code);
            write_bytes(b"; replaying with a trace\n");
            let _ = run_child(seed, true, fds);
            fail(b"a fuzz child reported a finding (above)");
        }
        write_bytes(b"ok\n");
        if round == 0 {
            free_before = mem_free_kib();
        }
    }
    let free_after = mem_free_kib();
    write_bytes(b"syscall-fuzz-smoke: free memory ");
    write_num(free_before);
    write_bytes(b" KiB -> ");
    write_num(free_after);
    write_bytes(b" KiB\n");
    if free_after + LEAK_SLACK_KIB < free_before {
        fail(b"memory was lost across the rounds");
    }
    // The sweep last: what it leaves behind must not matter to the rounds above, and is probed after.
    sweep::run(fds);
    write_bytes(b"syscall-fuzz-smoke: survived\n");
    test_exit(true)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    write_bytes(b"syscall-fuzz-smoke: panic in the fuzzer itself\n");
    test_exit(false)
}

//! The userland half of `tests/net_fuzz_syscall_smoke.rs`: real sockets for a fuzzed network
//! stack to deliver to.
//!
//! The kernel half fills the NIC's receive queue with generated frames (random bytes, and valid
//! ARP/ICMP/UDP/TCP packets mutated in every field, including segments aimed at a real established
//! connection) and runs them through the stack. This process holds what those frames can reach: UDP
//! sockets bound to `UDP_PORTS`, a TCP listener on `LISTEN_PORT`, and an accepted connection. Between
//! fuzz rounds it drains and writes them with real `SYSCALL`s, so delivery, `accept`'s queue, `read`
//! and `write` on connections in odd states, and teardown (`close` on whatever state the fuzz left a
//! connection in) all run too. Everything the kernel half asks of it goes through one test-only
//! syscall, `SYS_TEST_NET_FUZZ = 9996`, a step dispatcher (see the step constants).
//!
//! Constants shared with the kernel half (`UDP_PORTS`, `LISTEN_PORT`, the step numbers) must match
//! `tests/net_fuzz_syscall_smoke.rs` exactly; there is no shared crate across this boundary.
#![no_std]
#![no_main]

use core::arch::asm;
use core::hint::spin_loop;
use core::panic::PanicInfo;

const SYS_READ: u64 = 3;
const SYS_WRITE: u64 = 4;
const SYS_CLOSE: u64 = 6;
const SYS_SOCKET: u64 = 140;
const SYS_BIND: u64 = 141;
const SYS_LISTEN: u64 = 146;
const SYS_ACCEPT: u64 = 147;
const SYS_FCNTL: u64 = 151;
const SYS_GETSOCKNAME: u64 = 559;
const SYS_SETSOCKOPT: u64 = 580;
/// Test-only; see this file's module doc comment.
const SYS_TEST_NET_FUZZ: u64 = 9996;
const SYS_TEST_EXIT: u64 = 9999;

const STDOUT: u64 = 1;
const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const F_SETFL: u64 = 4;
const O_NONBLOCK: u64 = 0o4000;

const UDP_PORTS: [u16; 3] = [7100, 7101, 7102];
const LISTEN_PORT: u16 = 7103;

/// The steps of `SYS_TEST_NET_FUZZ`.
const STEP_INIT: u64 = 0;
const STEP_ESTABLISH: u64 = 1;
const STEP_FUZZ: u64 = 2;
const STEP_STATS: u64 = 3;
const STEP_PROBE: u64 = 4;
const STEP_ARP_STALL: u64 = 5;
const STEP_POLL: u64 = 6;
const STEP_ARP_CACHE: u64 = 7;
const STEP_HEAP: u64 = 8;
const STEP_SYN_FLOOD: u64 = 9;
const STEP_TICKS: u64 = 10;
const STEP_RST: u64 = 11;
const STEP_STRAY: u64 = 12;
const STEP_SYNC: u64 = 13;
const STEP_TIMERS: u64 = 14;

/// Rounds of fuzzing, and frames per round. Fixed seeds (`SEED_BASE + round`), so a run repeats
/// exactly.
const ROUNDS: u64 = 6;
const FRAMES_PER_ROUND: u64 = 20_000;
const SEED_BASE: u64 = 0x0DEC_0DED_F00D_0001;
/// What kernel frames in use may grow by across the whole run once every socket is closed.
const MEMORY_SLACK_FRAMES: u64 = 64;
/// The longest a reply to an unresolvable neighbour may take.
const MAX_RX_MS: u64 = 250;
/// SYNs in the flood probe, and how many KiB of kernel heap they may leave allocated.
const SYN_FLOOD: u64 = 20_000;
const SYN_FLOOD_MAX_KIB: u64 = 1024;
/// Whether the flood's growth fails the test.
const SYN_FLOOD_ENFORCED: bool = true;
/// A peer that never acknowledges: how much a program may write to its connection before the stack
/// says no (KiB), and what the kernel heap may grow by meanwhile.
const SEND_CHUNK: usize = 64 * 1024;
const SEND_CHUNKS: usize = 256;
const SEND_MAX_KIB: u64 = 512;
const SEND_ENFORCED: bool = true;
static SEND_DATA: [u8; SEND_CHUNK] = [0x55; SEND_CHUNK];
/// What the kernel heap may be larger by at the end, once stale state has timed out, in KiB.
const HEAP_SLACK_KIB: u64 = 128;
/// Ticks (100 per second) to let TCP's timers run before the final heap reading: a half-open
/// connection retransmits five times, a second apart, and is gone.
const SETTLE_TICKS: u64 = 900;

#[inline(always)]
unsafe fn syscall(number: u64, arg0: u64, arg1: u64, arg2: u64) -> Result<u64, u64> {
    unsafe { syscall4(number, arg0, arg1, arg2, 0) }
}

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

fn test_exit(pass: bool) -> ! {
    unsafe {
        let _ = syscall(SYS_TEST_EXIT, if pass { 0 } else { 1 }, 0, 0);
    }
    loop {
        spin_loop();
    }
}

fn fail(msg: &[u8]) -> ! {
    write_bytes(b"net-fuzz-syscall-smoke: FAIL: ");
    write_bytes(msg);
    write_bytes(b"\n");
    test_exit(false)
}

fn step(step: u64, a1: u64, a2: u64, a3: u64) -> Result<u64, u64> {
    unsafe { syscall4(SYS_TEST_NET_FUZZ, step, a1, a2, a3) }
}

fn sockaddr(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    buf[2..4].copy_from_slice(&port.to_be_bytes());
    buf[4..8].copy_from_slice(&ip);
    buf
}

fn nonblocking(fd: u64) {
    unsafe {
        let _ = syscall(SYS_FCNTL, fd, F_SETFL, O_NONBLOCK);
    }
}

fn bound_socket(kind: u64, port: u16) -> u64 {
    let fd = match unsafe { syscall(SYS_SOCKET, AF_INET, kind, 0) } {
        Ok(fd) => fd,
        Err(_) => fail(b"socket()"),
    };
    let addr = sockaddr([0, 0, 0, 0], port);
    if unsafe { syscall4(SYS_BIND, fd, addr.as_ptr() as u64, 16, 0) }.is_err() {
        fail(b"bind()");
    }
    nonblocking(fd);
    fd
}

/// The port a socket is bound to (`getsockname`), 0 if that fails.
fn local_port(fd: u64) -> u16 {
    let mut addr = [0u8; 16];
    let mut len: u32 = 16;
    match unsafe { syscall(SYS_GETSOCKNAME, fd, addr.as_mut_ptr() as u64, (&raw mut len) as u64) } {
        Ok(_) => u16::from_be_bytes([addr[2], addr[3]]),
        Err(_) => 0,
    }
}

/// Binds `n` sockets of `kind` to port 0 and says how many got the port after the previous one's,
/// and whether any is outside the ephemeral range 49152-65535 or repeats one.
fn ephemeral_ports(kind: u64, n: usize) -> (u64, bool) {
    let mut ports = [0u16; 32];
    let mut fds = [0u64; 32];
    let n = n.min(32);
    for i in 0..n {
        fds[i] = bound_socket(kind, 0);
        ports[i] = local_port(fds[i]);
    }
    let mut sequential = 0;
    let mut bad = false;
    for i in 0..n {
        bad |= ports[i] < 49152;
        for j in 0..i {
            bad |= ports[i] == ports[j];
        }
        if i > 0 && ports[i] == ports[i - 1].wrapping_add(1) {
            sequential += 1;
        }
    }
    for fd in &fds[..n] {
        close(*fd);
    }
    (sequential, bad)
}

fn listener() -> u64 {
    let fd = bound_socket(SOCK_STREAM, LISTEN_PORT);
    if unsafe { syscall(SYS_LISTEN, fd, 8, 0) }.is_err() {
        fail(b"listen()");
    }
    fd
}

fn accept(lst: u64) -> Option<u64> {
    let mut addr = [0u8; 16];
    let mut len: u32 = 16;
    let fd = unsafe { syscall4(SYS_ACCEPT, lst, addr.as_mut_ptr() as u64, (&raw mut len) as u64, 0) }.ok()?;
    // An accepted socket doesn't inherit O_NONBLOCK: without it, `drain` on an idle connection
    // would block the test forever.
    nonblocking(fd);
    Some(fd)
}

/// How a `drain` ended.
#[derive(PartialEq)]
enum Ended {
    /// Nothing more to read right now (`EAGAIN`): a live socket.
    Idle,
    /// End of stream (a TCP peer's FIN, or nothing at all): writing may be fatal (SIGPIPE).
    Eof,
    /// Any other error (a reset connection, ...): writing may be fatal too.
    Error,
}

/// `EAGAIN` as musl numbers it.
const EAGAIN: u64 = 11;

/// Reads `fd` until it has nothing more (or ends): how many bytes came, and how it ended.
fn drain_state(fd: u64) -> (u64, Ended) {
    let mut total = 0;
    let mut buf = [0u8; 2048];
    for _ in 0..4096 {
        match unsafe { syscall(SYS_READ, fd, buf.as_mut_ptr() as u64, buf.len() as u64) } {
            Ok(0) => return (total, Ended::Eof),
            Err(EAGAIN) => return (total, Ended::Idle),
            Err(_) => return (total, Ended::Error),
            Ok(n) => total += n,
        }
    }
    (total, Ended::Idle)
}

fn drain(fd: u64) -> u64 {
    drain_state(fd).0
}

fn close(fd: u64) {
    unsafe {
        let _ = syscall(SYS_CLOSE, fd, 0, 0);
    }
}

/// Has the kernel half's synthetic peer open a fresh connection to the listener, and accepts it.
fn establish(lst: u64) -> Option<u64> {
    step(STEP_ESTABLISH, 0, 0, 0).ok()?;
    for _ in 0..1000 {
        if let Some(fd) = accept(lst) {
            return Some(fd);
        }
        spin_loop();
    }
    None
}

/// Lets `ticks` timer ticks pass, running the network stack meanwhile.
fn pass_ticks(ticks: u64) {
    let start = step(STEP_TICKS, 0, 0, 0).unwrap_or(0);
    while step(STEP_TICKS, 0, 0, 0).unwrap_or(0) < start + ticks {
        for _ in 0..10_000 {
            spin_loop();
        }
        let _ = step(STEP_POLL, 0, 0, 0);
    }
}

/// A connection nobody accepts is reset after its time, so finished handshakes can't hold a
/// listener's queue full for good; `SO_KEEPALIVE` probes an idle peer and gives up on a silent one;
/// and a peer's probe is answered. The kernel half shortens the timers: accept queue 50 ticks, idle
/// 100, probe interval 20.
fn tcp_timers(lst: u64) {
    let timers = |kind: u64| step(STEP_TIMERS, kind, 0, 0).unwrap_or_else(|_| fail(b"timer probe step"));
    let check = |ok: bool, what: &[u8]| {
        write_bytes(b"net-fuzz: probe: ");
        write_bytes(what);
        write_bytes(if ok { b": yes\n" } else { b": NO -- WRONG\n" });
        if !ok {
            fail(b"a TCP timer behaved wrongly (see above)");
        }
    };
    while let Some(fd) = accept(lst) {
        close(fd);
    }

    timers(0);
    check(timers(2) == 1, b"an unaccepted connection is there at first");
    timers(5);
    pass_ticks(150);
    check(timers(2) == 0, b"left unaccepted it is gone after its time");
    check(timers(3) & 1 != 0, b"and its peer was sent a reset");
    check(accept(lst).is_none(), b"and accept finds nothing");

    timers(1);
    let Some(fd) = accept(lst) else { fail(b"accept for the keepalive probe") };
    check(timers(4) == 1, b"a peer's keepalive probe is answered");
    pass_ticks(400);
    check(timers(2) == 1, b"an idle connection without SO_KEEPALIVE stays");
    let on: u32 = 1;
    // The call's argument block: level SOL_SOCKET, name SO_KEEPALIVE, value, length.
    let args: [u64; 4] = [1, 9, &on as *const u32 as u64, 4];
    if unsafe { syscall(SYS_SETSOCKOPT, fd, args.as_ptr() as u64, 0) }.is_err() {
        fail(b"setsockopt SO_KEEPALIVE");
    }
    timers(5);
    // Its idle time (re-armed while the option was off) and one probe.
    let mut probed = false;
    for _ in 0..30 {
        pass_ticks(10);
        if timers(3) & 2 != 0 {
            probed = true;
            break;
        }
    }
    check(probed, b"with it, an idle peer is probed");
    pass_ticks(400);
    check(timers(2) == 0, b"and given up on when it never answers");
    close(fd);
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let udp = UDP_PORTS.map(|port| bound_socket(SOCK_DGRAM, port));
    let mut lst = listener();
    if step(STEP_INIT, 0, 0, 0).is_err() {
        fail(b"init step");
    }

    // One injected packet each (`probe` in the kernel half), and whether it must reach the socket.
    // A packet that must be dropped and isn't, is a failure -- except those marked report-only.
    //                      id, what, delivered when right, enforced
    let probes: [(u64, &[u8], bool, bool); 10] = [
        (10, b"a clean datagram with the don't-fragment flag", true, true),
        (1, b"a wrong IP header checksum", false, true),
        (2, b"a non-first IP fragment", false, true),
        (9, b"a first IP fragment (more follow)", false, true),
        (3, b"a wrong UDP checksum", false, true),
        (4, b"a broadcast source address", false, true),
        (5, b"a multicast source address", false, true),
        (6, b"source 0.0.0.0", false, true),
        (7, b"our own address as the source", false, true),
        (8, b"a reserved (class E) source address", false, true),
    ];
    for (id, what, wanted, enforced) in probes {
        if step(STEP_PROBE, id, 0, 0).is_err() {
            fail(b"probe step");
        }
        let delivered = drain(udp[0]) > 0;
        write_bytes(b"net-fuzz: probe: ");
        write_bytes(what);
        write_bytes(if delivered { b": DELIVERED" } else { b": dropped" });
        if delivered != wanted {
            if enforced {
                write_bytes(b" -- WRONG\n");
                fail(b"a packet was handled wrongly (see above)");
            }
            write_bytes(b" (wrong; report-only until its fix)\n");
        } else {
            write_bytes(b"\n");
        }
    }
    // Probes that aren't about a socket: did the stack react (a connection made, a reply sent)?
    let reactions: [(u64, &[u8], bool); 4] = [
        (11, b"a TCP SYN with a good checksum (a connection is made)", true),
        (12, b"a TCP SYN with a wrong checksum", false),
        (13, b"an ICMP echo request with a good checksum (a reply is sent)", true),
        (14, b"an ICMP echo request with a wrong checksum", false),
    ];
    for (id, what, wanted) in reactions {
        let reacted = match step(STEP_PROBE, id, 0, 0) {
            Ok(r) => r != 0,
            Err(_) => fail(b"probe step"),
        };
        write_bytes(b"net-fuzz: probe: ");
        write_bytes(what);
        write_bytes(if reacted { b": the stack reacted" } else { b": ignored" });
        if reacted != wanted {
            write_bytes(b" -- WRONG\n");
            fail(b"a packet was handled wrongly (see above)");
        }
        write_bytes(b"\n");
    }
    // A reset aimed at a connection: only the exact next sequence number may end it. (delta, what,
    // the connection should survive.)
    let resets: [(u64, &[u8], bool); 4] = [
        (0, b"a RST with exactly the next sequence number (the connection ends)", false),
        (1, b"a RST just inside the window, not exact (a challenge ACK, the connection stays)", true),
        (30_000, b"a RST well inside the window, not exact", true),
        (0x4000_0000, b"a RST far outside the window", true),
    ];
    for (delta, what, survives) in resets {
        let alive = match step(STEP_RST, delta, 1, 0) {
            Ok(a) => a != 0,
            Err(_) => fail(b"reset probe step"),
        };
        write_bytes(b"net-fuzz: probe: ");
        write_bytes(what);
        write_bytes(if alive { b": the connection survived" } else { b": the connection ended" });
        if alive != survives {
            write_bytes(b" -- WRONG\n");
            fail(b"a reset was handled wrongly (see above)");
        }
        write_bytes(b"\n");
    }
    // A segment to a closed port: the reset RFC 793 asks for. With an ACK, a bare RST at the
    // sequence number it acknowledged (what its sender will accept); without, RST|ACK from 0.
    for (kind, what) in [(0u64, &b"a stray ACK segment (a bare RST at its acknowledged number)"[..]), (1, b"a stray data segment with no ACK (RST|ACK, acknowledging it)")] {
        let ok = match step(STEP_STRAY, kind, 0, 0) {
            Ok(r) => r != 0,
            Err(_) => fail(b"stray probe step"),
        };
        write_bytes(b"net-fuzz: probe: ");
        write_bytes(what);
        write_bytes(if ok { b": the right reset\n" } else { b": the WRONG answer\n" });
        if !ok {
            fail(b"a segment to a closed port got the wrong reset");
        }
    }
    // Odd segments on a live connection, each of which wants an ACK with what we expect next and
    // leaves the connection alone.
    let odd: [(u64, &[u8]); 3] = [
        (0, b"a FIN we already took, repeated (its ACK was lost)"),
        (1, b"a SYN on a connection that exists (a challenge ACK)"),
        (2, b"an ACK for data we never sent"),
    ];
    for (kind, what) in odd {
        let ok = match step(STEP_SYNC, kind, 0, 0) {
            Ok(r) => r != 0,
            Err(_) => fail(b"sync probe step"),
        };
        write_bytes(b"net-fuzz: probe: ");
        write_bytes(what);
        write_bytes(if ok { b": answered with the right ACK\n" } else { b": WRONG (no ACK, or the connection ended)\n" });
        if !ok {
            fail(b"an odd segment on a connection was handled wrongly");
        }
    }
    // Ports the stack picks for a socket bound to port 0 are all an off-path attacker has to guess
    // for a forged DNS answer or a blind TCP segment (musl's resolver sends from one, and its query
    // id comes from the clock): they must be random, not the next in line.
    for (kind, what) in [(SOCK_DGRAM, &b"UDP"[..]), (SOCK_STREAM, b"TCP")] {
        let (sequential, bad) = ephemeral_ports(kind, 24);
        write_bytes(b"net-fuzz: probe: 24 ephemeral ");
        write_bytes(what);
        write_bytes(b" ports: ");
        write_num(sequential);
        write_bytes(b" of 23 follow the one before");
        if bad || sequential > 3 {
            write_bytes(b" -- WRONG\n");
            fail(b"ephemeral ports are predictable, repeated or out of range");
        }
        write_bytes(b"\n");
    }
    match step(STEP_ARP_STALL, 0, 0, 0) {
        Ok(ms) => {
            write_bytes(b"net-fuzz: probe 5 (reply to an unresolvable neighbour, in syscall context): ");
            write_num(ms);
            write_bytes(b" ms\n");
            // Processing a received packet never waits for ARP: it was 5003 ms.
            if ms >= MAX_RX_MS {
                fail(b"a reply to an unresolvable neighbour stalled the receive path");
            }
        }
        Err(_) => fail(b"arp stall step"),
    }

    // The ARP cache: what a host on the wire must not be able to make it believe (bit meanings: see
    // the kernel half). Every bit is a failure.
    match step(STEP_ARP_CACHE, 0, 0, 0) {
        Ok(bits) => {
            let names: [&[u8]; 7] = [
                b"an unsolicited ARP reply overwrote a confirmed neighbour's MAC",
                b"an ARP packet with an invalid opcode was learned",
                b"an ARP packet claiming OUR OWN address was learned",
                b"a flood of requests evicted the gateway's entry",
                b"a flood of requests evicted a confirmed neighbour's entry",
                b"an unsolicited ARP reply created an entry",
                b"a malformed ARP sender was learned",
            ];
            let mut failed = false;
            for (i, name) in names.iter().enumerate() {
                if bits & (1 << i) != 0 {
                    write_bytes(b"net-fuzz: arp cache: ");
                    write_bytes(name);
                    write_bytes(b"\n");
                    failed = true;
                }
            }
            if failed {
                fail(b"the ARP cache accepted what it must not (see above)");
            }
            write_bytes(b"net-fuzz: arp cache: none of the seven attacks worked\n");
        }
        Err(_) => fail(b"arp cache step"),
    }

    // A SYN flood: 20,000 SYNs from as many sources. Each makes a half-open connection (the
    // handshake not finished, so `accept` has nothing), and nothing may let an attacker's packets
    // use up the kernel's memory.
    let heap_before = step(STEP_HEAP, 0, 0, 0).unwrap_or(0);
    let grew = step(STEP_SYN_FLOOD, SYN_FLOOD, 0, 0).unwrap_or(0);
    write_bytes(b"net-fuzz: a flood of ");
    write_num(SYN_FLOOD);
    write_bytes(b" SYNs grew the kernel heap by ");
    write_num(grew);
    write_bytes(b" KiB\n");
    if grew > SYN_FLOOD_MAX_KIB {
        if SYN_FLOOD_ENFORCED {
            fail(b"a SYN flood used up kernel memory");
        }
        write_bytes(b"net-fuzz:   (more than allowed; report-only until its fix)\n");
    }

    let frames_before = step(STEP_STATS, 0, 0, 0).unwrap_or(0);
    let mut conn = establish(lst);
    for round in 0..ROUNDS {
        if conn.is_none() {
            conn = establish(lst);
        }
        write_bytes(b"net-fuzz: round ");
        write_num(round);
        write_bytes(b": fuzzing\n");
        match step(STEP_FUZZ, SEED_BASE + round, FRAMES_PER_ROUND, 0) {
            Ok(0) => {}
            Ok(_) => fail(b"a received frame took too long to process (see SLOW FRAME above)"),
            Err(_) => fail(b"fuzz step"),
        }
        write_bytes(b"net-fuzz: round ");
        write_num(round);
        write_bytes(b": draining the sockets\n");
        // Whatever the fuzz delivered, taken out; and the listener's queue emptied, each extra
        // connection closed.
        for fd in udp {
            drain(fd);
        }
        while let Some(extra) = accept(lst) {
            close(extra);
        }
        if let Some(fd) = conn {
            let (_, ended) = drain_state(fd);
            // Sending on a live connection the fuzz may have wedged: any answer is fine, a crash
            // or a hang is not. Not on one that ended or was reset: a write there raises SIGPIPE,
            // which would end this process (pid 1) without a word.
            if ended == Ended::Idle {
                write_bytes(b"net-fuzz:   writing on the connection\n");
                let data = [b'x'; 100];
                match unsafe { syscall(SYS_WRITE, fd, data.as_ptr() as u64, data.len() as u64) } {
                    Ok(n) => {
                        write_bytes(b"net-fuzz:   write accepted ");
                        write_num(n);
                        write_bytes(b" bytes\n");
                    }
                    Err(e) => {
                        write_bytes(b"net-fuzz:   write failed, errno ");
                        write_num(e);
                        write_bytes(b"\n");
                    }
                }
            } else {
                write_bytes(b"net-fuzz:   the connection ended or was reset; not writing\n");
            }
            if round % 2 == 1 {
                write_bytes(b"net-fuzz:   closing the connection\n");
                close(fd);
                conn = None;
            }
        }
    }

    // Everything closed: the stack should have given its memory back.
    for fd in udp {
        close(fd);
    }
    if let Some(fd) = conn {
        close(fd);
    }
    while let Some(extra) = accept(lst) {
        close(extra);
    }
    close(lst);
    for _ in 0..4 {
        let _ = step(STEP_POLL, 0, 0, 0);
    }
    let frames_after = step(STEP_STATS, 0, 0, 0).unwrap_or(0);
    write_bytes(b"net-fuzz: kernel frames in use ");
    write_num(frames_before);
    write_bytes(b" -> ");
    write_num(frames_after);
    write_bytes(b"\n");
    if frames_after > frames_before + MEMORY_SLACK_FRAMES {
        fail(b"kernel memory grew across the run (frames in use above)");
    }

    // The heap's frames are mapped once, so frames in use can't show a leak in it: its own usage
    // does, after TCP's timers have had their time (they only run outside a syscall: spin in
    // ring 3 until the ticks have passed).
    let start = step(STEP_TICKS, 0, 0, 0).unwrap_or(0);
    while step(STEP_TICKS, 0, 0, 0).unwrap_or(0) < start + SETTLE_TICKS {
        spin_loop();
    }
    for _ in 0..4 {
        let _ = step(STEP_POLL, 0, 0, 0);
    }
    let heap_after = step(STEP_HEAP, 0, 0, 0).unwrap_or(0);
    write_bytes(b"net-fuzz: kernel heap in use ");
    write_num(heap_before);
    write_bytes(b" KiB -> ");
    write_num(heap_after);
    write_bytes(b" KiB\n");
    if heap_after > heap_before + HEAP_SLACK_KIB {
        if SYN_FLOOD_ENFORCED {
            fail(b"the kernel heap grew across the run (see above)");
        }
        write_bytes(b"net-fuzz:   (more than allowed; report-only until the flood's fix)\n");
    }

    // Still serving: a fresh listener takes a fresh connection from a clean handshake, and a UDP
    // socket still receives.
    lst = listener();
    let lst2 = lst;
    // A peer that finishes the handshake and then never acknowledges anything: the stack must not
    // buffer without limit for a program writing to it (a streaming server would).
    if let Some(fd) = establish(lst2) {
        let heap_a = step(STEP_HEAP, 0, 0, 0).unwrap_or(0);
        let mut accepted: u64 = 0;
        for _ in 0..SEND_CHUNKS {
            match unsafe { syscall(SYS_WRITE, fd, SEND_DATA.as_ptr() as u64, SEND_CHUNK as u64) } {
                Ok(n) => accepted += n,
                Err(_) => break,
            }
        }
        let heap_b = step(STEP_HEAP, 0, 0, 0).unwrap_or(0);
        write_bytes(b"net-fuzz: writing to a connection whose peer never acknowledges took ");
        write_num(accepted / 1024);
        write_bytes(b" KiB (heap +");
        write_num(heap_b.saturating_sub(heap_a));
        write_bytes(b" KiB)\n");
        if accepted / 1024 > SEND_MAX_KIB {
            if SEND_ENFORCED {
                fail(b"the send buffer has no limit");
            }
            write_bytes(b"net-fuzz:   (more than allowed; report-only until its fix)\n");
        }
        close(fd);
    } else {
        fail(b"no connection for the send-buffer probe");
    }


    tcp_timers(lst);

    let Some(fd) = establish(lst) else {
        fail(b"no clean TCP handshake after the fuzz");
    };
    close(fd);
    close(lst);
    let probe_socket = bound_socket(SOCK_DGRAM, UDP_PORTS[0]);
    if step(STEP_PROBE, 0, 0, 0).is_err() || drain(probe_socket) == 0 {
        fail(b"no UDP datagram delivered after the fuzz");
    }
    close(probe_socket);

    write_bytes(b"net-fuzz-syscall-smoke: survived\n");
    test_exit(true)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    write_bytes(b"net-fuzz-syscall-smoke: panic\n");
    test_exit(false)
}

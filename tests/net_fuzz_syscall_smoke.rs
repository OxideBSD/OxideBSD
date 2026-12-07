//! Fuzzes the network stack's receive path: the packets an attacker on the wire can send.
//!
//! The NIC is replaced by a `FuzzNic` whose receive queue this test fills with generated frames and
//! whose `send` checks every frame the stack transmits (a reply with a wrong checksum or length is a
//! bug in OxideBSD's own output). The frames go through `net::poll`, the same path real ones take.
//! They are random bytes, and valid ARP/ICMP/UDP/TCP packets with fields mutated (lengths, flags,
//! checksums, options, sequence numbers), including segments aimed at a real established connection
//! (`tcp::debug_*` give the synthetic peer the stack's own sequence numbers). A child process
//! (`regress/net-fuzz-syscall-smoke`) holds the sockets those frames can reach and drives the
//! rounds with real `SYSCALL`s, through one test-only syscall, `SYS_TEST_NET_FUZZ = 9996`.
//!
//! What fails the test: a panic or fault (the run is `-no-reboot`; the most recent frames are
//! printed first), a hang (the runner's stall guard), kernel memory that stays grown once every
//! socket is closed, and a stack that no longer accepts a clean handshake or a UDP datagram
//! afterwards. A slow batch of frames and an invalid transmitted frame are reported, with the
//! frames, but don't fail the run by themselves yet. The generators are seeded, so a run repeats.
//!
//! Bulk fuzzing only uses source addresses the stack can answer without waiting for ARP: a reply to
//! a same-subnet address nobody resolves busy-waits for seconds outside `softnet` (probe 5 measures
//! that on its own).
#![no_std]
#![no_main]

extern crate alloc;

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use oxidebsd::boot::BootInfo;
use oxidebsd::cpu::tsc;
use oxidebsd::limine_entry_point;
use oxidebsd::net::ethernet;
use oxidebsd::net::nic::{NIC, NicDriver, NicError};
use oxidebsd::netinet::{arp, ipv4, tcp};
use oxidebsd::qemu::{QemuExitCode, exit_qemu};
use oxidebsd::serial_println;
use oxidebsd::syscall::oxidebsd_register_syscall;
use spin::Mutex;

limine_entry_point!(main);

/// Must match `regress/net-fuzz-syscall-smoke/src/main.rs`.
const SYS_TEST_EXIT: u64 = 9999;
const SYS_TEST_NET_FUZZ: u64 = 9996;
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
const UDP_PORTS: [u16; 3] = [7100, 7101, 7102];
const LISTEN_PORT: u16 = 7103;

type Ip = [u8; 4];

const OUR_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x11, 0x22, 0x55];
const PEER_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0xBE, 0xEF, 0x03];
const GATEWAY_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x35, 0x02];
const PEER_IP: Ip = [10, 0, 2, 66];
const PEER_ISN: u32 = 5000;

const FLAG_FIN: u8 = 0x01;
const FLAG_SYN: u8 = 0x02;
const FLAG_RST: u8 = 0x04;
const FLAG_PSH: u8 = 0x08;
const FLAG_ACK: u8 = 0x10;

/// A frame taking this long to process is reported (with the frame), and a round stops after this
/// many of them: each can cost seconds.
const SLOW_FRAME_MS: u64 = 100;
const MAX_SLOW_FRAMES: u64 = 5;

// -- the fake NIC and what it saw ------------------------------------------------------------

static FUZZ_RX: Mutex<VecDeque<Vec<u8>>> = Mutex::new(VecDeque::new());
static TX_FRAMES: AtomicU64 = AtomicU64::new(0);
static TX_BAD: AtomicU64 = AtomicU64::new(0);
/// The most recent frames handed to the stack, printed if the kernel panics.
static LAST: Mutex<VecDeque<Vec<u8>>> = Mutex::new(VecDeque::new());

/// The last frame the stack transmitted.
static LAST_TX: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// For `timer_probe`: the peer port watched, our next sequence number on that connection, and what
/// has been sent to it (bit 0 a reset, bit 1 a keepalive probe).
static WATCH_PORT: AtomicU64 = AtomicU64::new(0);
static WATCH_SEQ: AtomicU64 = AtomicU64::new(0);
static WATCH_SEEN: AtomicU64 = AtomicU64::new(0);

struct FuzzNic;

impl NicDriver for FuzzNic {
    fn send(&mut self, frame: &[u8]) -> Result<(), NicError> {
        TX_FRAMES.fetch_add(1, Ordering::Relaxed);
        *LAST_TX.lock() = frame.to_vec();
        // Ethernet (14) + IPv4 without options (20), then the TCP header.
        if frame.len() >= 54 && frame[23] == 6 && u16::from_be_bytes([frame[36], frame[37]]) as u64 == WATCH_PORT.load(Ordering::Relaxed) {
            let (seq, flags) = (u32::from_be_bytes([frame[38], frame[39], frame[40], frame[41]]), frame[47]);
            if flags & FLAG_RST != 0 {
                WATCH_SEEN.fetch_or(1, Ordering::Relaxed);
            } else if flags == FLAG_ACK && seq as u64 == WATCH_SEQ.load(Ordering::Relaxed).wrapping_sub(1) {
                WATCH_SEEN.fetch_or(2, Ordering::Relaxed);
            }
        }
        if let Err(why) = check_tx(frame) {
            if TX_BAD.fetch_add(1, Ordering::Relaxed) < 6 {
                serial_println!("net-fuzz: INVALID TRANSMITTED FRAME ({})", why);
                dump("  frame", frame);
            }
        }
        Ok(())
    }

    fn poll_recv(&mut self) -> Option<Vec<u8>> {
        FUZZ_RX.lock().pop_front()
    }

    fn mac_address(&self) -> [u8; 6] {
        OUR_MAC
    }
}

fn dump(label: &str, bytes: &[u8]) {
    use oxidebsd::serial_print;
    serial_print!("{} ({} bytes):", label, bytes.len());
    for b in bytes.iter().take(160) {
        serial_print!(" {:02x}", b);
    }
    serial_println!("");
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

/// A frame the stack transmitted must be a well-formed one: the right lengths and checksums.
fn check_tx(frame: &[u8]) -> Result<(), &'static str> {
    if frame.len() < 14 {
        return Err("shorter than an Ethernet header");
    }
    let p = &frame[14..];
    match be16(&frame[12..14]) {
        0x0806 => {
            if p.len() < 28 {
                return Err("ARP shorter than 28 bytes");
            }
            Ok(())
        }
        0x0800 => {
            if p.len() < 20 || p[0] != 0x45 {
                return Err("IPv4 header: short, or not version 4 / 5 words");
            }
            let total = be16(&p[2..4]) as usize;
            if total != p.len() {
                return Err("IPv4 total length differs from the frame's payload");
            }
            if ipv4::checksum(&p[..20]) != 0 {
                return Err("IPv4 header checksum");
            }
            let src: Ip = p[12..16].try_into().unwrap();
            let dst: Ip = p[16..20].try_into().unwrap();
            let l4 = &p[20..];
            match p[9] {
                1 => {
                    if l4.len() < 8 {
                        return Err("ICMP shorter than 8 bytes");
                    }
                    if ipv4::checksum(l4) != 0 {
                        return Err("ICMP checksum");
                    }
                }
                17 => {
                    if l4.len() < 8 || be16(&l4[4..6]) as usize != l4.len() {
                        return Err("UDP length field");
                    }
                    if be16(&l4[6..8]) != 0 && pseudo_checksum(src, dst, 17, l4) != 0 {
                        return Err("UDP checksum");
                    }
                }
                6 => {
                    if l4.len() < 20 || ((l4[12] >> 4) as usize) < 5 || ((l4[12] >> 4) as usize) * 4 > l4.len() {
                        return Err("TCP header: short, or a bad data offset");
                    }
                    if pseudo_checksum(src, dst, 6, l4) != 0 {
                        return Err("TCP checksum");
                    }
                }
                _ => {}
            }
            Ok(())
        }
        _ => Err("an ethertype the stack never sends"),
    }
}

// -- random numbers --------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }
    /// One of `fixed`, or (one slot in `fixed.len() + 1`) a value `wild` makes.
    fn pick_or<T: Copy>(&mut self, fixed: &[T], wild: impl FnOnce(&mut Rng) -> T) -> T {
        let i = self.below(fixed.len() as u64 + 1) as usize;
        if i < fixed.len() { fixed[i] } else { wild(self) }
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

// -- building packets ------------------------------------------------------------------------

fn pseudo_checksum(src: Ip, dst: Ip, proto: u8, l4: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(12 + l4.len());
    buf.extend_from_slice(&src);
    buf.extend_from_slice(&dst);
    buf.push(0);
    buf.push(proto);
    buf.extend_from_slice(&(l4.len() as u16).to_be_bytes());
    buf.extend_from_slice(l4);
    ipv4::checksum(&buf)
}

/// How a built checksum comes out.
#[derive(Clone, Copy, PartialEq)]
enum Sum {
    Valid,
    Zero,
    Wrong,
}

fn sum_for(rng: &mut Rng) -> Sum {
    match rng.below(100) {
        0..=84 => Sum::Valid,
        85..=91 => Sum::Zero,
        _ => Sum::Wrong,
    }
}

fn apply_sum(mode: Sum, valid: u16) -> u16 {
    match mode {
        Sum::Valid => valid,
        Sum::Zero => 0,
        Sum::Wrong => valid ^ 0x5A5A,
    }
}

struct IpOpts {
    id: u16,
    flags_frag: u16,
    ttl: u8,
    tos: u8,
    sum: Sum,
}

impl Default for IpOpts {
    fn default() -> IpOpts {
        IpOpts { id: 1, flags_frag: 0, ttl: 64, tos: 0, sum: Sum::Valid }
    }
}

fn ip_packet(src: Ip, dst: Ip, proto: u8, l4: &[u8], o: &IpOpts) -> Vec<u8> {
    let total = 20 + l4.len();
    let mut p = Vec::with_capacity(total);
    p.push(0x45);
    p.push(o.tos);
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&o.id.to_be_bytes());
    p.extend_from_slice(&o.flags_frag.to_be_bytes());
    p.push(o.ttl);
    p.push(proto);
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    let sum = apply_sum(o.sum, ipv4::checksum(&p[..20]));
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p.extend_from_slice(l4);
    p
}

fn eth_frame(dst_mac: [u8; 6], src_mac: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(14 + payload.len());
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

fn udp_segment(src: Ip, dst: Ip, sport: u16, dport: u16, payload: &[u8], sum: Sum) -> Vec<u8> {
    let len = 8 + payload.len();
    let mut s = Vec::with_capacity(len);
    s.extend_from_slice(&sport.to_be_bytes());
    s.extend_from_slice(&dport.to_be_bytes());
    s.extend_from_slice(&(len as u16).to_be_bytes());
    s.extend_from_slice(&[0, 0]);
    s.extend_from_slice(payload);
    let valid = match pseudo_checksum(src, dst, 17, &s) {
        0 => 0xFFFF,
        c => c,
    };
    let c = match sum {
        Sum::Zero => 0,
        m => apply_sum(m, valid),
    };
    s[6..8].copy_from_slice(&c.to_be_bytes());
    s
}

#[allow(clippy::too_many_arguments)]
fn tcp_segment(src: Ip, dst: Ip, sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, window: u16, options: &[u8], payload: &[u8], sum: Sum) -> Vec<u8> {
    let mut opts = options.to_vec();
    opts.truncate(40);
    while opts.len() % 4 != 0 {
        opts.push(0);
    }
    let hlen = 20 + opts.len();
    let mut s = Vec::with_capacity(hlen + payload.len());
    s.extend_from_slice(&sport.to_be_bytes());
    s.extend_from_slice(&dport.to_be_bytes());
    s.extend_from_slice(&seq.to_be_bytes());
    s.extend_from_slice(&ack.to_be_bytes());
    s.push(((hlen / 4) as u8) << 4);
    s.push(flags);
    s.extend_from_slice(&window.to_be_bytes());
    s.extend_from_slice(&[0, 0, 0, 0]);
    s.extend_from_slice(&opts);
    s.extend_from_slice(payload);
    let c = apply_sum(sum, pseudo_checksum(src, dst, 6, &s));
    s[16..18].copy_from_slice(&c.to_be_bytes());
    s
}

fn icmp_message(kind: u8, code: u8, rest: [u8; 4], payload: &[u8], sum: Sum) -> Vec<u8> {
    let mut m = Vec::with_capacity(8 + payload.len());
    m.push(kind);
    m.push(code);
    m.extend_from_slice(&[0, 0]);
    m.extend_from_slice(&rest);
    m.extend_from_slice(payload);
    let c = apply_sum(sum, ipv4::checksum(&m));
    m[2..4].copy_from_slice(&c.to_be_bytes());
    m
}

fn arp_packet(oper: u16, sender_mac: [u8; 6], sender_ip: Ip, target_mac: [u8; 6], target_ip: Ip) -> Vec<u8> {
    let mut a = Vec::with_capacity(28);
    a.extend_from_slice(&1u16.to_be_bytes());
    a.extend_from_slice(&0x0800u16.to_be_bytes());
    a.push(6);
    a.push(4);
    a.extend_from_slice(&oper.to_be_bytes());
    a.extend_from_slice(&sender_mac);
    a.extend_from_slice(&sender_ip);
    a.extend_from_slice(&target_mac);
    a.extend_from_slice(&target_ip);
    a
}

/// Makes the stack know the peer's and the gateway's MAC again, so its replies to them never wait.
/// (A fuzzed ARP packet may have changed or evicted them.)
/// Hands the stack a frame the way the NIC does: on its receive queue, read by `net::poll` (which
/// is what keeps a reply from waiting for ARP; calling `handle_frame` directly would bypass that).
fn deliver(frame: Vec<u8>) {
    FUZZ_RX.lock().push_back(frame);
    oxidebsd::net::poll();
}

fn seed_arp() {
    // As a send does: our request, then the owner's reply (an unsolicited reply creates no entry).
    for (mac, ip) in [(PEER_MAC, PEER_IP), (GATEWAY_MAC, ipv4::GATEWAY_IP)] {
        arp::send_request(ip);
        ethernet::handle_frame(&eth_frame(OUR_MAC, mac, 0x0806, &arp_packet(2, mac, ip, OUR_MAC, ipv4::GUEST_IP)));
    }
}

// -- the established connection the fuzz aims at ---------------------------------------------

#[derive(Clone, Copy)]
struct Conn {
    peer_port: u16,
    fd: u64,
    /// The sequence number the peer sends next.
    peer_next: u32,
}

static CONN: Mutex<Option<Conn>> = Mutex::new(None);
static PEER_PORTS: AtomicU64 = AtomicU64::new(0);

/// The synthetic peer opens a connection to the listener (ARP reply, SYN, then the final ACK built
/// from the stack's own sequence number) and it becomes the fuzz's target.
fn establish() -> i64 {
    seed_arp();
    let peer_port = 40000 + (PEER_PORTS.fetch_add(1, Ordering::Relaxed) % 20000) as u16;
    let syn = tcp_segment(PEER_IP, ipv4::GUEST_IP, peer_port, LISTEN_PORT, PEER_ISN, 0, FLAG_SYN, 8192, &[], &[], Sum::Valid);
    let ip = ip_packet(PEER_IP, ipv4::GUEST_IP, 6, &syn, &IpOpts::default());
    ethernet::handle_frame(&eth_frame(OUR_MAC, PEER_MAC, 0x0800, &ip));
    let Some(fd) = tcp::debug_connection_for(LISTEN_PORT, PEER_IP, peer_port) else {
        return -1;
    };
    let Some(our_seq) = tcp::debug_send_next(fd) else {
        return -1;
    };
    let ack = tcp_segment(PEER_IP, ipv4::GUEST_IP, peer_port, LISTEN_PORT, PEER_ISN + 1, our_seq, FLAG_ACK, 8192, &[], &[], Sum::Valid);
    let ip = ip_packet(PEER_IP, ipv4::GUEST_IP, 6, &ack, &IpOpts::default());
    ethernet::handle_frame(&eth_frame(OUR_MAC, PEER_MAC, 0x0800, &ip));
    *CONN.lock() = Some(Conn { peer_port, fd, peer_next: PEER_ISN + 1 });
    0
}

// -- generators ------------------------------------------------------------------------------

/// Source addresses the stack answers without waiting: resolved ones, anything off-subnet (the
/// gateway's MAC), and the special ones.
fn src_ip(rng: &mut Rng) -> Ip {
    match rng.below(100) {
        0..=34 => PEER_IP,
        35..=44 => ipv4::GATEWAY_IP,
        45..=74 => [rng.pick(&[192, 198, 203, 8, 1, 172, 100, 11]), rng.byte(), rng.byte(), rng.byte().max(1)],
        75..=79 => [0, 0, 0, 0],
        80..=84 => [255, 255, 255, 255],
        85..=89 => [224, 0, 0, rng.byte().max(1)],
        90..=94 => ipv4::GUEST_IP,
        _ => [127, 0, 0, 1],
    }
}

fn dst_ip(rng: &mut Rng) -> Ip {
    match rng.below(100) {
        0..=84 => ipv4::GUEST_IP,
        85..=89 => [10, 0, 2, 255],
        90..=93 => [255, 255, 255, 255],
        94..=96 => [127, 0, 0, 1],
        _ => [rng.byte(), rng.byte(), rng.byte(), rng.byte()],
    }
}

fn some_port(rng: &mut Rng) -> u16 {
    match rng.below(100) {
        0..=29 => rng.pick(&UDP_PORTS),
        30..=44 => LISTEN_PORT,
        45..=54 => rng.pick(&[0u16, 1, 7, 53, 67, 68, 80, 123, 443, 65535]),
        _ => rng.next() as u16,
    }
}

fn wrap_ip(rng: &mut Rng, src: Ip, dst: Ip, proto: u8, l4: &[u8]) -> Vec<u8> {
    let mut o = IpOpts { id: rng.next() as u16, ttl: rng.pick(&[64, 64, 1, 0, 255]), tos: rng.pick(&[0, 0, 0xB8, 0xFF]), sum: sum_for(rng), flags_frag: 0 };
    if rng.chance(10) {
        // Fragments: more-fragments set, or a non-zero offset (this stack has no reassembly).
        o.flags_frag = rng.pick(&[0x2000, 0x2001, 0x0001, 0x0064, 0x4000, 0x6000, 0x1FFF, 0xFFFF]);
    }
    ip_packet(src, dst, proto, l4, &o)
}

fn dst_mac(rng: &mut Rng) -> [u8; 6] {
    rng.pick(&[OUR_MAC, OUR_MAC, OUR_MAC, [0xFF; 6], PEER_MAC])
}

fn gen_arp(rng: &mut Rng) -> Vec<u8> {
    let oper = rng.pick(&[1u16, 2, 1, 2, 0, 3, 0xFFFF]);
    // Senders from a fixed set: a flood of distinct ones evicts the neighbours the replies need
    // (the ARP cache probe measures that on its own), and the bulk run would only stall on it.
    let sender_ip = rng.pick(&[PEER_IP, ipv4::GATEWAY_IP, ipv4::GUEST_IP, [0, 0, 0, 0], [255, 255, 255, 255]]);
    let target_ip = rng.pick_or(&[ipv4::GUEST_IP, ipv4::GUEST_IP, PEER_IP], |r| [10, 0, 2, r.byte()]);
    let mut a = arp_packet(oper, rng.pick(&[PEER_MAC, GATEWAY_MAC, [0xFF; 6], [0; 6], OUR_MAC]), sender_ip, rng.pick(&[OUR_MAC, [0; 6], [0xFF; 6]]), target_ip);
    if rng.chance(20) {
        // A header with a field changed: hardware/protocol type, address lengths.
        let i = rng.below(8) as usize;
        a[i] = rng.byte();
    }
    eth_frame(dst_mac(rng), rng.pick(&[PEER_MAC, GATEWAY_MAC, OUR_MAC, [0xFF; 6]]), 0x0806, &a)
}

fn gen_icmp(rng: &mut Rng) -> Vec<u8> {
    let (src, dst) = (src_ip(rng), dst_ip(rng));
    let kind = rng.pick_or(&[8u8, 8, 0, 3, 4, 5, 11, 12, 13, 14, 15, 17, 30, 255], |r| r.byte());
    let code = rng.pick_or(&[0u8, 0, 1, 2, 3, 4, 13], |r| r.byte());
    let len = rng.pick_or(&[0usize, 1, 8, 32, 56, 600, 1400], |r| r.below(1481) as usize);
    let mut payload = rng.bytes(len);
    if matches!(kind, 3 | 4 | 5 | 11 | 12) && rng.chance(80) {
        // An error carrying the header of a packet of ours: aimed at a socket or connection.
        let conn = *CONN.lock();
        let inner_l4 = match conn {
            Some(c) if rng.chance(60) => tcp_segment(ipv4::GUEST_IP, PEER_IP, LISTEN_PORT, c.peer_port, rng.next() as u32, 0, FLAG_ACK, 100, &[], &[], Sum::Valid),
            _ => udp_segment(ipv4::GUEST_IP, dst, rng.pick(&UDP_PORTS), some_port(rng), &[], Sum::Valid),
        };
        let proto = if rng.chance(60) { 6 } else { 17 };
        let mut inner = ip_packet(ipv4::GUEST_IP, rng.pick(&[PEER_IP, dst]), proto, &inner_l4[..8.min(inner_l4.len())], &IpOpts::default());
        inner.truncate(28);
        payload = inner;
    }
    let l4 = icmp_message(kind, code, [rng.byte(), rng.byte(), rng.byte(), rng.byte()], &payload, sum_for(rng));
    let ip = wrap_ip(rng, src, dst, 1, &l4);
    eth_frame(dst_mac(rng), PEER_MAC, 0x0800, &ip)
}

fn gen_udp(rng: &mut Rng) -> Vec<u8> {
    let (src, dst) = (src_ip(rng), dst_ip(rng));
    let len = rng.pick_or(&[0usize, 1, 4, 100, 512, 1472], |r| r.below(1473) as usize);
    let payload = rng.bytes(len);
    let mut l4 = udp_segment(src, dst, some_port(rng), some_port(rng), &payload, sum_for(rng));
    if rng.chance(10) {
        // The length field a lie.
        let lie = rng.pick_or(&[0u16, 1, 7, 8, 9, 0xFFFF], |r| r.next() as u16);
        l4[4..6].copy_from_slice(&lie.to_be_bytes());
    }
    let ip = wrap_ip(rng, src, dst, 17, &l4);
    eth_frame(dst_mac(rng), PEER_MAC, 0x0800, &ip)
}

fn tcp_options(rng: &mut Rng) -> Vec<u8> {
    match rng.below(100) {
        0..=39 => Vec::new(),
        40..=59 => alloc::vec![2, 4, 0x05, 0xB4],
        60..=69 => alloc::vec![2, 4, 0x05, 0xB4, 1, 3, 3, rng.byte(), 4, 2],
        70..=79 => alloc::vec![8, 10, rng.byte(), rng.byte(), rng.byte(), rng.byte(), 0, 0, 0, 0],
        80..=89 => alloc::vec![2, 0, 3, 1, 8, 255, 0],
        _ => {
            let n = rng.below(41) as usize;
            rng.bytes(n)
        }
    }
}

fn tcp_flags(rng: &mut Rng) -> u8 {
    match rng.below(100) {
        0..=34 => FLAG_ACK,
        35..=44 => FLAG_ACK | FLAG_PSH,
        45..=54 => FLAG_SYN,
        55..=62 => FLAG_SYN | FLAG_ACK,
        63..=70 => FLAG_FIN | FLAG_ACK,
        71..=78 => FLAG_RST,
        79..=84 => FLAG_RST | FLAG_ACK,
        85..=88 => FLAG_SYN | FLAG_FIN,
        _ => rng.byte(),
    }
}

/// TCP to the listener or a closed port, from many sources and ports (a SYN flood, among others).
fn gen_tcp(rng: &mut Rng) -> Vec<u8> {
    let (src, dst) = (src_ip(rng), dst_ip(rng));
    let n = rng.pick(&[0usize, 0, 1, 20, 536, 1460]);
    let payload = rng.bytes(n);
    let sport = if rng.chance(50) { rng.next() as u16 } else { 50000 + rng.below(100) as u16 };
    let l4 = tcp_segment(src, dst, sport, some_port(rng), rng.next() as u32, rng.next() as u32, tcp_flags(rng), rng.pick(&[0u16, 1, 1460, 8192, 65535]), &tcp_options(rng), &payload, sum_for(rng));
    let ip = wrap_ip(rng, src, dst, 6, &l4);
    eth_frame(dst_mac(rng), PEER_MAC, 0x0800, &ip)
}

/// A segment on the established connection, with sequence numbers near the real ones and every
/// combination of flags.
fn gen_tcp_established(rng: &mut Rng) -> Vec<u8> {
    let Some(conn) = *CONN.lock() else {
        return gen_tcp(rng);
    };
    let Some(our_seq) = tcp::debug_send_next(conn.fd) else {
        return gen_tcp(rng);
    };
    let near = |rng: &mut Rng, base: u32| -> u32 {
        let delta = rng.pick_or(&[0u32, 0, 0, 1, 2, 100, 1460, 0xFFFF_FFFF, 0xFFFF_FF9C, 0x8000_0000, 0x7FFF_FFFF, 0x8000_0001], |r| r.next() as u32);
        base.wrapping_add(delta)
    };
    let seq = near(rng, conn.peer_next);
    let ack = near(rng, our_seq);
    let n = rng.pick_or(&[0usize, 0, 0, 1, 100, 1460], |r| r.below(1500) as usize);
    let payload = rng.bytes(n);
    let l4 = tcp_segment(PEER_IP, ipv4::GUEST_IP, conn.peer_port, LISTEN_PORT, seq, ack, tcp_flags(rng), rng.pick_or(&[0u16, 1, 1460, 8192, 65535], |r| r.next() as u16), &tcp_options(rng), &payload, sum_for(rng));
    let ip = wrap_ip(rng, PEER_IP, ipv4::GUEST_IP, 6, &l4);
    eth_frame(OUR_MAC, PEER_MAC, 0x0800, &ip)
}

fn gen_random(rng: &mut Rng) -> Vec<u8> {
    let len = rng.pick_or(&[0usize, 1, 13, 14, 15, 34, 60, 64, 1514], |r| r.below(1515) as usize);
    let mut f = rng.bytes(len);
    if f.len() >= 14 && rng.chance(80) {
        f[0..6].copy_from_slice(&dst_mac(rng));
        let et = rng.pick_or(&[0x0800u16, 0x0800, 0x0806, 0x86DD, 0x8100], |r| r.next() as u16);
        f[12..14].copy_from_slice(&et.to_be_bytes());
        if et == 0x0800 && f.len() >= 15 && rng.chance(70) {
            f[14] = 0x45;
        }
    }
    f
}

fn mutate(rng: &mut Rng, f: &mut Vec<u8>) {
    if rng.chance(10) && !f.is_empty() {
        for _ in 0..1 + rng.below(4) {
            let i = rng.below(f.len() as u64) as usize;
            f[i] = rng.byte();
        }
    }
    if rng.chance(5) {
        let keep = rng.below(f.len() as u64 + 1) as usize;
        f.truncate(keep);
    }
    if rng.chance(5) {
        for _ in 0..1 + rng.below(64) {
            f.push(rng.byte());
        }
    }
    if rng.chance(5) && f.len() >= 4 {
        let i = rng.below((f.len() - 1) as u64) as usize;
        let v = rng.pick(&[0x0000u16, 0xFFFF, 0x8000, 0x7FFF, 0x0001]);
        f[i..i + 2].copy_from_slice(&v.to_be_bytes());
    }
}

fn generate(rng: &mut Rng) -> Vec<u8> {
    let mut f = match rng.below(100) {
        0..=9 => gen_random(rng),
        10..=19 => gen_arp(rng),
        20..=34 => gen_icmp(rng),
        35..=49 => gen_udp(rng),
        50..=64 => gen_tcp(rng),
        _ => gen_tcp_established(rng),
    };
    mutate(rng, &mut f);
    f
}

fn remember(f: &[u8]) {
    let mut last = LAST.lock();
    if last.len() >= 16 {
        last.pop_front();
    }
    last.push_back(f.to_vec());
}

fn dump_last_frames() {
    if let Some(last) = LAST.try_lock() {
        serial_println!("net-fuzz: the {} most recent frames given to the stack, oldest first:", last.len());
        for f in last.iter() {
            dump("  frame", f);
        }
    }
}

// -- the steps -------------------------------------------------------------------------------

/// What a frame is, in a line: for the report on a slow one.
fn describe(f: &[u8]) -> alloc::string::String {
    use alloc::format;
    if f.len() < 14 {
        return format!("{} bytes, shorter than an Ethernet header", f.len());
    }
    let et = be16(&f[12..14]);
    let p = &f[14..];
    let ip = |b: &[u8]| format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
    match et {
        0x0806 if p.len() >= 28 => format!("ARP opcode {} sender {} target {}", be16(&p[6..8]), ip(&p[14..18]), ip(&p[24..28])),
        0x0800 if p.len() >= 20 => {
            let mut s = format!("IPv4 {} -> {} protocol {} flags/offset {:#06x} ttl {}", ip(&p[12..16]), ip(&p[16..20]), p[9], be16(&p[6..8]), p[8]);
            match p[9] {
                6 if p.len() >= 34 => s += &format!(", TCP {} -> {} flags {:#04x}", be16(&p[20..22]), be16(&p[22..24]), p[33]),
                17 if p.len() >= 28 => s += &format!(", UDP {} -> {}", be16(&p[20..22]), be16(&p[22..24])),
                1 if p.len() >= 22 => s += &format!(", ICMP type {} code {}", p[20], p[21]),
                _ => {}
            }
            s
        }
        _ => format!("ethertype {:#06x}, {} bytes", et, f.len()),
    }
}

fn fuzz(seed: u64, n: u64) -> i64 {
    let mut rng = Rng::new(seed);
    // From a clean table: the ARP cache probe leaves it full of other hosts' entries, and then any
    // new sender evicts the one in slot 0.
    arp::forget_all();
    seed_arp();
    let (tx0, bad0) = (TX_FRAMES.load(Ordering::Relaxed), TX_BAD.load(Ordering::Relaxed));
    let (mut done, mut slow, mut max_ms) = (0u64, 0u64, 0u64);
    let ms = tsc::ms_to_cycles(1).max(1);
    while done < n {
        let f = generate(&mut rng);
        remember(&f);
        // Whether the neighbours replies go to were resolvable just before this frame.
        let resolvable = arp::resolve(PEER_IP).is_some() && arp::resolve(ipv4::GATEWAY_IP).is_some();
        FUZZ_RX.lock().push_back(f.clone());
        let started = tsc::now();
        oxidebsd::net::poll();
        let took = (tsc::now() - started) / ms;
        max_ms = max_ms.max(took);
        done += 1;
        if took >= SLOW_FRAME_MS {
            slow += 1;
            serial_println!(
                "net-fuzz: SLOW FRAME: {} ms (peer and gateway resolvable just before it: {}; seed {:#x}, frame {}): {}",
                took,
                resolvable,
                seed,
                done,
                describe(&f)
            );
            dump("  frame", &f);
            if slow >= MAX_SLOW_FRAMES {
                break;
            }
        }
        // Keep replies resolvable: a fuzzed ARP packet may have changed the neighbours' entries.
        if done % 8 == 0 {
            seed_arp();
        }
    }
    serial_println!(
        "net-fuzz: seed {:#x}: {} frames, {} slow (slowest {} ms), {} frames transmitted ({} invalid)",
        seed,
        done,
        slow,
        max_ms,
        TX_FRAMES.load(Ordering::Relaxed) - tx0,
        TX_BAD.load(Ordering::Relaxed) - bad0
    );
    slow as i64
}

/// What a host on the wire can make the ARP cache believe: a bitmask, one bit per thing it should
/// not be able to do (the child prints their names and fails if any is set):
/// 0: overwrite a confirmed neighbour's MAC with an unsolicited reply; 1: be learned with an
/// opcode that is neither request nor reply; 2: be learned claiming our own address; 3: evict the
/// gateway; 4: evict a confirmed neighbour; 5: create an entry with an unsolicited reply;
/// 6: be learned from a malformed sender (zero, broadcast or multicast MAC; zero, broadcast or
/// off-subnet address; a MAC that isn't the frame's source).
fn arp_cache_probe() -> i64 {
    let attacker = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    let from = |eth_src: [u8; 6], oper: u16, sender_mac: [u8; 6], sender_ip: Ip, target_ip: Ip| {
        eth_frame(OUR_MAC, eth_src, 0x0806, &arp_packet(oper, sender_mac, sender_ip, [0; 6], target_ip))
    };
    let atk = |oper: u16, sender_ip: Ip, target_ip: Ip| from(attacker, oper, attacker, sender_ip, target_ip);
    let mut bits = 0i64;

    // 0: a confirmed neighbour, then an unsolicited reply naming its address.
    arp::forget_all();
    seed_arp();
    ethernet::handle_frame(&atk(2, PEER_IP, ipv4::GUEST_IP));
    if arp::resolve(PEER_IP) == Some(attacker) {
        bits |= 1;
    }
    // 1: an opcode that is neither request nor reply, from a valid on-link sender.
    arp::forget_all();
    ethernet::handle_frame(&atk(65535, [10, 0, 2, 200], ipv4::GUEST_IP));
    if arp::resolve([10, 0, 2, 200]).is_some() {
        bits |= 2;
    }
    // 2: a request claiming our own address.
    arp::forget_all();
    ethernet::handle_frame(&atk(1, ipv4::GUEST_IP, ipv4::GUEST_IP));
    if arp::resolve(ipv4::GUEST_IP).is_some() {
        bits |= 4;
    }
    // 5: an unsolicited reply from a host we know nothing about.
    arp::forget_all();
    ethernet::handle_frame(&atk(2, [10, 0, 2, 201], ipv4::GUEST_IP));
    if arp::resolve([10, 0, 2, 201]).is_some() {
        bits |= 32;
    }
    // 6: requests for us (which would be learned) from malformed senders.
    arp::forget_all();
    let bad: [(&str, Vec<u8>, Ip); 7] = [
        ("zero MAC", from(attacker, 1, [0; 6], [10, 0, 2, 210], ipv4::GUEST_IP), [10, 0, 2, 210]),
        ("broadcast MAC", from([0xFF; 6], 1, [0xFF; 6], [10, 0, 2, 211], ipv4::GUEST_IP), [10, 0, 2, 211]),
        ("multicast MAC", from([0x01, 0x00, 0x5E, 1, 2, 3], 1, [0x01, 0x00, 0x5E, 1, 2, 3], [10, 0, 2, 212], ipv4::GUEST_IP), [10, 0, 2, 212]),
        ("off-subnet sender", atk(1, [192, 0, 2, 9], ipv4::GUEST_IP), [192, 0, 2, 9]),
        ("broadcast sender", atk(1, [10, 0, 2, 255], ipv4::GUEST_IP), [10, 0, 2, 255]),
        ("zero sender", atk(1, [0, 0, 0, 0], ipv4::GUEST_IP), [0, 0, 0, 0]),
        ("MAC that isn't the frame's source", from([0x02, 1, 2, 3, 4, 5], 1, attacker, [10, 0, 2, 213], ipv4::GUEST_IP), [10, 0, 2, 213]),
    ];
    for (what, frame, ip) in bad.iter() {
        ethernet::handle_frame(frame);
        if arp::resolve(*ip).is_some() {
            serial_println!("net-fuzz: ARP learned a sender with a {}", what);
            bits |= 64;
        }
    }
    // 3/4: a gateway and a neighbour we asked for, then 80 requests for us from distinct valid hosts.
    arp::forget_all();
    seed_arp();
    for i in 0..80u8 {
        ethernet::handle_frame(&atk(1, [10, 0, 2, 100 + i], ipv4::GUEST_IP));
    }
    if arp::resolve(ipv4::GATEWAY_IP).is_none() {
        bits |= 8;
    }
    if arp::resolve(PEER_IP).is_none() {
        bits |= 16;
    }
    arp::forget_all();
    seed_arp();
    bits
}

/// Single packets for behaviours worth knowing about; the child reports whether each reached the
/// UDP socket on `UDP_PORTS[0]`. 0 is the control: a clean datagram.
fn probe(id: u64) -> i64 {
    seed_arp();
    // 11-14 are not about the UDP socket: whether the stack reacted at all (1) or not (0).
    // 11/12: a TCP SYN to the listener, from a fresh port, with a good/a wrong checksum: does a
    // connection exist for it afterwards? 13/14: an ICMP echo request from a resolved neighbour,
    // good/wrong checksum: was a reply transmitted?
    if (11..=14).contains(&id) {
        let sum = if id % 2 == 0 { Sum::Wrong } else { Sum::Valid };
        let ip = if id <= 12 {
            let port = 41000 + id as u16;
            let syn = tcp_segment(PEER_IP, ipv4::GUEST_IP, port, LISTEN_PORT, 1000, 0, FLAG_SYN, 8192, &[], &[], sum);
            ip_packet(PEER_IP, ipv4::GUEST_IP, 6, &syn, &IpOpts::default())
        } else {
            let echo = icmp_message(8, 0, [0, 9, 0, id as u8], b"probe", sum);
            ip_packet(PEER_IP, ipv4::GUEST_IP, 1, &echo, &IpOpts::default())
        };
        let sent = TX_FRAMES.load(Ordering::Relaxed);
        deliver(eth_frame(OUR_MAC, PEER_MAC, 0x0800, &ip));
        let reacted = if id <= 12 {
            tcp::debug_connection_for(LISTEN_PORT, PEER_IP, 41000 + id as u16).is_some()
        } else {
            TX_FRAMES.load(Ordering::Relaxed) > sent
        };
        return reacted as i64;
    }
    let (src, dst) = (PEER_IP, ipv4::GUEST_IP);
    let mut opts = IpOpts::default();
    let mut udp_sum = Sum::Valid;
    let mut src_addr = src;
    match id {
        0 => {}
        1 => opts.sum = Sum::Wrong, // a wrong IP header checksum
        2 => opts.flags_frag = 100, // a fragment that isn't the first (offset 800 bytes)
        3 => udp_sum = Sum::Wrong,  // a wrong UDP checksum
        4 => src_addr = [255, 255, 255, 255], // a broadcast source address
        5 => src_addr = [224, 0, 0, 5],       // a multicast source
        6 => src_addr = [0, 0, 0, 0],         // source 0.0.0.0
        7 => src_addr = ipv4::GUEST_IP,       // our own address as the source (the "land" shape)
        8 => src_addr = [240, 1, 2, 3],       // a reserved (class E) source
        9 => opts.flags_frag = 0x2000,        // the first fragment: more fragments follow
        10 => opts.flags_frag = 0x4000,       // don't-fragment set: what real traffic sends
        _ => return -1,
    }
    let l4 = udp_segment(src_addr, dst, 40000, UDP_PORTS[0], b"probe", udp_sum);
    let ip = ip_packet(src_addr, dst, 17, &l4, &opts);
    deliver(eth_frame(OUR_MAC, PEER_MAC, 0x0800, &ip));
    0
}

/// An echo request from a same-subnet address nobody answers ARP for, handled outside `softnet` as
/// a packet read inside a socket call is: how long does the reply take? (Milliseconds.)
fn arp_stall() -> i64 {
    seed_arp();
    let src = [10, 0, 2, 99];
    let l4 = icmp_message(8, 0, [0, 1, 0, 1], b"stall", Sum::Valid);
    let ip = ip_packet(src, ipv4::GUEST_IP, 1, &l4, &IpOpts::default());
    let started = tsc::now();
    deliver(eth_frame(OUR_MAC, PEER_MAC, 0x0800, &ip));
    ((tsc::now() - started) / tsc::ms_to_cycles(1).max(1)) as i64
}

/// Opens a fresh connection, has the synthetic peer send it one RST with sequence number
/// `peer_next + delta`, and says whether the connection is still there (1) or not (0). A blind
/// attacker knows the addresses and ports and has to guess the sequence number: only the exact
/// next one may reset a connection (RFC 5961 section 3.2).
fn rst_probe(delta: u32, with_ack: bool) -> i64 {
    seed_arp();
    let saved = *CONN.lock();
    if establish() != 0 {
        return -1;
    }
    let conn = CONN.lock().unwrap();
    let seq = conn.peer_next.wrapping_add(delta);
    let flags = if with_ack { FLAG_RST | FLAG_ACK } else { FLAG_RST };
    let rst = tcp_segment(PEER_IP, ipv4::GUEST_IP, conn.peer_port, LISTEN_PORT, seq, 0, flags, 0, &[], &[], Sum::Valid);
    let ip = ip_packet(PEER_IP, ipv4::GUEST_IP, 6, &rst, &IpOpts::default());
    deliver(eth_frame(OUR_MAC, PEER_MAC, 0x0800, &ip));
    let alive = tcp::debug_connection_for(LISTEN_PORT, PEER_IP, conn.peer_port).is_some();
    *CONN.lock() = saved;
    alive as i64
}

/// A TCP segment from the peer to a port nothing listens on and no connection uses, and what the
/// stack answers: (1) if it is the reset RFC 793 asks for, else 0. `kind` 0: a segment with an ACK
/// (acknowledging 0xABCD), which wants a bare RST with that sequence number; 1: one without, 5 bytes
/// of data from sequence 777, which wants RST|ACK, sequence 0, acknowledging 782.
fn stray_probe(kind: u64) -> i64 {
    seed_arp();
    let (seq, ack, flags, data): (u32, u32, u8, &[u8]) = if kind == 0 {
        (777, 0xABCD, FLAG_ACK, &[])
    } else {
        (777, 0, FLAG_PSH, b"hello")
    };
    let seg = tcp_segment(PEER_IP, ipv4::GUEST_IP, 42000, 7999, seq, ack, flags, 8192, &[], data, Sum::Valid);
    let ip = ip_packet(PEER_IP, ipv4::GUEST_IP, 6, &seg, &IpOpts::default());
    LAST_TX.lock().clear();
    deliver(eth_frame(OUR_MAC, PEER_MAC, 0x0800, &ip));
    let tx = LAST_TX.lock();
    // Ethernet (14) + IPv4 without options (20), then the TCP header.
    if tx.len() < 14 + 20 + 20 || tx[14 + 9] != 6 {
        return 0;
    }
    let t = &tx[34..];
    let (rseq, rack, rflags) = (u32::from_be_bytes([t[4], t[5], t[6], t[7]]), u32::from_be_bytes([t[8], t[9], t[10], t[11]]), t[13]);
    let ok = if kind == 0 {
        rflags == FLAG_RST && rseq == 0xABCD
    } else {
        rflags == FLAG_RST | FLAG_ACK && rseq == 0 && rack == 782
    };
    ok as i64
}

/// What an established connection does with segments that are odd but could be real, each on a
/// fresh connection: it must answer with an ACK carrying what it expects next (RFC 793, RFC 5961
/// section 4), and the connection must stay. `kind` 0: a repeated FIN (one it already took); 1: a
/// SYN on the same four-tuple; 2: an ACK for data we have not sent. Returns 1 if the answer was
/// that ACK and the connection is still there.
fn sync_probe(kind: u64) -> i64 {
    seed_arp();
    let saved = *CONN.lock();
    if establish() != 0 {
        return -1;
    }
    let c = CONN.lock().unwrap();
    let send = |seq: u32, ack: u32, flags: u8| {
        let seg = tcp_segment(PEER_IP, ipv4::GUEST_IP, c.peer_port, LISTEN_PORT, seq, ack, flags, 8192, &[], &[], Sum::Valid);
        let ip = ip_packet(PEER_IP, ipv4::GUEST_IP, 6, &seg, &IpOpts::default());
        deliver(eth_frame(OUR_MAC, PEER_MAC, 0x0800, &ip));
    };
    let our_seq = tcp::debug_send_next(c.fd).unwrap_or(0);
    // The peer's first FIN, answered normally; then the situation under test.
    let expect = match kind {
        0 => {
            send(c.peer_next, our_seq, FLAG_FIN | FLAG_ACK);
            c.peer_next.wrapping_add(1)
        }
        1 => c.peer_next,
        _ => c.peer_next,
    };
    LAST_TX.lock().clear();
    match kind {
        0 => send(c.peer_next, our_seq, FLAG_FIN | FLAG_ACK),
        1 => send(c.peer_next.wrapping_add(1000), 0, FLAG_SYN),
        _ => send(c.peer_next, our_seq.wrapping_add(5000), FLAG_ACK),
    }
    let alive = tcp::debug_connection_for(LISTEN_PORT, PEER_IP, c.peer_port).is_some();
    let tx = LAST_TX.lock();
    let acked = tx.len() >= 14 + 20 + 20 && tx[14 + 9] == 6 && {
        let t = &tx[34..];
        t[13] & FLAG_ACK != 0 && t[13] & FLAG_RST == 0 && u32::from_be_bytes([t[8], t[9], t[10], t[11]]) == expect
    };
    *CONN.lock() = saved;
    (alive && acked) as i64
}

/// The connection `timer_probe`'s setup made, for its later checks.
static TIMED: Mutex<Option<Conn>> = Mutex::new(None);

/// The TCP timers, in steps the child drives, since time passes only between its system calls.
/// 0: shorten the timers and finish a handshake nobody will accept. 1: finish one the child will
/// accept. 2: is the connection of 0 or 1 still there? 3: what has been sent to it since the last
/// forgetting (bit 0 a reset, bit 1 a keepalive probe). 4: the peer sends a keepalive probe of its
/// own: 1 if it is answered. 5: forget what was sent.
fn timer_probe(kind: u64) -> i64 {
    seed_arp();
    match kind {
        0 | 1 => {
            tcp::debug_set_timers(50, 100, 20);
            let saved = *CONN.lock();
            if establish() != 0 {
                return -1;
            }
            let made = CONN.lock().unwrap();
            *TIMED.lock() = Some(made);
            *CONN.lock() = saved;
            WATCH_PORT.store(made.peer_port as u64, Ordering::Relaxed);
            WATCH_SEQ.store(tcp::debug_send_next(made.fd).unwrap_or(0) as u64, Ordering::Relaxed);
            WATCH_SEEN.store(0, Ordering::Relaxed);
            0
        }
        2 => {
            let c = TIMED.lock().unwrap();
            tcp::debug_connection_for(LISTEN_PORT, PEER_IP, c.peer_port).is_some() as i64
        }
        3 => WATCH_SEEN.load(Ordering::Relaxed) as i64,
        4 => {
            let c = TIMED.lock().unwrap();
            let our_seq = tcp::debug_send_next(c.fd).unwrap_or(0);
            let seg = tcp_segment(PEER_IP, ipv4::GUEST_IP, c.peer_port, LISTEN_PORT, c.peer_next.wrapping_sub(1), our_seq, FLAG_ACK, 8192, &[], &[], Sum::Valid);
            let ip = ip_packet(PEER_IP, ipv4::GUEST_IP, 6, &seg, &IpOpts::default());
            LAST_TX.lock().clear();
            deliver(eth_frame(OUR_MAC, PEER_MAC, 0x0800, &ip));
            let tx = LAST_TX.lock();
            (tx.len() >= 14 + 20 + 20 && tx[14 + 9] == 6 && tx[34 + 13] == FLAG_ACK) as i64
        }
        _ => {
            WATCH_SEEN.store(0, Ordering::Relaxed);
            0
        }
    }
}

/// `n` SYNs to the listener from as many distinct sources: a SYN flood. How many KiB the kernel
/// heap grew by (the stack should bound what a half-open connection can cost it).
fn syn_flood(n: u64) -> i64 {
    seed_arp();
    let before = oxidebsd::memory::allocator::heap_used();
    for i in 0..n {
        // Off-subnet sources, answered through the gateway's (known) MAC.
        let src = [100, 64, (i >> 8) as u8, i as u8 | 1];
        let port = 1024 + (i % 60000) as u16;
        let syn = tcp_segment(src, ipv4::GUEST_IP, port, LISTEN_PORT, i as u32, 0, FLAG_SYN, 8192, &[], &[], Sum::Valid);
        let ip = ip_packet(src, ipv4::GUEST_IP, 6, &syn, &IpOpts::default());
        deliver(eth_frame(OUR_MAC, GATEWAY_MAC, 0x0800, &ip));
    }
    let after = oxidebsd::memory::allocator::heap_used();
    (after.saturating_sub(before) / 1024) as i64
}

extern "C" fn net_fuzz_handler(step: u64, a1: u64, a2: u64, _a3: u64) -> i64 {
    match step {
        STEP_INIT => {
            seed_arp();
            0
        }
        STEP_ESTABLISH => establish(),
        STEP_FUZZ => fuzz(a1, a2),
        STEP_STATS => oxidebsd::memory::frame_counts().1 as i64,
        STEP_PROBE => probe(a1),
        STEP_ARP_STALL => arp_stall(),
        STEP_ARP_CACHE => arp_cache_probe(),
        STEP_HEAP => (oxidebsd::memory::allocator::heap_used() / 1024) as i64,
        STEP_SYN_FLOOD => syn_flood(a1),
        STEP_TICKS => oxidebsd::cpu::interrupts::ticks() as i64,
        STEP_RST => rst_probe(a1 as u32, a2 != 0),
        STEP_STRAY => stray_probe(a1),
        STEP_SYNC => sync_probe(a1),
        STEP_TIMERS => timer_probe(a1),
        STEP_POLL => {
            oxidebsd::net::poll();
            0
        }
        _ => -1,
    }
}

extern "C" fn test_exit_handler(code: u64, _a1: u64, _a2: u64, _a3: u64) -> i64 {
    serial_println!(
        "net_fuzz_syscall_smoke: child reported {} ({} frames transmitted by the stack, {} invalid)",
        if code == 0 { "PASS" } else { "FAIL" },
        TX_FRAMES.load(Ordering::Relaxed),
        TX_BAD.load(Ordering::Relaxed)
    );
    exit_qemu(if code == 0 { QemuExitCode::Success } else { QemuExitCode::Failed });
    oxidebsd::hlt_loop();
}

fn main(boot_info: &'static BootInfo) -> ! {
    oxidebsd::init(boot_info);
    *NIC.lock() = Some(Box::new(FuzzNic));

    const NATIVE_ABI_MOD: &[u8] = include_bytes!(env!("NATIVE_ABI_MOD_PATH"));
    const NATIVE_ABI_PANIC_SYMBOL: &str = env!("NATIVE_ABI_MOD_PANIC_SYMBOL");
    oxidebsd::module::load("native_abi", NATIVE_ABI_MOD, NATIVE_ABI_PANIC_SYMBOL, false)
        .unwrap_or_else(|e| panic!("failed to load the native_abi module: {e:?}"));
    const VFS_MOD: &[u8] = include_bytes!(env!("VFS_MOD_PATH"));
    const VFS_PANIC_SYMBOL: &str = env!("VFS_MOD_PANIC_SYMBOL");
    oxidebsd::module::load("vfs", VFS_MOD, VFS_PANIC_SYMBOL, false)
        .unwrap_or_else(|e| panic!("failed to load the vfs module: {e:?}"));
    const VFORK_MOD: &[u8] = include_bytes!(env!("VFORK_MOD_PATH"));
    const VFORK_PANIC_SYMBOL: &str = env!("VFORK_MOD_PANIC_SYMBOL");
    oxidebsd::module::load("vfork", VFORK_MOD, VFORK_PANIC_SYMBOL, false)
        .unwrap_or_else(|e| panic!("failed to load the vfork module: {e:?}"));
    const POSIX_COMPAT_MOD: &[u8] = include_bytes!(env!("POSIX_COMPAT_MOD_PATH"));
    const POSIX_COMPAT_PANIC_SYMBOL: &str = env!("POSIX_COMPAT_MOD_PANIC_SYMBOL");
    oxidebsd::module::load("posix_compat", POSIX_COMPAT_MOD, POSIX_COMPAT_PANIC_SYMBOL, false)
        .unwrap_or_else(|e| panic!("failed to load the posix_compat module: {e:?}"));
    const SOCKET_MOD: &[u8] = include_bytes!(env!("SOCKET_MOD_PATH"));
    const SOCKET_PANIC_SYMBOL: &str = env!("SOCKET_MOD_PANIC_SYMBOL");
    oxidebsd::module::load("socket", SOCKET_MOD, SOCKET_PANIC_SYMBOL, false)
        .unwrap_or_else(|e| panic!("failed to load the socket module: {e:?}"));

    oxidebsd::fs::fd::init();

    assert_eq!(oxidebsd_register_syscall(SYS_TEST_EXIT, test_exit_handler), 0, "SYS_TEST_EXIT registration failed");
    assert_eq!(oxidebsd_register_syscall(SYS_TEST_NET_FUZZ, net_fuzz_handler), 0, "SYS_TEST_NET_FUZZ registration failed");

    const NET_FUZZ_ELF: &[u8] = include_bytes!(env!("NET_FUZZ_SYSCALL_SMOKE_ELF_PATH"));
    serial_println!("net_fuzz_syscall_smoke: spawning net-fuzz-syscall-smoke as pid 1 ({} byte ELF)", NET_FUZZ_ELF.len());
    let pid1 = oxidebsd::process::spawn(NET_FUZZ_ELF, None).unwrap_or_else(|e| panic!("failed to spawn net-fuzz-syscall-smoke: {e:?}"));
    oxidebsd::process::scheduler::start(pid1)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    dump_last_frames();
    oxidebsd::test_panic_handler(info)
}

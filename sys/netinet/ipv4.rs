//! Minimal IPv4: parses inbound packets and dispatches by protocol number, builds and sends
//! outbound ones. No fragmentation, no options. Which interface a packet leaves by, its next hop
//! and its source address come from `net::ifnet::route`: `lo0` for 127.0.0.0/8 and the host's own
//! addresses, `rl0` for the rest, off-subnet destinations through the default gateway (SLIRP only
//! answers ARP for its own virtual addresses, so an off-link destination is never ARPed directly).

use alloc::vec::Vec;

use super::{arp, icmp, tcp, udp};
use crate::net::ethernet;
use crate::net::ifnet::{self, Interface};

pub type Ipv4Addr = [u8; 4];

/// SLIRP's default guest IP under QEMU's `-nic user` backend: `rl0`'s address in a test kernel
/// (`net::ifnet`). A real boot's comes from `rc.d/netif`.
pub const GUEST_IP: Ipv4Addr = ifnet::QEMU_ADDR;
/// SLIRP's default gateway -- also answers ICMP echo requests directed at itself, which is what
/// `tests/icmp_smoke.rs` uses to verify this stack against real (if virtualized) network
/// behavior without needing host-side raw-socket privileges.
pub const GATEWAY_IP: Ipv4Addr = ifnet::QEMU_GATEWAY;
/// SLIRP's built-in DNS relay (forwards to whatever resolver the host itself uses) -- what
/// `sys/modules/oxfs`'s seeded `/etc/resolv.conf` points musl's real DNS stub resolver
/// (`external/mit/musl/src/network/`) at. Real UDP, real IPv4, real ICMP-adjacent traffic -- no
/// DNS protocol logic lives in this kernel at all, matching how `open`/`execve`/`stat` are ported
/// (make musl's own libc code work over this ABI, don't reimplement it kernel-side).
pub const DNS_SERVER_IP: Ipv4Addr = ifnet::QEMU_DNS;

pub const PROTO_ICMP: u8 = 1;

const VERSION_IHL: u8 = 0x45; // version 4, IHL 5 (20-byte header, no options)
pub(crate) const DEFAULT_TTL: u8 = 64;
/// `pub(super)`, not private -- `icmp::handle_packet` needs it to strip the IP header back off the
/// full packet it's handed for raw-socket delivery (see `icmp.rs`'s own doc comment on why a raw
/// `SOCK_RAW`/`IPPROTO_ICMP` socket needs the IP header included, unlike UDP/TCP's payload-only
/// delivery).
pub(super) const HEADER_LEN: usize = 20;

/// The fragmentation word's "more fragments" flag and fragment offset (RFC 791).
const FLAG_MORE_FRAGMENTS: u16 = 0x2000;
const FRAGMENT_OFFSET_MASK: u16 = 0x1FFF;

/// Whether a TCP or UDP segment's checksum is right (RFC 793, RFC 768): the ones'-complement sum of
/// the pseudo-header (both addresses, the protocol, the segment's length) and the segment comes to
/// all ones. No allocation: this runs on every received segment.
pub(super) fn transport_checksum_valid(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, segment: &[u8]) -> bool {
    fn add(mut sum: u32, data: &[u8]) -> u32 {
        let (pairs, rest) = data.as_chunks::<2>();
        for chunk in pairs {
            sum += u16::from_be_bytes(*chunk) as u32;
        }
        if let [last] = rest {
            sum += (*last as u32) << 8;
        }
        sum
    }
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src);
    pseudo[4..8].copy_from_slice(&dst);
    pseudo[9] = protocol;
    pseudo[10..12].copy_from_slice(&(segment.len() as u16).to_be_bytes());
    // At most 65535 bytes of segment: the sum can't overflow a u32.
    let mut sum = add(add(0, &pseudo), segment);
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16 == 0xFFFF
}

/// Whether `src` can be the source of a packet that came in over Ethernet: not 0.0.0.0, a
/// broadcast, a multicast or reserved (class E) address, loopback's, or this host's own (anything
/// it sends itself goes by `lo0`, so one from the wire is spoofed). RFC 1122 §3.2.1.3, and what BSD
/// drops as a martian.
fn is_valid_remote_source(src: Ipv4Addr) -> bool {
    src != ifnet::ANY && src[0] < 224 && !ifnet::is_broadcast(src) && !ifnet::is_local(src)
}

/// Internet checksum (RFC 1071): ones'-complement sum of 16-bit words, carries folded back in,
/// then complemented. Shared by the IPv4 header itself and, with no pseudo-header (unlike UDP/
/// TCP), ICMP.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (pairs, remainder) = data.as_chunks::<2>();
    for chunk in pairs {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let [last] = remainder {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Parses one IPv4 packet that arrived on `from` and dispatches it by protocol. It must be for
/// this host: over loopback any of its addresses; over Ethernet `rl0`'s or a broadcast it
/// receives, and never from 127.0.0.0/8 (a "martian", which BSD drops too). While `rl0` has no
/// address it also takes UDP to the DHCP client port whatever its destination: a DHCP server may
/// unicast its offer to the address it's offering (RFC 2131 §4.1), which BPF hands FreeBSD's
/// client the same way.
pub fn handle_packet(payload: &[u8], from: Interface) {
    if payload.len() < HEADER_LEN || payload[0] != VERSION_IHL {
        return;
    }
    // A bad header checksum, or a fragment: this stack has no reassembly, so one taken for a whole
    // datagram would let a single spoofed packet inject data mid-datagram. Dropped, as RFC 1122
    // §3.2.1.2 requires of a bad checksum.
    if checksum(&payload[..HEADER_LEN]) != 0
        || u16::from_be_bytes([payload[6], payload[7]]) & (FLAG_MORE_FRAGMENTS | FRAGMENT_OFFSET_MASK) != 0
    {
        return;
    }
    let total_length = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    let protocol = payload[9];
    let src_ip: Ipv4Addr = payload[12..16].try_into().unwrap();
    let dst_ip: Ipv4Addr = payload[16..20].try_into().unwrap();

    let for_us = match from {
        Interface::Loopback => ifnet::is_local(dst_ip),
        Interface::Ethernet => {
            is_valid_remote_source(src_ip)
                && (ifnet::is_local(dst_ip)
                    || ifnet::is_broadcast(dst_ip)
                    || (!ifnet::ether_configured() && protocol == udp::PROTO_UDP && is_to_dhcp_client(payload)))
        }
    };
    if !for_us || total_length < HEADER_LEN || total_length > payload.len() {
        return;
    }
    let ip_payload = &payload[HEADER_LEN..total_length];
    // Only UDP takes broadcasts: no TCP to one, and no ICMP echo to one (FreeBSD's
    // `net.inet.icmp.bmcastecho=0`).
    if from == Interface::Ethernet && ifnet::is_broadcast(dst_ip) && protocol != udp::PROTO_UDP {
        return;
    }

    match protocol {
        // Unlike udp/tcp::handle_packet, icmp::handle_packet gets the *whole* packet (header
        // included), not just `ip_payload` -- a raw `SOCK_RAW`/`IPPROTO_ICMP` socket needs the
        // real IP header prepended to what it reads back (matching real Linux raw-socket
        // semantics, which `ping`'s own receive path directly relies on), not just the ICMP
        // portion the existing echo-request/reply logic operates on.
        PROTO_ICMP => icmp::handle_packet(&payload[..total_length], src_ip, dst_ip),
        udp::PROTO_UDP => udp::handle_packet(ip_payload, src_ip, dst_ip),
        tcp::PROTO_TCP => tcp::handle_packet(ip_payload, src_ip, dst_ip),
        _ => {}
    }
}

/// UDP destination port 68 (`bootpc`), on a header-only-20 packet.
fn is_to_dhcp_client(packet: &[u8]) -> bool {
    packet.len() >= HEADER_LEN + 4 && u16::from_be_bytes([packet[HEADER_LEN + 2], packet[HEADER_LEN + 3]]) == 68
}

/// Builds and sends one IPv4 packet from `src` (the sender's bound address, or the route's
/// source) to `dest_ip`, over the interface `net::ifnet::route` picks. Looped back through
/// `if_loop`'s queue, or out `rl0` after resolving the next hop's MAC via `arp`, sending a request
/// and giving it a bounded wait if it isn't already known -- callers run in a normal
/// (non-interrupt) context where a short busy-wait is acceptable. A known simplification: a real
/// stack would queue the packet and retry asynchronously instead of blocking the caller.
pub fn send_packet(src: Ipv4Addr, dest_ip: Ipv4Addr, protocol: u8, payload: &[u8]) -> Option<()> {
    send_packet_with(src, dest_ip, protocol, payload, HeaderOptions::default())
}

/// What a socket may ask of the IP header it sends (`IP_TTL`, `IP_TOS`, DF).
#[derive(Clone, Copy, Debug)]
pub struct HeaderOptions {
    pub ttl: u8,
    pub tos: u8,
    pub dont_fragment: bool,
}

impl Default for HeaderOptions {
    fn default() -> Self {
        HeaderOptions { ttl: DEFAULT_TTL, tos: 0, dont_fragment: false }
    }
}

/// `send_packet`, with the header's TTL, TOS and DF as `opts` says.
pub fn send_packet_with(src: Ipv4Addr, dest_ip: Ipv4Addr, protocol: u8, payload: &[u8], opts: HeaderOptions) -> Option<()> {
    let route = ifnet::route(dest_ip)?;

    let total_length = HEADER_LEN + payload.len();
    let mut packet = Vec::with_capacity(total_length);
    packet.push(VERSION_IHL);
    packet.push(opts.tos); // DSCP/ECN
    packet.extend_from_slice(&(total_length as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 0]); // identification
    packet.extend_from_slice(&[if opts.dont_fragment { 0x40 } else { 0 }, 0]); // flags/fragment offset
    packet.push(opts.ttl);
    packet.push(protocol);
    packet.extend_from_slice(&[0, 0]); // header checksum placeholder
    packet.extend_from_slice(&src);
    packet.extend_from_slice(&dest_ip);
    packet.extend_from_slice(payload);

    let sum = checksum(&packet[..HEADER_LEN]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());

    match route.interface {
        Interface::Loopback => crate::net::if_loop::output(packet),
        Interface::Ethernet => {
            // A broadcast goes to every station; nothing is resolved for it.
            let dest_mac = if ifnet::is_broadcast(route.next_hop) {
                ethernet::BROADCAST_MAC
            } else {
                resolve_with_retry(route.next_hop)?
            };
            ethernet::send_frame(dest_mac, ethernet::ETHERTYPE_IPV4, &packet)
        }
    }
}

fn resolve_with_retry(ip: Ipv4Addr) -> Option<[u8; 6]> {
    if let Some(mac) = arp::resolve(ip) {
        return Some(mac);
    }
    arp::send_request(ip);
    // Processing a received packet (`net::softnet`, or any `net::poll`, a socket call's too) nothing
    // waits: the packet is dropped, as a BSD stack drops what's queued on an unresolved entry; TCP
    // retransmits it, by then resolved. Only a packet a process itself sends waits below.
    if crate::net::in_rx() {
        return None;
    }
    // Bounded by `crate::tsc`, not `crate::cpu::interrupts::ticks()`/an arbitrary spin count -- see
    // rtl8139_smoke's own precedent for why a few seconds of budget is generous headroom, not a
    // tight timing assumption.
    //
    // `hint::spin_loop()`, not `hlt()`: this function is reachable from a real syscall
    // (`udp`/`icmp`'s `sendto` handlers), and `sys/syscall.rs`'s own SFMASK setup clears
    // `RFLAGS::INTERRUPT_FLAG` for a syscall's *entire* duration, not just its entry -- `hlt()`
    // only wakes on an unmasked interrupt or an NMI, so calling it here would freeze the CPU
    // permanently the instant a reply hadn't already arrived before this loop started. A plain
    // busy-spin still lets `poll()` keep draining the NIC's ring -- packet arrival there is a
    // hardware DMA-like effect, not gated on this core's interrupt-enable state -- so a real
    // reply is still found the moment it lands.
    //
    // The deadline itself must use `crate::tsc`, not `ticks()`: `ticks()` is driven entirely by
    // the timer IRQ, which can't fire while this syscall has interrupts masked -- a tick-based
    // deadline here would be frozen at whatever value it had when the syscall began and could
    // never actually elapse, turning "give up after N ticks" into "never gives up" for a
    // genuinely unreachable destination. Confirmed live by the identical bug in `net::
    // oxidebsd_sys_poll` (see `crate::tsc`'s own doc comment) -- fixed here for the same reason.
    let deadline = crate::cpu::tsc::now() + crate::cpu::tsc::ms_to_cycles(5000);
    while crate::cpu::tsc::now() < deadline {
        crate::net::poll();
        if let Some(mac) = arp::resolve(ip) {
            return Some(mac);
        }
        core::hint::spin_loop();
    }
    None
}

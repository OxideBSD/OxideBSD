//! ARP (RFC 826): answers requests for our own address, keeps a table of neighbours' MAC addresses,
//! and originates requests to resolve a target. Fixed-size tables, no heap -- this kernel's usual
//! "small array behind a `Mutex`" shape for subsystem state.
//!
//! Anyone on the wire can send an ARP packet, so what the table learns is limited (the fuzz test
//! `tests/net_fuzz_syscall_smoke.rs` measures each of these):
//!
//! - A packet is dropped unless it is well formed: Ethernet/IPv4 with the right address lengths, a
//!   request or a reply, from a unicast MAC that is also the frame's source, and from an on-link
//!   unicast IPv4 address that is not ours.
//! - An entry is *created* only by a reply to a request we sent (`PENDING`), which makes it
//!   *confirmed*, or by a request addressed to us (the way a host announces itself), which makes it
//!   *unconfirmed*. An unsolicited reply, or a request for someone else, creates nothing: only the
//!   merge rule of RFC 826 applies, refreshing an unconfirmed entry we already have.
//! - A confirmed entry is not changed by unsolicited packets, only by a solicited reply or by
//!   expiring (`TTL_TICKS`), so a spoofed packet can't redirect the neighbours we talk to.
//! - The default gateway's entry is never evicted. A full table evicts the least recently used
//!   *unconfirmed* entry; if every entry is confirmed, a new unsolicited one is refused.
//!
//! What this can't stop: a host on the wire that answers *our own* request before the real owner
//! does (the table has no way to tell), as with any ARP without switch-level protection.

use spin::Mutex;

use super::ipv4::Ipv4Addr;
use crate::net::ethernet::{self, BROADCAST_MAC, ETHERTYPE_ARP};
use crate::net::ifnet;

const HTYPE_ETHERNET: u16 = 1;
const PTYPE_IPV4: u16 = 0x0800;
const OPER_REQUEST: u16 = 1;
const OPER_REPLY: u16 = 2;
const PACKET_LEN: usize = 28;

const TABLE_SIZE: usize = 64;
/// Requests of ours waiting for their reply.
const PENDING_SIZE: usize = 8;
/// How long an entry lives without being refreshed (by a solicited reply, if confirmed): 5 minutes
/// at the 100 Hz tick. Re-resolving costs one request.
const TTL_TICKS: u64 = 5 * 60 * 100;
/// How long a reply to a request of ours is accepted: 5 seconds.
const PENDING_TICKS: u64 = 5 * 100;

#[derive(Clone, Copy)]
struct Entry {
    ip: Ipv4Addr,
    mac: [u8; 6],
    /// Learned from a reply to our own request (not from an unsolicited packet).
    confirmed: bool,
    /// Order of last use, for least-recently-used eviction.
    stamp: u64,
    expires: u64,
}

struct Table {
    entries: [Option<Entry>; TABLE_SIZE],
    pending: [Option<(Ipv4Addr, u64)>; PENDING_SIZE],
    clock: u64,
}

static TABLE: Mutex<Table> = Mutex::new(Table { entries: [None; TABLE_SIZE], pending: [None; PENDING_SIZE], clock: 0 });

fn now() -> u64 {
    crate::cpu::interrupts::ticks()
}

impl Table {
    fn find(&mut self, ip: Ipv4Addr) -> Option<&mut Entry> {
        let now = now();
        let slot = self.entries.iter_mut().find(|e| matches!(e, Some(e) if e.ip == ip))?;
        if slot.is_some_and(|e| e.expires <= now) {
            *slot = None;
            return None;
        }
        slot.as_mut()
    }

    /// Records `ip` -> `mac`. `confirmed` marks one learned from a reply to our own request. A
    /// refused one (the table is full of confirmed entries and this one isn't) returns false.
    /// `gateway` is the default gateway, read by the caller before taking this table's lock:
    /// `ifnet::set_ether` holds the interface lock when it calls `forget_all`, so this lock must
    /// never be held while asking `ifnet`.
    fn learn(&mut self, ip: Ipv4Addr, mac: [u8; 6], confirmed: bool, gateway: Option<Ipv4Addr>) -> bool {
        self.clock += 1;
        let (clock, expires) = (self.clock, now() + TTL_TICKS);
        if let Some(e) = self.find(ip) {
            e.mac = mac;
            e.expires = expires;
            e.stamp = clock;
            e.confirmed |= confirmed;
            return true;
        }
        let now = now();
        // A free slot, or an expired entry's.
        let free = self.entries.iter().position(|e| e.is_none_or(|e| e.expires <= now));
        let slot = free.or_else(|| self.victim(confirmed, gateway));
        let Some(slot) = slot else {
            return false;
        };
        self.entries[slot] = Some(Entry { ip, mac, confirmed, stamp: clock, expires });
        true
    }

    /// The entry to evict for a new one: the least recently used unconfirmed entry, or, for a new
    /// confirmed one only, the least recently used confirmed one; never the gateway's.
    fn victim(&self, confirmed: bool, gateway: Option<Ipv4Addr>) -> Option<usize> {
        let lru = |want_confirmed: bool| {
            self.entries
                .iter()
                .enumerate()
                .filter_map(|(i, e)| e.map(|e| (i, e)))
                .filter(|(_, e)| e.confirmed == want_confirmed && gateway != Some(e.ip))
                .min_by_key(|(_, e)| e.stamp)
                .map(|(i, _)| i)
        };
        lru(false).or_else(|| if confirmed { lru(true) } else { None })
    }

    /// Whether a reply from `ip` answers a request of ours still waiting; takes it off the list.
    fn take_pending(&mut self, ip: Ipv4Addr) -> bool {
        let now = now();
        for slot in self.pending.iter_mut() {
            if let Some((p, sent)) = *slot {
                if now.wrapping_sub(sent) > PENDING_TICKS {
                    *slot = None;
                } else if p == ip {
                    *slot = None;
                    return true;
                }
            }
        }
        false
    }

    fn add_pending(&mut self, ip: Ipv4Addr) {
        let now = now();
        if let Some(slot) = self.pending.iter_mut().find(|s| matches!(s, Some((p, _)) if *p == ip)) {
            *slot = Some((ip, now));
            return;
        }
        let free = self.pending.iter().position(|s| s.is_none_or(|(_, sent)| now.wrapping_sub(sent) > PENDING_TICKS));
        // Full of live requests: the oldest goes.
        let i = free.unwrap_or_else(|| (0..PENDING_SIZE).min_by_key(|&i| self.pending[i].map_or(0, |(_, sent)| sent)).unwrap_or(0));
        self.pending[i] = Some((ip, now));
    }
}

pub fn forget_all() {
    let mut t = TABLE.lock();
    t.entries = [None; TABLE_SIZE];
    t.pending = [None; PENDING_SIZE];
}

pub fn resolve(ip: Ipv4Addr) -> Option<[u8; 6]> {
    TABLE.lock().find(ip).map(|e| e.mac)
}

/// A MAC a neighbour can have: not zero, broadcast or multicast.
fn is_unicast_mac(mac: &[u8; 6]) -> bool {
    mac[0] & 1 == 0 && *mac != [0; 6]
}

/// An address a neighbour can have, on our subnet: not 0.0.0.0, a broadcast, a multicast or reserved
/// address, loopback's, or our own (a packet claiming it is a conflict, not a neighbour).
fn is_neighbour_ip(ip: Ipv4Addr) -> bool {
    let e = ifnet::ether();
    ip != ifnet::ANY
        && ip[0] < 224
        && !ifnet::is_loopback_net(ip)
        && !ifnet::is_broadcast(ip)
        && ip != e.addr
        && ifnet::in_prefix(ip, e.addr, e.prefix_len)
}

/// `eth_src` is the frame's own source address.
pub fn handle_packet(payload: &[u8], eth_src: [u8; 6]) {
    if payload.len() < PACKET_LEN {
        return;
    }
    let htype = u16::from_be_bytes([payload[0], payload[1]]);
    let ptype = u16::from_be_bytes([payload[2], payload[3]]);
    if htype != HTYPE_ETHERNET || ptype != PTYPE_IPV4 || payload[4] != 6 || payload[5] != 4 {
        return;
    }
    let oper = u16::from_be_bytes([payload[6], payload[7]]);
    let sender_mac: [u8; 6] = payload[8..14].try_into().unwrap();
    let sender_ip: Ipv4Addr = payload[14..18].try_into().unwrap();
    let target_ip: Ipv4Addr = payload[24..28].try_into().unwrap();

    // Not a request or a reply; not from a unicast MAC that is the frame's own source; not from a
    // neighbour's address; or we have no address to be a neighbour of.
    let ether = ifnet::ether();
    let (ours, gateway) = (ether.addr, ether.gateway);
    if (oper != OPER_REQUEST && oper != OPER_REPLY)
        || ours == ifnet::ANY
        || !is_unicast_mac(&sender_mac)
        || sender_mac != eth_src
        || !is_neighbour_ip(sender_ip)
    {
        return;
    }

    let for_us = oper == OPER_REQUEST && target_ip == ours;
    {
        let mut t = TABLE.lock();
        if oper == OPER_REPLY && t.take_pending(sender_ip) {
            // The answer to a request of ours.
            t.learn(sender_ip, sender_mac, true, gateway);
        } else if let Some(known) = t.find(sender_ip).map(|e| e.confirmed) {
            // RFC 826's merge rule: an entry we have is refreshed; a confirmed one only by its
            // own solicited reply, never by an unsolicited packet.
            if !known {
                t.learn(sender_ip, sender_mac, false, gateway);
            }
        } else if for_us {
            // A host announcing itself to us: it will want our reply, and we will want to answer it.
            t.learn(sender_ip, sender_mac, false, gateway);
        }
    }
    if for_us {
        send_reply(sender_mac, sender_ip);
    }
}

fn build_packet(oper: u16, our_mac: [u8; 6], target_mac: [u8; 6], target_ip: Ipv4Addr) -> [u8; PACKET_LEN] {
    let mut packet = [0u8; PACKET_LEN];
    packet[0..2].copy_from_slice(&HTYPE_ETHERNET.to_be_bytes());
    packet[2..4].copy_from_slice(&PTYPE_IPV4.to_be_bytes());
    packet[4] = 6; // HLEN
    packet[5] = 4; // PLEN
    packet[6..8].copy_from_slice(&oper.to_be_bytes());
    packet[8..14].copy_from_slice(&our_mac);
    packet[14..18].copy_from_slice(&ifnet::ether().addr);
    packet[18..24].copy_from_slice(&target_mac);
    packet[24..28].copy_from_slice(&target_ip);
    packet
}

fn send_reply(target_mac: [u8; 6], target_ip: Ipv4Addr) {
    let Some(our_mac) = ethernet::our_mac() else {
        return;
    };
    let packet = build_packet(OPER_REPLY, our_mac, target_mac, target_ip);
    ethernet::send_frame(target_mac, ETHERTYPE_ARP, &packet);
}

/// Broadcasts a request to resolve `target_ip`, and notes it so its reply is accepted. Fire-and-
/// forget -- callers poll `resolve` afterward.
pub fn send_request(target_ip: Ipv4Addr) {
    let Some(our_mac) = ethernet::our_mac() else {
        return;
    };
    TABLE.lock().add_pending(target_ip);
    let packet = build_packet(OPER_REQUEST, our_mac, [0u8; 6], target_ip);
    ethernet::send_frame(BROADCAST_MAC, ETHERTYPE_ARP, &packet);
}

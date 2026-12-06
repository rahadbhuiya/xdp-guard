//! xdp-guard-ebpf: High-Performance In-Kernel XDP Filter with Two-Tier Defense

#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    helpers::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{
        lpm_trie::{Key as LpmKey, LpmTrie},
        Array, HashMap, LruHashMap, PerCpuArray, RingBuf,
    },
    programs::XdpContext,
};
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr, Ipv6Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};
use xdp_guard_common::{
    drop_reasons, AdaptiveConfig, PacketStats, RateLimitState, RuleValue, SecurityEvent,
};

const PER_IP_CAPACITY: u64 = 1000; // Maximum burst tokens per IP
const PER_IP_REFILL_RATE_NS: u64 = 1_000_000; // 1 token every 1ms (1,000 pkts/sec limit)
const INITIAL_BURST_TOKENS: u64 = 64; // Initial burst allowance for TCP/TLS handshakes

const SUBNET_CAPACITY: u64 = 5000; // Maximum burst tokens per /24 prefix
const SUBNET_REFILL_RATE_NS: u64 = 200_000; // 1 token every 200us (5,000 pkts/sec per /24)

const ADMISSION_CAPACITY: u64 = 2000; // Burst budget for admitting new/unseen sources
const ADMISSION_REFILL_RATE_NS: u64 = 500_000; // 2,000 new source admissions / sec

const TCP_SYN_BURST_CAPACITY: u64 = 64; // Max burst of new TCP connection attempts per IP
const TCP_SYN_REFILL_RATE_NS: u64 = 10_000_000; // 1 token every 10ms (100 new connections/sec per IP)

const IPV6_SUBNET_CAPACITY: u64 = 5000;
const IPV6_SUBNET_REFILL_RATE_NS: u64 = 200_000;

const IPV6_PER_IP_CAPACITY: u64 = 1000;
const IPV6_PER_IP_REFILL_RATE_NS: u64 = 1_000_000;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMPV6: u8 = 58; // ICMPv6 (RFC 4443)

const ICMPV6_TYPE_ECHO_REQUEST: u8 = 128;

const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88A8;

#[map]
static ALLOWLIST_MAP: HashMap<u32, RuleValue> =
    HashMap::<u32, RuleValue>::with_max_entries(65536, 0);

#[map]
static BLOCKLIST_MAP: HashMap<u32, RuleValue> =
    HashMap::<u32, RuleValue>::with_max_entries(65536, 0);

#[map]
static SUBNET_RATE_LIMIT_MAP: LruHashMap<u32, RateLimitState> =
    LruHashMap::<u32, RateLimitState>::with_max_entries(32768, 0);

#[map]
static RATE_LIMIT_MAP: LruHashMap<u32, RateLimitState> =
    LruHashMap::<u32, RateLimitState>::with_max_entries(131072, 0);

#[map]
static ADMISSION_MAP: PerCpuArray<RateLimitState> =
    PerCpuArray::<RateLimitState>::with_max_entries(1, 0);

#[map]
static STATS_MAP: PerCpuArray<PacketStats> = PerCpuArray::<PacketStats>::with_max_entries(1, 0);

#[map]
static TCP_SYN_RATE_LIMIT_MAP: LruHashMap<u32, RateLimitState> =
    LruHashMap::<u32, RateLimitState>::with_max_entries(65536, 0);

#[map]
static IPV6_ALLOWLIST_MAP: HashMap<[u8; 16], RuleValue> =
    HashMap::<[u8; 16], RuleValue>::with_max_entries(16384, 0);

#[map]
static IPV6_BLOCKLIST_MAP: HashMap<[u8; 16], RuleValue> =
    HashMap::<[u8; 16], RuleValue>::with_max_entries(16384, 0);

#[map]
static IPV6_SUBNET_RATE_LIMIT_MAP: LruHashMap<[u8; 8], RateLimitState> =
    LruHashMap::<[u8; 8], RateLimitState>::with_max_entries(32768, 0);

#[map]
static IPV6_RATE_LIMIT_MAP: LruHashMap<[u8; 16], RateLimitState> =
    LruHashMap::<[u8; 16], RateLimitState>::with_max_entries(65536, 0);

#[map]
static EVENTS_RINGBUF: RingBuf = RingBuf::with_byte_size(262144, 0);

#[map]
static ADAPTIVE_CONFIG_MAP: Array<AdaptiveConfig> = Array::<AdaptiveConfig>::with_max_entries(1, 0);

/// BPF_F_NO_PREALLOC (1) is required by the Linux kernel for LPM Trie maps.
const BPF_F_NO_PREALLOC: u32 = 1;

#[map]
static CIDR_ALLOWLIST_V4: LpmTrie<u32, RuleValue> =
    LpmTrie::<u32, RuleValue>::with_max_entries(16384, BPF_F_NO_PREALLOC);

#[map]
static CIDR_BLOCKLIST_V4: LpmTrie<u32, RuleValue> =
    LpmTrie::<u32, RuleValue>::with_max_entries(16384, BPF_F_NO_PREALLOC);

#[map]
static CIDR_ALLOWLIST_V6: LpmTrie<[u8; 16], RuleValue> =
    LpmTrie::<[u8; 16], RuleValue>::with_max_entries(4096, BPF_F_NO_PREALLOC);

#[map]
static CIDR_BLOCKLIST_V6: LpmTrie<[u8; 16], RuleValue> =
    LpmTrie::<[u8; 16], RuleValue>::with_max_entries(4096, BPF_F_NO_PREALLOC);

#[inline(always)]
fn get_rate_limits() -> (u64, u64, u64, u64) {
    if let Some(cfg) = ADAPTIVE_CONFIG_MAP.get(0) {
        if cfg.enabled != 0 {
            return (
                cfg.per_ip_capacity,
                cfg.per_ip_refill_ns,
                cfg.subnet_capacity,
                cfg.subnet_refill_ns,
            );
        }
    }
    (
        PER_IP_CAPACITY,
        PER_IP_REFILL_RATE_NS,
        SUBNET_CAPACITY,
        SUBNET_REFILL_RATE_NS,
    )
}

#[inline(always)]
fn ipv4_to_event_bytes(src_ip: u32) -> [u8; 16] {
    let b = src_ip.to_be_bytes();
    [b[0], b[1], b[2], b[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

#[inline(always)]
fn emit_event(
    now: u64,
    src_ip_bytes: [u8; 16],
    src_port: u16,
    dst_port: u16,
    proto: u8,
    reason: u8,
    version: u8,
    len: u32,
) {
    if let Some(mut entry) = EVENTS_RINGBUF.reserve::<SecurityEvent>(0) {
        let ev = SecurityEvent {
            timestamp_ns: now,
            src_ip: src_ip_bytes,
            dst_port,
            src_port,
            protocol: proto,
            drop_reason: reason,
            ip_version: version,
            _pad: 0,
            packet_len: len,
            _reserved: 0,
        };
        entry.write(ev);
        entry.submit(0);
    }
}

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Option<*const T> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = core::mem::size_of::<T>();

    if start + offset + len > end {
        return None;
    }

    Some((start + offset) as *const T)
}

#[inline(always)]
fn try_consume_token(
    state: &mut RateLimitState,
    capacity: u64,
    refill_rate_ns: u64,
    now_ns: u64,
) -> bool {
    if state.last_update_ns == 0 {
        state.tokens = capacity;
        state.last_update_ns = now_ns;
    }

    let elapsed_ns = now_ns.saturating_sub(state.last_update_ns);
    let new_tokens = elapsed_ns / refill_rate_ns;

    if new_tokens > 0 {
        state.tokens = (state.tokens + new_tokens).min(capacity);
        state.last_update_ns += new_tokens * refill_rate_ns;
    }

    if state.tokens > 0 {
        state.tokens -= 1;
        true
    } else {
        false
    }
}

#[inline(always)]
fn record_metric(passed: bool, packet_bytes: u64) {
    if let Some(stats_ptr) = STATS_MAP.get_ptr_mut(0) {
        unsafe {
            if passed {
                (*stats_ptr).passed_packets += 1;
                (*stats_ptr).passed_bytes += packet_bytes;
            } else {
                (*stats_ptr).dropped_packets += 1;
                (*stats_ptr).dropped_bytes += packet_bytes;
            }
        }
    }
}

#[inline(always)]
fn record_insert_failure() {
    if let Some(stats_ptr) = STATS_MAP.get_ptr_mut(0) {
        unsafe {
            (*stats_ptr).map_insert_failures += 1;
        }
    }
}

#[inline(always)]
fn record_admission_drop() {
    if let Some(stats_ptr) = STATS_MAP.get_ptr_mut(0) {
        unsafe {
            (*stats_ptr).admission_drops += 1;
        }
    }
}

#[inline(always)]
fn record_subnet_drop() {
    if let Some(stats_ptr) = STATS_MAP.get_ptr_mut(0) {
        unsafe {
            (*stats_ptr).subnet_drops += 1;
        }
    }
}

#[inline(always)]
fn record_tcp_syn(dropped: bool) {
    if let Some(stats_ptr) = STATS_MAP.get_ptr_mut(0) {
        unsafe {
            (*stats_ptr).tcp_syn_packets += 1;
            if dropped {
                (*stats_ptr).tcp_syn_drops += 1;
            }
        }
    }
}

#[inline(always)]
fn record_udp_reflection_drop() {
    if let Some(stats_ptr) = STATS_MAP.get_ptr_mut(0) {
        unsafe {
            (*stats_ptr).udp_reflection_drops += 1;
        }
    }
}

#[inline(always)]
fn record_ipv6_subnet_drop() {
    if let Some(stats_ptr) = STATS_MAP.get_ptr_mut(0) {
        unsafe {
            (*stats_ptr).ipv6_subnet_drops += 1;
        }
    }
}

#[inline(always)]
fn record_ipv6_per_ip_drop() {
    if let Some(stats_ptr) = STATS_MAP.get_ptr_mut(0) {
        unsafe {
            (*stats_ptr).ipv6_per_ip_drops += 1;
        }
    }
}

#[inline(always)]
fn record_ipv6_blocklist_drop() {
    if let Some(stats_ptr) = STATS_MAP.get_ptr_mut(0) {
        unsafe {
            (*stats_ptr).ipv6_blocklist_drops += 1;
        }
    }
}

#[inline(always)]
fn record_icmpv6_flood_drop() {
    if let Some(stats_ptr) = STATS_MAP.get_ptr_mut(0) {
        unsafe {
            (*stats_ptr).icmpv6_flood_drops += 1;
        }
    }
}

#[xdp]
pub fn xdp_guard_filter(ctx: XdpContext) -> u32 {
    match try_xdp_guard(&ctx) {
        Ok(action) => action,
        Err(_) => xdp_action::XDP_PASS, // On any parsing failure, safely pass to OS stack
    }
}

fn try_xdp_guard(ctx: &XdpContext) -> Result<u32, ()> {
    let packet_len = (ctx.data_end() - ctx.data()) as u64;

    let eth_hdr_ptr = match ptr_at::<EthHdr>(ctx, 0) {
        Some(ptr) => ptr,
        None => return Ok(xdp_action::XDP_PASS),
    };

    let ether_type_raw = unsafe { core::ptr::addr_of!((*eth_hdr_ptr).ether_type).read_unaligned() };
    let mut ether_type_val = ether_type_raw as u16;
    let mut l3_offset = EthHdr::LEN;

    if ether_type_val == ETH_P_8021Q || ether_type_val == ETH_P_8021AD {
        let vlan_hdr_ptr = match ptr_at::<u16>(ctx, l3_offset + 2) {
            Some(ptr) => ptr,
            None => return Ok(xdp_action::XDP_PASS),
        };
        let inner_ethertype = unsafe { core::ptr::read_unaligned(vlan_hdr_ptr) };
        ether_type_val = u16::from_be(inner_ethertype);
        l3_offset += 4;
    }

    if ether_type_val == EtherType::Ipv6 as u16 {
        return handle_ipv6(ctx, l3_offset, packet_len);
    }
    if ether_type_val != EtherType::Ipv4 as u16 {
        return Ok(xdp_action::XDP_PASS);
    }

    let ip_hdr_ptr = match ptr_at::<Ipv4Hdr>(ctx, l3_offset) {
        Some(ptr) => ptr,
        None => return Ok(xdp_action::XDP_PASS),
    };

    let src_addr = unsafe { core::ptr::addr_of!((*ip_hdr_ptr).src_addr).read_unaligned() };
    let src_ip = u32::from_be(src_addr);

    let lpm_v4_key = LpmKey::new(32, src_addr);
    if unsafe {
        ALLOWLIST_MAP.get(&src_ip).is_some() || CIDR_ALLOWLIST_V4.get(&lpm_v4_key).is_some()
    } {
        record_metric(true, packet_len);
        return Ok(xdp_action::XDP_PASS);
    }

    let now_ns = unsafe { bpf_ktime_get_ns() };
    let ip_bytes = ipv4_to_event_bytes(src_ip);

    if unsafe {
        BLOCKLIST_MAP.get(&src_ip).is_some() || CIDR_BLOCKLIST_V4.get(&lpm_v4_key).is_some()
    } {
        emit_event(now_ns, ip_bytes, 0, 0, 0, drop_reasons::BLOCKLIST, 4, packet_len as u32);
        record_metric(false, packet_len);
        return Ok(xdp_action::XDP_DROP);
    }

    let (per_ip_cap, per_ip_refill, subnet_cap, subnet_refill) = get_rate_limits();

    let ip_proto = unsafe { core::ptr::addr_of!((*ip_hdr_ptr).proto).read_unaligned() };
    let ihl = unsafe { (*ip_hdr_ptr).ihl() } as usize;
    let l4_offset = l3_offset + (ihl * 4);
    let mut is_established_tcp_ack = false;

    if ip_proto == IpProto::Tcp {
        if let Some(tcp_ptr) = ptr_at::<TcpHdr>(ctx, l4_offset) {
            let syn = unsafe { (*tcp_ptr).syn() };
            let ack = unsafe { (*tcp_ptr).ack() };
            let fin = unsafe { (*tcp_ptr).fin() };
            let rst = unsafe { (*tcp_ptr).rst() };
            let src_port = u16::from_be(unsafe { core::ptr::addr_of!((*tcp_ptr).source).read_unaligned() });
            let dst_port = u16::from_be(unsafe { core::ptr::addr_of!((*tcp_ptr).dest).read_unaligned() });
            if syn == 0 && ack != 0 && fin == 0 && rst == 0 {
                is_established_tcp_ack = true;
            }
            if syn != 0 && ack == 0 {
                let syn_state = TCP_SYN_RATE_LIMIT_MAP.get_ptr_mut(&src_ip);
                let syn_allowed = match syn_state {
                    Some(ptr) => unsafe {
                        try_consume_token(
                            &mut *ptr,
                            TCP_SYN_BURST_CAPACITY,
                            TCP_SYN_REFILL_RATE_NS,
                            now_ns,
                        )
                    },
                    None => {
                        let initial = RateLimitState {
                            tokens: TCP_SYN_BURST_CAPACITY.saturating_sub(1),
                            last_update_ns: now_ns,
                        };
                        let _ = TCP_SYN_RATE_LIMIT_MAP.insert(&src_ip, &initial, 0);
                        true
                    }
                };
                if !syn_allowed {
                    emit_event(
                        now_ns,
                        ip_bytes,
                        src_port,
                        dst_port,
                        PROTO_TCP,
                        drop_reasons::TCP_SYN_FLOOD,
                        4,
                        packet_len as u32,
                    );
                    record_tcp_syn(true);
                    record_metric(false, packet_len);
                    return Ok(xdp_action::XDP_DROP);
                }
                record_tcp_syn(false);
            }
        }
    }

    if ip_proto == IpProto::Udp {
        if let Some(udp_ptr) = ptr_at::<UdpHdr>(ctx, l4_offset) {
            let src_port = u16::from_be(unsafe { core::ptr::addr_of!((*udp_ptr).source).read_unaligned() });
            let dst_port = u16::from_be(unsafe { core::ptr::addr_of!((*udp_ptr).dest).read_unaligned() });
            let is_amplified = (src_port == 53 && packet_len > 1232)
                || ((src_port == 123 || src_port == 1900 || src_port == 11211 || src_port == 389)
                    && packet_len > 512);
            if is_amplified {
                emit_event(
                    now_ns,
                    ip_bytes,
                    src_port,
                    dst_port,
                    PROTO_UDP,
                    drop_reasons::UDP_REFLECTION,
                    4,
                    packet_len as u32,
                );
                record_udp_reflection_drop();
                record_metric(false, packet_len);
                return Ok(xdp_action::XDP_DROP);
            }
        }
    }

    // Do not throttle established TCP ACK/data flow after handshake
    if is_established_tcp_ack {
        record_metric(true, packet_len);
        return Ok(xdp_action::XDP_PASS);
    }

    // Enforce /24 subnet bucket on every packet (not only on new-IP admission)
    let subnet_prefix = src_ip & 0xFFFF_FF00;
    let subnet_state = SUBNET_RATE_LIMIT_MAP.get_ptr_mut(&subnet_prefix);
    match subnet_state {
        Some(subnet_ptr) => {
            let allowed = unsafe {
                try_consume_token(&mut *subnet_ptr, subnet_cap, subnet_refill, now_ns)
            };
            if !allowed {
                emit_event(
                    now_ns,
                    ip_bytes,
                    0,
                    0,
                    0,
                    drop_reasons::SUBNET_RATE_LIMIT,
                    4,
                    packet_len as u32,
                );
                record_subnet_drop();
                record_metric(false, packet_len);
                return Ok(xdp_action::XDP_DROP);
            }
        }
        None => {
            let initial_subnet_state = RateLimitState {
                tokens: subnet_cap.saturating_sub(1),
                last_update_ns: now_ns,
            };
            let _ = SUBNET_RATE_LIMIT_MAP.insert(&subnet_prefix, &initial_subnet_state, 0);
        }
    }

    let state = RATE_LIMIT_MAP.get_ptr_mut(&src_ip);
    if let Some(state_ptr) = state {
        let allowed = unsafe {
            try_consume_token(&mut *state_ptr, per_ip_cap, per_ip_refill, now_ns)
        };
        if allowed {
            record_metric(true, packet_len);
            return Ok(xdp_action::XDP_PASS);
        } else {
            emit_event(
                now_ns,
                ip_bytes,
                0,
                0,
                0,
                drop_reasons::PER_IP_RATE_LIMIT,
                4,
                packet_len as u32,
            );
            record_metric(false, packet_len);
            return Ok(xdp_action::XDP_DROP);
        }
    }

    let admission_ptr = match ADMISSION_MAP.get_ptr_mut(0) {
        Some(ptr) => ptr,
        None => {
            record_metric(false, packet_len);
            return Ok(xdp_action::XDP_DROP);
        }
    };

    let admitted = unsafe {
        try_consume_token(
            &mut *admission_ptr,
            ADMISSION_CAPACITY,
            ADMISSION_REFILL_RATE_NS,
            now_ns,
        )
    };

    if !admitted {
        emit_event(
            now_ns,
            ip_bytes,
            0,
            0,
            0,
            drop_reasons::ADMISSION_EXHAUSTION,
            4,
            packet_len as u32,
        );
        record_admission_drop();
        record_metric(false, packet_len);
        return Ok(xdp_action::XDP_DROP);
    }

    let initial_state = RateLimitState {
        tokens: INITIAL_BURST_TOKENS.saturating_sub(1),
        last_update_ns: now_ns,
    };

    if RATE_LIMIT_MAP.insert(&src_ip, &initial_state, 0).is_err() {
        record_insert_failure();
        record_metric(false, packet_len);
        Ok(xdp_action::XDP_DROP)
    } else {
        record_metric(true, packet_len);
        Ok(xdp_action::XDP_PASS)
    }
}

#[inline(always)]
fn handle_ipv6(ctx: &XdpContext, l3_offset: usize, packet_len: u64) -> Result<u32, ()> {
    if ptr_at::<Ipv6Hdr>(ctx, l3_offset).is_none() {
        return Ok(xdp_action::XDP_PASS);
    }

    let src_addr_ptr = match ptr_at::<[u8; 16]>(ctx, l3_offset + 8) {
        Some(ptr) => ptr,
        None => return Ok(xdp_action::XDP_PASS),
    };
    let src_addr: [u8; 16] = unsafe { core::ptr::read_unaligned(src_addr_ptr) };

    let next_hdr_ptr = match ptr_at::<u8>(ctx, l3_offset + 6) {
        Some(ptr) => ptr,
        None => return Ok(xdp_action::XDP_PASS),
    };
    let next_hdr: u8 = unsafe { core::ptr::read_unaligned(next_hdr_ptr) };

    let l4_offset = l3_offset + Ipv6Hdr::LEN;

    let lpm_v6_key = LpmKey::new(128, src_addr);
    if unsafe {
        IPV6_ALLOWLIST_MAP.get(&src_addr).is_some() || CIDR_ALLOWLIST_V6.get(&lpm_v6_key).is_some()
    } {
        record_metric(true, packet_len);
        return Ok(xdp_action::XDP_PASS);
    }

    let now_ns = unsafe { bpf_ktime_get_ns() };

    if unsafe {
        IPV6_BLOCKLIST_MAP.get(&src_addr).is_some() || CIDR_BLOCKLIST_V6.get(&lpm_v6_key).is_some()
    } {
        emit_event(now_ns, src_addr, 0, 0, 0, drop_reasons::BLOCKLIST, 6, packet_len as u32);
        record_ipv6_blocklist_drop();
        record_metric(false, packet_len);
        return Ok(xdp_action::XDP_DROP);
    }

    let (per_ip_cap, per_ip_refill, subnet_cap, subnet_refill) = get_rate_limits();
    let mut is_established_tcp_ack = false;

    if next_hdr == PROTO_TCP {
        if let Some(tcp_ptr) = ptr_at::<TcpHdr>(ctx, l4_offset) {
            let syn = unsafe { (*tcp_ptr).syn() };
            let ack = unsafe { (*tcp_ptr).ack() };
            let fin = unsafe { (*tcp_ptr).fin() };
            let rst = unsafe { (*tcp_ptr).rst() };
            let src_port = u16::from_be(unsafe { core::ptr::addr_of!((*tcp_ptr).source).read_unaligned() });
            let dst_port = u16::from_be(unsafe { core::ptr::addr_of!((*tcp_ptr).dest).read_unaligned() });
            if syn == 0 && ack != 0 && fin == 0 && rst == 0 {
                is_established_tcp_ack = true;
            }
            if syn != 0 && ack == 0 {
                let v6_syn_key = u32::from_be_bytes([src_addr[12], src_addr[13], src_addr[14], src_addr[15]]);
                let syn_state = TCP_SYN_RATE_LIMIT_MAP.get_ptr_mut(&v6_syn_key);
                let syn_allowed = match syn_state {
                    Some(ptr) => unsafe {
                        try_consume_token(
                            &mut *ptr,
                            TCP_SYN_BURST_CAPACITY,
                            TCP_SYN_REFILL_RATE_NS,
                            now_ns,
                        )
                    },
                    None => {
                        let initial = RateLimitState {
                            tokens: TCP_SYN_BURST_CAPACITY.saturating_sub(1),
                            last_update_ns: now_ns,
                        };
                        let _ = TCP_SYN_RATE_LIMIT_MAP.insert(&v6_syn_key, &initial, 0);
                        true
                    }
                };
                if !syn_allowed {
                    emit_event(
                        now_ns,
                        src_addr,
                        src_port,
                        dst_port,
                        PROTO_TCP,
                        drop_reasons::TCP_SYN_FLOOD,
                        6,
                        packet_len as u32,
                    );
                    record_tcp_syn(true);
                    record_metric(false, packet_len);
                    return Ok(xdp_action::XDP_DROP);
                }
                record_tcp_syn(false);
            }
        }
    }

    if next_hdr == PROTO_ICMPV6 {
        if let Some(icmp_type_ptr) = ptr_at::<u8>(ctx, l4_offset) {
            let icmp_type = unsafe { core::ptr::read_unaligned(icmp_type_ptr) };
            if icmp_type == ICMPV6_TYPE_ECHO_REQUEST {
                let state = IPV6_RATE_LIMIT_MAP.get_ptr_mut(&src_addr);
                if let Some(state_ptr) = state {
                    let allowed = unsafe {
                        try_consume_token(&mut *state_ptr, per_ip_cap, per_ip_refill, now_ns)
                    };
                    if !allowed {
                        emit_event(
                            now_ns,
                            src_addr,
                            0,
                            0,
                            PROTO_ICMPV6,
                            drop_reasons::IPV6_ICMPV6_FLOOD,
                            6,
                            packet_len as u32,
                        );
                        record_icmpv6_flood_drop();
                        record_metric(false, packet_len);
                        return Ok(xdp_action::XDP_DROP);
                    }
                } else {
                    let initial = RateLimitState {
                        tokens: per_ip_cap.saturating_sub(1),
                        last_update_ns: now_ns,
                    };
                    let _ = IPV6_RATE_LIMIT_MAP.insert(&src_addr, &initial, 0);
                }
                record_metric(true, packet_len);
                return Ok(xdp_action::XDP_PASS);
            }
        }
    }

    if next_hdr == PROTO_UDP {
        if let Some(udp_ptr) = ptr_at::<UdpHdr>(ctx, l4_offset) {
            let src_port = u16::from_be(unsafe { core::ptr::addr_of!((*udp_ptr).source).read_unaligned() });
            let dst_port = u16::from_be(unsafe { core::ptr::addr_of!((*udp_ptr).dest).read_unaligned() });
            let is_amplified = (src_port == 53 && packet_len > 1232)
                || ((src_port == 123 || src_port == 1900 || src_port == 11211 || src_port == 389)
                    && packet_len > 512);
            if is_amplified {
                emit_event(
                    now_ns,
                    src_addr,
                    src_port,
                    dst_port,
                    PROTO_UDP,
                    drop_reasons::UDP_REFLECTION,
                    6,
                    packet_len as u32,
                );
                record_udp_reflection_drop();
                record_metric(false, packet_len);
                return Ok(xdp_action::XDP_DROP);
            }
        }
    }

    if is_established_tcp_ack {
        record_metric(true, packet_len);
        return Ok(xdp_action::XDP_PASS);
    }

    let subnet64: [u8; 8] = [
        src_addr[0],
        src_addr[1],
        src_addr[2],
        src_addr[3],
        src_addr[4],
        src_addr[5],
        src_addr[6],
        src_addr[7],
    ];

    let subnet_state = IPV6_SUBNET_RATE_LIMIT_MAP.get_ptr_mut(&subnet64);
    match subnet_state {
        Some(subnet_ptr) => {
            let allowed = unsafe {
                try_consume_token(&mut *subnet_ptr, subnet_cap, subnet_refill, now_ns)
            };
            if !allowed {
                emit_event(
                    now_ns,
                    src_addr,
                    0,
                    0,
                    next_hdr,
                    drop_reasons::SUBNET_RATE_LIMIT,
                    6,
                    packet_len as u32,
                );
                record_ipv6_subnet_drop();
                record_metric(false, packet_len);
                return Ok(xdp_action::XDP_DROP);
            }
        }
        None => {
            let initial = RateLimitState {
                tokens: subnet_cap.saturating_sub(1),
                last_update_ns: now_ns,
            };
            let _ = IPV6_SUBNET_RATE_LIMIT_MAP.insert(&subnet64, &initial, 0);
        }
    }

    let per_ip_state = IPV6_RATE_LIMIT_MAP.get_ptr_mut(&src_addr);
    if let Some(state_ptr) = per_ip_state {
        let allowed = unsafe {
            try_consume_token(&mut *state_ptr, per_ip_cap, per_ip_refill, now_ns)
        };
        if allowed {
            record_metric(true, packet_len);
            return Ok(xdp_action::XDP_PASS);
        } else {
            emit_event(
                now_ns,
                src_addr,
                0,
                0,
                next_hdr,
                drop_reasons::PER_IP_RATE_LIMIT,
                6,
                packet_len as u32,
            );
            record_ipv6_per_ip_drop();
            record_metric(false, packet_len);
            return Ok(xdp_action::XDP_DROP);
        }
    }

    let initial = RateLimitState {
        tokens: INITIAL_BURST_TOKENS.saturating_sub(1),
        last_update_ns: now_ns,
    };
    if IPV6_RATE_LIMIT_MAP.insert(&src_addr, &initial, 0).is_err() {
        record_insert_failure();
        record_metric(false, packet_len);
        return Ok(xdp_action::XDP_DROP);
    }
    record_metric(true, packet_len);
    Ok(xdp_action::XDP_PASS)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

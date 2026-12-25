//! xdp-guard-common: Shared types and data contracts between eBPF kernel space and Rust userspace.

#![no_std]

use bytemuck::{Pod, Zeroable};

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Pass = 0,
    Drop = 1,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Pod, Zeroable)]
pub struct RuleValue {
    pub action: u32,
    pub _pad: u32,
    pub created_at: u64,
    pub ttl_secs: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Pod, Zeroable)]
pub struct RateLimitState {
    pub tokens: u64,
    pub last_update_ns: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, Pod, Zeroable)]
pub struct PacketStats {
    pub passed_packets: u64,
    pub passed_bytes: u64,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
    pub map_insert_failures: u64,
    pub admission_drops: u64,
    pub subnet_drops: u64,
    pub tcp_syn_packets: u64,
    pub tcp_syn_drops: u64,
    pub udp_reflection_drops: u64,
    pub ipv6_subnet_drops: u64,
    pub ipv6_per_ip_drops: u64,
    pub ipv6_blocklist_drops: u64,
    pub icmpv6_flood_drops: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for RuleValue {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for RateLimitState {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for PacketStats {}

#[repr(C)]
#[derive(Debug, Clone, Copy, Pod, Zeroable, PartialEq, Eq)]
pub struct SecurityEvent {
    pub timestamp_ns: u64,
    pub src_ip: [u8; 16],
    pub dst_port: u16,
    pub src_port: u16,
    pub protocol: u8,
    pub drop_reason: u8,
    pub ip_version: u8,
    pub _pad: u8,
    pub packet_len: u32,
    pub _reserved: u32,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for SecurityEvent {}

pub mod drop_reasons {
    pub const BLOCKLIST: u8 = 1;
    pub const PER_IP_RATE_LIMIT: u8 = 2;
    pub const SUBNET_RATE_LIMIT: u8 = 3;
    pub const TCP_SYN_FLOOD: u8 = 4;
    pub const UDP_REFLECTION: u8 = 5;
    pub const ADMISSION_EXHAUSTION: u8 = 6;
    pub const IPV6_ICMPV6_FLOOD: u8 = 7;
    pub const IPV6_EXT_HDR_EVASION: u8 = 8;

    pub fn as_str(reason: u8) -> &'static str {
        match reason {
            BLOCKLIST => "BLOCKLIST",
            PER_IP_RATE_LIMIT => "PER_IP_RATE_LIMIT",
            SUBNET_RATE_LIMIT => "SUBNET_RATE_LIMIT",
            TCP_SYN_FLOOD => "TCP_SYN_FLOOD",
            UDP_REFLECTION => "UDP_REFLECTION",
            ADMISSION_EXHAUSTION => "ADMISSION_EXHAUSTION",
            IPV6_ICMPV6_FLOOD => "IPV6_ICMPV6_FLOOD",
            IPV6_EXT_HDR_EVASION => "IPV6_EXT_HDR_EVASION",
            _ => "UNKNOWN",
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Pod, Zeroable, PartialEq, Eq)]
pub struct AdaptiveConfig {
    pub per_ip_capacity: u64,
    pub per_ip_refill_ns: u64,
    pub subnet_capacity: u64,
    pub subnet_refill_ns: u64,
    pub baseline_pps: u64,
    pub multiplier_x1000: u32,
    pub enabled: u32,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for AdaptiveConfig {}

impl Default for AdaptiveConfig {
    fn default() -> Self {
        Self {
            per_ip_capacity: 1000,
            per_ip_refill_ns: 1_000_000, // 1,000 pps
            subnet_capacity: 5000,
            subnet_refill_ns: 200_000, // 5,000 pps
            baseline_pps: 500,
            multiplier_x1000: 3000, // 3.0x
            enabled: 0,
        }
    }
}

impl AdaptiveConfig {
    /// Tighten per-IP limits inversely as host traffic surges above `baseline_host_pps`.
    /// Normal traffic (<= baseline * multiplier) keeps `max_pps`; flood surges scale down toward `min_pps`.
    pub fn compute_tightened(
        current_host_pps: u64,
        baseline_host_pps: u64,
        multiplier: f32,
        min_pps: u64,
        max_pps: u64,
    ) -> Self {
        let safe_min = min_pps.max(1);
        let safe_max = max_pps.max(safe_min);
        let base = baseline_host_pps.max(1) as f64;
        let trigger = base * (multiplier.max(1.0) as f64);

        let target_pps = if (current_host_pps as f64) <= trigger {
            safe_max
        } else {
            let pressure = (current_host_pps as f64) / trigger;
            ((((safe_max as f64) / pressure) + 0.5) as u64).clamp(safe_min, safe_max)
        };

        let clamped_pps = target_pps.clamp(safe_min, safe_max).max(1);
        let refill_ns = (1_000_000_000 / clamped_pps).max(1);
        let capacity = (clamped_pps / 2).max(10);

        Self {
            per_ip_capacity: capacity,
            per_ip_refill_ns: refill_ns,
            subnet_capacity: capacity * 5,
            subnet_refill_ns: (refill_ns / 5).max(1),
            baseline_pps: baseline_host_pps,
            multiplier_x1000: (multiplier * 1000.0) as u32,
            enabled: 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_security_event_memory_layout() {
        assert_eq!(core::mem::size_of::<SecurityEvent>(), 40);
        assert_eq!(core::mem::align_of::<SecurityEvent>(), 8);

        let event = SecurityEvent {
            timestamp_ns: 123456789,
            src_ip: [192, 168, 1, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            dst_port: 80,
            src_port: 44123,
            protocol: 6,
            drop_reason: drop_reasons::TCP_SYN_FLOOD,
            ip_version: 4,
            _pad: 0,
            packet_len: 64,
            _reserved: 0,
        };

        let bytes = bytemuck::bytes_of(&event);
        assert_eq!(bytes.len(), 40);
        let decoded: &SecurityEvent = bytemuck::from_bytes(bytes);
        assert_eq!(decoded.timestamp_ns, 123456789);
        assert_eq!(decoded.dst_port, 80);
        assert_eq!(decoded.drop_reason, drop_reasons::TCP_SYN_FLOOD);
        assert_eq!(drop_reasons::as_str(decoded.drop_reason), "TCP_SYN_FLOOD");
    }

    #[test]
    fn test_adaptive_config_compute_tuned() {
        assert_eq!(core::mem::size_of::<AdaptiveConfig>(), 48);
        assert_eq!(core::mem::align_of::<AdaptiveConfig>(), 8);

        let cfg = AdaptiveConfig::compute_tightened(1000, 1000, 3.0, 500, 50000);
        assert_eq!(cfg.enabled, 1);
        assert_eq!(cfg.baseline_pps, 1000);
        assert_eq!(cfg.multiplier_x1000, 3000);
        assert_eq!(cfg.per_ip_refill_ns, 1_000_000_000 / 50000);
        assert_eq!(cfg.per_ip_capacity, 25000);

        let cfg_surge = AdaptiveConfig::compute_tightened(6000, 1000, 3.0, 500, 50000);
        assert_eq!(cfg_surge.per_ip_refill_ns, 1_000_000_000 / 25000);
        assert_eq!(cfg_surge.per_ip_capacity, 12500);

        let cfg_floor = AdaptiveConfig::compute_tightened(10_000_000, 1000, 2.0, 1000, 50000);
        assert_eq!(cfg_floor.per_ip_refill_ns, 1_000_000); // 1000 pps floor
        assert_eq!(cfg_floor.per_ip_capacity, 500);
    }

    #[test]
    fn fuzz_security_event_arbitrary_bytes() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut buf = [0u8; 40];
        for _ in 0..100_000 {
            for chunk in buf.chunks_exact_mut(8) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                chunk.copy_from_slice(&seed.to_le_bytes());
            }
            let ev: &SecurityEvent = bytemuck::from_bytes(&buf);
            let reason = drop_reasons::as_str(ev.drop_reason);
            assert!(!reason.is_empty());
        }
    }

    #[test]
    fn stress_adaptive_config_extreme_inputs() {
        let mut seed: u64 = 0x1234_5678_9abc_def0;
        for _ in 0..100_000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let cur = seed;
            let base = (seed >> 16) ^ 0x5555;
            let mult = ((seed & 0xffff) as f32) / 100.0;
            let min_p = (seed >> 48) % 5000;
            let max_p = (seed >> 32) % 200_000;
            let cfg = AdaptiveConfig::compute_tightened(cur, base, mult, min_p, max_p);
            assert_eq!(cfg.enabled, 1);
            assert!(cfg.per_ip_refill_ns >= 1);
            assert!(cfg.subnet_refill_ns >= 1);
            assert!(cfg.per_ip_capacity >= 10);
            assert!(cfg.subnet_capacity >= cfg.per_ip_capacity);
        }
    }
}

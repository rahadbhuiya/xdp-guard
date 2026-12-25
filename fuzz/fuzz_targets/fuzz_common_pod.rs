#![no_main]

use libfuzzer_sys::fuzz_target;
use xdp_guard_common::{drop_reasons, AdaptiveConfig, SecurityEvent};

fuzz_target!(|data: &[u8]| {
    if data.len() >= core::mem::size_of::<SecurityEvent>() {
        if let Ok(ev) = bytemuck::try_from_bytes::<SecurityEvent>(&data[..40]) {
            let _ = drop_reasons::as_str(ev.drop_reason);
        }
    }
    if data.len() >= 24 {
        let cur = u64::from_le_bytes(data[0..8].try_into().unwrap());
        let base = u64::from_le_bytes(data[8..16].try_into().unwrap());
        let min_p = u32::from_le_bytes(data[16..20].try_into().unwrap()) as u64;
        let max_p = u32::from_le_bytes(data[20..24].try_into().unwrap()) as u64;
        let cfg = AdaptiveConfig::compute_tightened(cur, base, 3.0, min_p, max_p);
        assert!(cfg.per_ip_refill_ns >= 1);
        assert!(cfg.per_ip_capacity >= 10);
    }
});

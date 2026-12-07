//! Threat intelligence synchronization engine for xdp-guard.

use anyhow::{Context, Result};
use colored::*;
use log::{error, info, warn};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use xdp_guard_common::RuleValue;

#[cfg(target_os = "linux")]
use aya::maps::{
    lpm_trie::{Key as LpmKey, LpmTrie},
    HashMap, Map, MapData,
};

const MAX_FEED_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FeedEntry {
    V4Host(Ipv4Addr),
    V4Cidr(Ipv4Addr, u8),
    V6Host(Ipv6Addr),
    V6Cidr(Ipv6Addr, u8),
}

fn mask_v4(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        return Ipv4Addr::UNSPECIFIED;
    }
    let mask = u32::MAX << (32 - prefix);
    Ipv4Addr::from(u32::from(ip) & mask)
}

fn mask_v6(ip: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    if prefix == 0 {
        return Ipv6Addr::UNSPECIFIED;
    }
    let mask = u128::MAX << (128 - prefix);
    Ipv6Addr::from(u128::from(ip) & mask)
}

fn cidr_bounds_v4(net: Ipv4Addr, prefix: u8) -> (u32, u32) {
    let start = u32::from(mask_v4(net, prefix));
    let host_mask = if prefix == 0 {
        u32::MAX
    } else if prefix >= 32 {
        0
    } else {
        u32::MAX >> prefix
    };
    (start, start | host_mask)
}

fn cidr_bounds_v6(net: Ipv6Addr, prefix: u8) -> (u128, u128) {
    let start = u128::from(mask_v6(net, prefix));
    let host_mask = if prefix == 0 {
        u128::MAX
    } else if prefix >= 128 {
        0
    } else {
        u128::MAX >> prefix
    };
    (start, start | host_mask)
}

fn ranges_overlap_u32(a: (u32, u32), b: (u32, u32)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

fn ranges_overlap_u128(a: (u128, u128), b: (u128, u128)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

fn parse_proc_net_route_gateways(content: &str) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[1] == "00000000" {
            if let Ok(gw_raw) = u32::from_str_radix(cols[2], 16) {
                if gw_raw != 0 {
                    // /proc/net/route prints in_addr.s_addr in host-endian hex
                    ips.push(IpAddr::V4(Ipv4Addr::from(gw_raw.to_ne_bytes())));
                }
            }
        }
    }
    ips
}

fn read_protected_hosts() -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for path in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
        if let Ok(content) = std::fs::read_to_string(path) {
            for line in content.lines() {
                if let Some(rest) = line.trim().strip_prefix("nameserver") {
                    if let Some(tok) = rest.split_whitespace().next() {
                        if let Ok(ip) = IpAddr::from_str(tok) {
                            ips.push(ip);
                        }
                    }
                }
            }
        }
    }
    if let Ok(route) = std::fs::read_to_string("/proc/net/route") {
        ips.extend(parse_proc_net_route_gateways(&route));
    }
    ips
}

fn cidr_overlaps_protected_v4(net: Ipv4Addr, prefix: u8, protected_hosts: &[IpAddr]) -> bool {
    const PROTECTED_V4: &[(Ipv4Addr, u8)] = &[
        (Ipv4Addr::new(0, 0, 0, 0), 8),       // "this" network
        (Ipv4Addr::new(10, 0, 0, 0), 8),      // RFC1918
        (Ipv4Addr::new(100, 64, 0, 0), 10),   // CGNAT RFC6598
        (Ipv4Addr::new(127, 0, 0, 0), 8),     // loopback
        (Ipv4Addr::new(169, 254, 0, 0), 16),  // link-local
        (Ipv4Addr::new(172, 16, 0, 0), 12),   // RFC1918
        (Ipv4Addr::new(192, 0, 0, 0), 24),    // IETF protocol assignments
        (Ipv4Addr::new(192, 168, 0, 0), 16),  // RFC1918
        (Ipv4Addr::new(224, 0, 0, 0), 3),     // multicast + reserved (224.0.0.0 - 255.255.255.255)
    ];
    let candidate = cidr_bounds_v4(net, prefix);
    if PROTECTED_V4
        .iter()
        .any(|&(p_ip, p_len)| ranges_overlap_u32(candidate, cidr_bounds_v4(p_ip, p_len)))
    {
        return true;
    }
    protected_hosts.iter().any(|ip| match ip {
        IpAddr::V4(v4) => ranges_overlap_u32(candidate, cidr_bounds_v4(*v4, 32)),
        IpAddr::V6(_) => false,
    })
}

fn cidr_overlaps_protected_v6(net: Ipv6Addr, prefix: u8, protected_hosts: &[IpAddr]) -> bool {
    let protected_v6: [(Ipv6Addr, u8); 5] = [
        (Ipv6Addr::UNSPECIFIED, 128),
        (Ipv6Addr::LOCALHOST, 128),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),  // ULA
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10), // link-local
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),  // multicast
    ];
    let candidate = cidr_bounds_v6(net, prefix);
    if protected_v6
        .iter()
        .any(|&(p_ip, p_len)| ranges_overlap_u128(candidate, cidr_bounds_v6(p_ip, p_len)))
    {
        return true;
    }
    protected_hosts.iter().any(|ip| match ip {
        IpAddr::V6(v6) => ranges_overlap_u128(candidate, cidr_bounds_v6(*v6, 128)),
        IpAddr::V4(_) => false,
    })
}

/// Parse plain IPs and CIDRs (IPv4 and IPv6) from threat feed text without expanding large prefixes.
/// Rejects overly broad prefixes (`< /12` IPv4, `< /19` IPv6) and any CIDR overlapping
/// private, loopback, link-local, CGNAT, multicast, or system DNS/gateway ranges.
pub fn parse_feed_entries(content: &str) -> Vec<FeedEntry> {
    let protected_hosts = read_protected_hosts();
    parse_feed_entries_with(content, &protected_hosts)
}

pub fn parse_feed_entries_with(content: &str, protected_hosts: &[IpAddr]) -> Vec<FeedEntry> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let token = trimmed
            .split([',', ';', '\t', ' '])
            .next()
            .unwrap_or("")
            .trim();
        if token.is_empty() {
            continue;
        }
        if let Some((addr_str, prefix_str)) = token.split_once('/') {
            let Ok(prefix) = prefix_str.parse::<u8>() else {
                continue;
            };
            match IpAddr::from_str(addr_str.trim()) {
                Ok(IpAddr::V4(v4)) if (12..=32).contains(&prefix) => {
                    let masked = mask_v4(v4, prefix);
                    if cidr_overlaps_protected_v4(masked, prefix, protected_hosts) {
                        continue;
                    }
                    if prefix == 32 {
                        entries.push(FeedEntry::V4Host(masked));
                    } else {
                        entries.push(FeedEntry::V4Cidr(masked, prefix));
                    }
                }
                Ok(IpAddr::V6(v6)) if (19..=128).contains(&prefix) => {
                    let masked = mask_v6(v6, prefix);
                    if cidr_overlaps_protected_v6(masked, prefix, protected_hosts) {
                        continue;
                    }
                    if prefix == 128 {
                        entries.push(FeedEntry::V6Host(masked));
                    } else {
                        entries.push(FeedEntry::V6Cidr(masked, prefix));
                    }
                }
                _ => {}
            }
        } else if let Ok(addr) = IpAddr::from_str(token) {
            match addr {
                IpAddr::V4(v4) if !cidr_overlaps_protected_v4(v4, 32, protected_hosts) => {
                    entries.push(FeedEntry::V4Host(v4))
                }
                IpAddr::V6(v6) if !cidr_overlaps_protected_v6(v6, 128, protected_hosts) => {
                    entries.push(FeedEntry::V6Host(v6))
                }
                _ => {}
            }
        }
    }
    entries
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreatFeedProvider {
    SpamhausDrop,
    AbuseIpDb { api_key: Option<String> },
    CustomUrl(String),
}

#[derive(Debug, Default, Clone)]
pub struct SyncStats {
    pub total_parsed: usize,
    pub unique_ips: usize,
    pub newly_blocked: usize,
    pub errors: usize,
}

#[cfg(test)]
pub fn parse_spamhaus_drop(content: &str) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
            continue;
        }

        let cidr_part = match trimmed.split(';').next() {
            Some(part) => part.trim(),
            None => continue,
        };

        if let Ok(expanded) = expand_cidr_v4(cidr_part) {
            ips.extend(expanded);
        } else if let Ok(ip) = Ipv4Addr::from_str(cidr_part) {
            ips.push(ip);
        }
    }

    ips
}

#[cfg(test)]
pub fn parse_abuseipdb_feed(content: &str) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let ip_str = trimmed.split([',', ';', '\t', ' ']).next().unwrap_or("");
        if let Ok(ip) = Ipv4Addr::from_str(ip_str) {
            ips.push(ip);
        }
    }

    ips
}

#[cfg(test)]
pub fn expand_cidr_v4(cidr: &str) -> Result<Vec<Ipv4Addr>> {
    let parts: Vec<&str> = cidr.split('/').collect();
    if parts.len() != 2 {
        anyhow::bail!("Invalid CIDR syntax: {}", cidr);
    }

    let base_ip = Ipv4Addr::from_str(parts[0])?;
    let prefix_len: u8 = parts[1].parse()?;

    if prefix_len > 32 {
        anyhow::bail!("Prefix length > 32");
    }

    if prefix_len < 24 {
        warn!(
            "Subnet {} has prefix /{} < /24; inserting network base address only to protect BPF map bounds",
            cidr, prefix_len
        );
        return Ok(vec![base_ip]);
    }

    let ip_u32 = u32::from(base_ip);
    let host_count = 1u64 << (32 - prefix_len);
    let mut ips = Vec::with_capacity(host_count as usize);

    for i in 0..host_count {
        let current_ip = ip_u32.wrapping_add(i as u32);
        ips.push(Ipv4Addr::from(current_ip));
    }

    Ok(ips)
}

pub async fn http_get(url: &str, headers: &[(&str, &str)]) -> Result<String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .user_agent("xdp-guard-threat-sync/0.4.4")
        .build()
        .context("Failed to build HTTP/TLS client")?;

    let mut req = client.get(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }

    let mut resp = req
        .send()
        .await
        .with_context(|| format!("Failed to fetch threat feed from {}", url))?;
    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("Threat feed {} returned HTTP {}", url, status);
    }
    if let Some(len) = resp.content_length() {
        if len as usize > MAX_FEED_BYTES {
            anyhow::bail!(
                "Threat feed {} exceeds maximum allowed size ({} > {} bytes)",
                url,
                len,
                MAX_FEED_BYTES
            );
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("Failed to read threat feed body")? {
        if buf.len().saturating_add(chunk.len()) > MAX_FEED_BYTES {
            anyhow::bail!(
                "Threat feed {} response exceeded {} byte limit",
                url,
                MAX_FEED_BYTES
            );
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).context("Threat feed response is not valid UTF-8")
}

pub fn sync_entries_to_bpf_maps(
    map_path: &str,
    entries: &[FeedEntry],
    ttl_secs: u64,
) -> Result<usize> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let rule = RuleValue {
        action: 1,
        _pad: 0,
        created_at: now,
        ttl_secs,
    };

    let mut inserted_count = 0usize;

    #[cfg(target_os = "linux")]
    {
        let p = Path::new(map_path);
        let pin_dir = if p.file_name().and_then(|n| n.to_str()) == Some("blocklist") {
            p.parent().unwrap_or_else(|| Path::new("/sys/fs/bpf/xdp_guard"))
        } else if p.is_dir() {
            p
        } else {
            p.parent().unwrap_or_else(|| Path::new("/sys/fs/bpf/xdp_guard"))
        };

        let v4_path = pin_dir.join("blocklist");
        if !v4_path.exists() {
            anyhow::bail!(
                "Pinned BPF map not found at {}. Is xdp-guard attached?",
                v4_path.display()
            );
        }
        let mut v4_map = HashMap::<MapData, u32, RuleValue>::try_from(Map::HashMap(
            MapData::from_pin(&v4_path)?,
        ))?;

        let v4_cidr_path = pin_dir.join("cidr_blocklist_v4");
        let mut v4_cidr_map = if v4_cidr_path.exists() {
            Some(LpmTrie::<MapData, u32, RuleValue>::try_from(Map::LpmTrie(
                MapData::from_pin(&v4_cidr_path)?,
            ))?)
        } else {
            None
        };

        let v6_path = pin_dir.join("blocklist_v6");
        let mut v6_map = if v6_path.exists() {
            Some(HashMap::<MapData, [u8; 16], RuleValue>::try_from(
                Map::HashMap(MapData::from_pin(&v6_path)?),
            )?)
        } else {
            None
        };

        let v6_cidr_path = pin_dir.join("cidr_blocklist_v6");
        let mut v6_cidr_map = if v6_cidr_path.exists() {
            Some(LpmTrie::<MapData, [u8; 16], RuleValue>::try_from(
                Map::LpmTrie(MapData::from_pin(&v6_cidr_path)?),
            )?)
        } else {
            None
        };

        for entry in entries {
            let ok = match *entry {
                FeedEntry::V4Host(ip) => v4_map.insert(u32::from(ip), rule, 0).is_ok(),
                FeedEntry::V4Cidr(ip, prefix) => match v4_cidr_map.as_mut() {
                    Some(lpm) => lpm
                        .insert(&LpmKey::new(prefix as u32, u32::from(ip).to_be()), rule, 0)
                        .is_ok(),
                    None => false,
                },
                FeedEntry::V6Host(ip) => match v6_map.as_mut() {
                    Some(m6) => m6.insert(ip.octets(), rule, 0).is_ok(),
                    None => false,
                },
                FeedEntry::V6Cidr(ip, prefix) => match v6_cidr_map.as_mut() {
                    Some(lpm6) => lpm6
                        .insert(&LpmKey::new(prefix as u32, ip.octets()), rule, 0)
                        .is_ok(),
                    None => false,
                },
            };
            if ok {
                inserted_count += 1;
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (map_path, rule);
        inserted_count = entries.len();
    }

    Ok(inserted_count)
}

pub async fn run_threat_sync_cycle(
    bpf_map_path: &str,
    providers: &[ThreatFeedProvider],
    ttl_secs: u64,
) -> Result<SyncStats> {
    let mut stats = SyncStats::default();
    let mut collected = HashSet::new();

    for provider in providers {
        match provider {
            ThreatFeedProvider::SpamhausDrop => {
                info!("Fetching Spamhaus DROP feed...");
                match http_get("https://www.spamhaus.org/drop/drop.txt", &[]).await {
                    Ok(body) => {
                        let entries = parse_feed_entries(&body);
                        stats.total_parsed += entries.len();
                        collected.extend(entries);
                    }
                    Err(e) => {
                        warn!("Spamhaus DROP fetch failed: {}", e);
                        stats.errors += 1;
                    }
                }
            }
            ThreatFeedProvider::AbuseIpDb { api_key } => {
                info!("Fetching AbuseIPDB blacklist...");
                let mut headers = Vec::new();
                let key_str;
                if let Some(key) = api_key {
                    key_str = key.clone();
                    headers.push(("Key", key_str.as_str()));
                    headers.push(("Accept", "text/plain"));
                }
                match http_get("https://api.abuseipdb.com/api/v2/blacklist", &headers).await {
                    Ok(body) => {
                        let entries = parse_feed_entries(&body);
                        stats.total_parsed += entries.len();
                        collected.extend(entries);
                    }
                    Err(e) => {
                        warn!("AbuseIPDB fetch failed: {}", e);
                        stats.errors += 1;
                    }
                }
            }
            ThreatFeedProvider::CustomUrl(url) => {
                info!("Fetching custom threat feed: {}...", url);
                match http_get(url, &[]).await {
                    Ok(body) => {
                        let entries = parse_feed_entries(&body);
                        stats.total_parsed += entries.len();
                        collected.extend(entries);
                    }
                    Err(e) => {
                        warn!("Custom feed {} fetch failed: {}", url, e);
                        stats.errors += 1;
                    }
                }
            }
        }
    }

    stats.unique_ips = collected.len();
    let entry_list: Vec<FeedEntry> = collected.into_iter().collect();

    match sync_entries_to_bpf_maps(bpf_map_path, &entry_list, ttl_secs) {
        Ok(inserted) => {
            stats.newly_blocked = inserted;
        }
        Err(e) => {
            error!("Failed to sync threat entries into eBPF maps: {}", e);
            stats.errors += 1;
        }
    }

    Ok(stats)
}

pub async fn run_sync_daemon(
    bpf_map_path: &str,
    providers: Vec<ThreatFeedProvider>,
    interval_secs: u64,
    ttl_secs: u64,
) -> Result<()> {
    println!(
        "{}",
        "=====================================================".cyan()
    );
    println!(
        "  {} - Automated Threat Intelligence Sync Daemon",
        "XDP-GUARD".bold().green()
    );
    println!(
        "  Sync Interval: {}s | Rule TTL: {}s",
        interval_secs, ttl_secs
    );
    println!("  Target BPF Map: {}", bpf_map_path.yellow());
    println!(
        "{}",
        "=====================================================".cyan()
    );

    loop {
        info!("Starting scheduled threat feed synchronization run...");
        match run_threat_sync_cycle(bpf_map_path, &providers, ttl_secs).await {
            Ok(stats) => {
                println!(
                    "[{}] Feed sync completed: {} parsed, {} unique IPs, {} synced to kernel BPF (Errors: {})",
                    chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
                    stats.total_parsed,
                    stats.unique_ips,
                    stats.newly_blocked,
                    stats.errors
                );
            }
            Err(e) => {
                eprintln!("[!] Threat sync cycle failed: {}", e);
            }
        }

        tokio::time::sleep(Duration::from_secs(interval_secs)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_spamhaus_drop() {
        let mock_drop = r#"
; Spamhaus DROP List 2026/11/05
; https://www.spamhaus.org/drop/drop.txt
192.0.2.0/24 ; SBL100001
198.51.100.14 ; SBL100002
# comment line
203.0.113.0/30 ; SBL100003
"#;
        let ips = parse_spamhaus_drop(mock_drop);
        assert!(!ips.is_empty());
        assert!(ips.contains(&Ipv4Addr::new(198, 51, 100, 14)));
        assert!(ips.contains(&Ipv4Addr::new(203, 0, 113, 0)));
        assert!(ips.contains(&Ipv4Addr::new(203, 0, 113, 3)));
    }

    #[test]
    fn test_parse_abuseipdb_feed() {
        let mock_feed = r#"
# AbuseIPDB Blacklist
1.2.3.4,100,2026-11-05
5.6.7.8
9.10.11.12;95
"#;
        let ips = parse_abuseipdb_feed(mock_feed);
        assert_eq!(ips.len(), 3);
        assert_eq!(ips[0], Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(ips[1], Ipv4Addr::new(5, 6, 7, 8));
        assert_eq!(ips[2], Ipv4Addr::new(9, 10, 11, 12));
    }

    #[test]
    fn test_expand_cidr_v4_safety_clamp() {
        let res = expand_cidr_v4("10.0.0.0/16").unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0], Ipv4Addr::new(10, 0, 0, 0));

        let res2 = expand_cidr_v4("192.168.1.0/30").unwrap();
        assert_eq!(res2.len(), 4);
    }

    #[test]
    fn test_parse_feed_entries_cidr_and_v6() {
        let feed = r#"
; Spamhaus + custom CIDRs
192.0.2.5/24 ; SBL100001
1.20.0.0/16
203.0.113.7/32
198.51.100.9,100
2001:db8:1::/48
2001:db8::1/128
2001:db8::2
"#;
        let entries = parse_feed_entries_with(feed, &[]);
        assert_eq!(
            entries,
            vec![
                FeedEntry::V4Cidr(Ipv4Addr::new(192, 0, 2, 0), 24),
                FeedEntry::V4Cidr(Ipv4Addr::new(1, 20, 0, 0), 16),
                FeedEntry::V4Host(Ipv4Addr::new(203, 0, 113, 7)),
                FeedEntry::V4Host(Ipv4Addr::new(198, 51, 100, 9)),
                FeedEntry::V6Cidr("2001:db8:1::".parse().unwrap(), 48),
                FeedEntry::V6Host("2001:db8::1".parse().unwrap()),
                FeedEntry::V6Host("2001:db8::2".parse().unwrap()),
            ]
        );
    }

    #[test]
    fn test_parse_feed_entries_rejects_broad_and_private() {
        let malicious = r#"
0.0.0.0/0
::/0
1.0.0.0/4
8.0.0.0/8
172.0.0.0/11
192.128.0.0/9
192.160.0.0/12
169.240.0.0/12
100.64.0.0/12
2000::/12
10.0.0.0/8
192.168.1.0/24
127.0.0.1
169.254.1.1
100.64.0.1
fe80::1
fc00::/7
1.1.1.1
8.8.8.8
"#;
        let protected = [IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))];
        let entries = parse_feed_entries_with(malicious, &protected);
        assert_eq!(entries, vec![FeedEntry::V4Host(Ipv4Addr::new(8, 8, 8, 8))]);
    }

    #[test]
    fn test_parse_proc_net_route_gateways() {
        let route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        let gws = parse_proc_net_route_gateways(route);
        #[cfg(target_endian = "little")]
        assert_eq!(gws, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]);
        #[cfg(target_endian = "big")]
        assert_eq!(gws, vec![IpAddr::V4(Ipv4Addr::new(1, 0, 0, 10))]);
    }
}

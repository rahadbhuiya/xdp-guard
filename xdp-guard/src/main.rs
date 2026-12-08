//! xdp-guard: High-Performance Linux eBPF/XDP Firewall & Rate Limiter CLI
//!
//! Author: Rahad Bhuiya <rahadbhuiya2021@gmail.com>
//!
//! Architecture:
//! - Loads compiled eBPF bytecode into the Linux Kernel via Aya
//! - Attaches XDP hook to network interface (SKB/DRV modes)
//! - Synchronizes pinned BPF Maps for dynamic runtime rule management
//! - Streams live packet drop/pass telemetry directly from kernel array maps
//! - Automated Threat Intelligence feed synchronization daemon (Spamhaus DROP, AbuseIPDB)

pub mod intel;

use anyhow::{Context, Result};
use aya::{
    maps::{
        lpm_trie::{Key as LpmKey, LpmTrie},
        Array, HashMap, Map, MapData, PerCpuArray,
    },
    programs::{Xdp, XdpFlags},
    Ebpf,
};
use bytesize::ByteSize;
use clap::{Parser, Subcommand};
use colored::*;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::sleep,
};
use xdp_guard_common::{drop_reasons, AdaptiveConfig, PacketStats, RuleValue, SecurityEvent};

const BPF_FS_PATH: &str = "/sys/fs/bpf/xdp_guard";
const DEFAULT_EBPF_PATH: &str = "target/bpfel-unknown-none/release/xdp-guard-ebpf";

#[derive(Parser, Debug)]
#[command(
    name = "xdp-guard",
    author = "Rahad Bhuiya",
    version,
    about = "Production Linux XDP Firewall & Adaptive Rate Limiter in Rust (Aya)"
)]
struct Cli {
    /// Custom BPF filesystem path for shared map pinning across NICs/bonds
    #[arg(long, global = true, default_value = BPF_FS_PATH)]
    pin_path: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Load and attach the XDP filter to network interfaces (Supports multi-NIC & bonds)
    Attach {
        /// Network interface(s) to attach to (comma-separated or multiple flags)
        #[arg(short, long, default_values = &["eth0"], value_delimiter = ',')]
        iface: Vec<String>,

        #[arg(long, default_value = "skb")]
        mode: String,

        /// Path to compiled eBPF ELF binary
        #[arg(long, default_value = DEFAULT_EBPF_PATH)]
        ebpf_path: String,

        /// Optional initial per-IP rate limit in packets/sec
        #[arg(long)]
        per_ip_pps: Option<u64>,

        /// Optional initial /24 subnet rate limit in packets/sec
        #[arg(long)]
        subnet_pps: Option<u64>,

        /// Canary mode: record drops & emit events without dropping packets (always XDP_PASS)
        #[arg(long, default_value_t = false)]
        monitor_only: bool,
    },

    /// Detach XDP filter from interface(s) and unpin maps
    Detach {
        /// Network interface(s) to detach from
        #[arg(short, long, default_values = &["eth0"], value_delimiter = ',')]
        iface: Vec<String>,
    },

    /// Add an IP or CIDR subnet (IPv4/IPv6) to BLOCKLIST / LPM Trie
    Block {
        target: String,
        #[arg(long, default_value_t = 0)]
        ttl: u64,
    },

    /// Remove an IP or CIDR subnet (IPv4/IPv6) from BLOCKLIST / LPM Trie
    Unblock { target: String },

    /// Add an IP or CIDR subnet (IPv4/IPv6) to ALLOWLIST / LPM Trie
    Allow { target: String },

    /// Remove an IP or CIDR subnet (IPv4/IPv6) from ALLOWLIST / LPM Trie
    Unallow { target: String },

    /// Dynamically update kernel rate-limit thresholds without detaching XDP
    SetLimits {
        #[arg(long, default_value_t = 1000)]
        per_ip_pps: u64,
        #[arg(long, default_value_t = 1000)]
        per_ip_burst: u64,
        #[arg(long, default_value_t = 5000)]
        subnet_pps: u64,
        #[arg(long, default_value_t = 5000)]
        subnet_burst: u64,
    },

    /// Read live telemetry directly from kernel STATS_MAP
    Stats,

    /// Stream real-time forensic security incident events from kernel BPF RingBuffer
    Monitor {
        /// Output events in structured JSON format
        #[arg(long, default_value_t = false)]
        json: bool,

        /// Maximum events to stream before exit (0 = stream continuously)
        #[arg(short, long, default_value_t = 0)]
        count: u64,
    },

    /// Dynamic rate-limit threshold auto-tuning daemon
    Tune {
        /// Observation interval in seconds
        #[arg(short, long, default_value_t = 30)]
        interval_secs: u64,

        /// Threshold multiplier above baseline traffic (e.g. 3.0x)
        #[arg(short, long, default_value_t = 3.0)]
        multiplier: f32,

        /// Minimum threshold PPS floor
        #[arg(long, default_value_t = 1000)]
        min_pps: u64,

        /// Maximum threshold PPS ceiling
        #[arg(long, default_value_t = 10000)]
        max_pps: u64,
    },

    /// Switch runtime filtering mode between `monitor` (XDP_PASS) and `enforce` (XDP_DROP)
    SetMode {
        /// Target mode: `enforce` or `monitor`
        mode: String,
    },

    /// Run Prometheus metrics exporter HTTP daemon
    Exporter {
        /// HTTP listen address (e.g. 0.0.0.0:9184)
        #[arg(short, long, default_value = "0.0.0.0:9184")]
        listen: String,

        /// Pinned stats map path (defaults to `<pin_path>/stats`)
        #[arg(long)]
        stats_path: Option<String>,
    },

    /// Automatically synchronize dynamic Threat Intelligence feeds into eBPF BLOCKLIST_MAP
    SyncFeeds {
        /// Pinned blocklist BPF map path (defaults to `<pin_path>/blocklist`)
        #[arg(long)]
        map_path: Option<String>,

        /// Synchronize Spamhaus DROP blocklist (CIDR + IP)
        #[arg(long, default_value_t = true)]
        spamhaus: bool,

        /// Synchronize AbuseIPDB blacklist
        #[arg(long, default_value_t = false)]
        abuseipdb: bool,

        /// Optional AbuseIPDB API key
        #[arg(long, env = "ABUSEIPDB_API_KEY")]
        abuseipdb_key: Option<String>,

        /// Custom threat feed URL (plain text or CSV)
        #[arg(long)]
        custom_url: Option<String>,

        /// Sync interval in seconds (0 = run once and exit)
        #[arg(short, long, default_value_t = 3600)]
        interval: u64,

        /// Expiration TTL in seconds for synchronized IPs (0 = permanent)
        #[arg(long, default_value_t = 86400)]
        ttl: u64,

        /// Allow insecure http:// custom feed URLs (disabled by default to prevent MITM poisoning)
        #[arg(long, default_value_t = false)]
        allow_insecure_feed: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();
    let cli = Cli::parse();
    let pin_path = cli.pin_path;

    match cli.command {
        Commands::Attach {
            iface,
            mode,
            ebpf_path,
            per_ip_pps,
            subnet_pps,
            monitor_only,
        } => {
            println!(
                "{}",
                "=====================================================".cyan()
            );
            println!(
                "  {} - Linux Kernel XDP Defense Engine",
                "XDP-GUARD".bold().green()
            );
            println!("  Author: Rahad Bhuiya | Pure Rust & Aya");
            println!(
                "{}",
                "=====================================================".cyan()
            );

            let flags = match mode.as_str() {
                "drv" => XdpFlags::DRV_MODE,
                "hw" => XdpFlags::HW_MODE,
                _ => XdpFlags::SKB_MODE,
            };

            #[cfg(target_os = "linux")]
            {
                let mut bpf = load_ebpf_program(&ebpf_path)?;

                // Configure MONITOR_ONLY_MAP and ADAPTIVE_CONFIG_MAP *before* borrowing `program`
                // and attaching so there is zero enforcement window and no E0499 borrow conflict.
                if let Some(map) = bpf.map_mut("MONITOR_ONLY_MAP") {
                    let mut arr = Array::<_, u32>::try_from(map)?;
                    arr.set(0, if monitor_only { 1u32 } else { 0u32 }, 0)?;
                    if monitor_only {
                        println!(
                            "[!] MONITOR-ONLY MODE ACTIVE: packets are logged/counted but never dropped (XDP_PASS)"
                        );
                    }
                } else if monitor_only {
                    anyhow::bail!(
                        "MONITOR_ONLY_MAP not found in eBPF object; refusing to run --monitor-only"
                    );
                }

                if per_ip_pps.is_some() || subnet_pps.is_some() {
                    if let Some(map) = bpf.map_mut("ADAPTIVE_CONFIG_MAP") {
                        let ip_pps = per_ip_pps.unwrap_or(1000).max(1);
                        let sub_pps = subnet_pps.unwrap_or(5000).max(1);
                        let cfg = AdaptiveConfig {
                            per_ip_capacity: ip_pps,
                            per_ip_refill_ns: (1_000_000_000 / ip_pps).max(1),
                            subnet_capacity: sub_pps,
                            subnet_refill_ns: (1_000_000_000 / sub_pps).max(1),
                            baseline_pps: ip_pps,
                            multiplier_x1000: 1000,
                            enabled: 1,
                        };
                        let mut arr = Array::<_, AdaptiveConfig>::try_from(map)?;
                        arr.set(0, cfg, 0)?;
                        println!(
                            "[+] Applied runtime limits: per-IP={} pps, subnet={} pps",
                            ip_pps, sub_pps
                        );
                    }
                }

                let program: &mut Xdp = bpf
                    .program_mut("xdp_guard_filter")
                    .context("Program 'xdp_guard_filter' not found in ELF")?
                    .try_into()?;

                program.load().context("program.load() failed")?;

                // Attach to each interface (multi-NIC / bonded LACP coordination)
                // Automatically falls back hw -> drv -> skb when NIC driver lacks native XDP support.
                for single_iface in &iface {
                    match program.attach(single_iface, flags) {
                        Ok(_) => println!(
                            "[+] Attached XDP program to interface: {} (mode: {})",
                            single_iface.yellow(),
                            mode.green()
                        ),
                        Err(e) if flags.contains(XdpFlags::HW_MODE) => {
                            eprintln!(
                                "[!] HW offload attach failed on {} ({}), falling back to DRV/SKB...",
                                single_iface, e
                            );
                            if program.attach(single_iface, XdpFlags::DRV_MODE).is_ok() {
                                println!(
                                    "[+] Attached XDP program to interface: {} (fallback mode: drv)",
                                    single_iface.yellow()
                                );
                            } else if let Err(skb_err) =
                                program.attach(single_iface, XdpFlags::SKB_MODE)
                            {
                                anyhow::bail!(
                                    "Failed attaching to {} in SKB fallback: {}",
                                    single_iface,
                                    skb_err
                                );
                            } else {
                                println!(
                                    "[+] Attached XDP program to interface: {} (fallback mode: skb)",
                                    single_iface.yellow()
                                );
                            }
                        }
                        Err(e) if flags.contains(XdpFlags::DRV_MODE) => {
                            eprintln!(
                                "[!] Native DRV attach unsupported on {} ({}), falling back to SKB mode...",
                                single_iface, e
                            );
                            if let Err(skb_err) = program.attach(single_iface, XdpFlags::SKB_MODE) {
                                anyhow::bail!(
                                    "Failed attaching to {} in SKB fallback: {}",
                                    single_iface,
                                    skb_err
                                );
                            } else {
                                println!(
                                    "[+] Attached XDP program to interface: {} (fallback mode: skb)",
                                    single_iface.yellow()
                                );
                            }
                        }
                        Err(e) => anyhow::bail!("Failed attaching to {}: {}", single_iface, e),
                    }
                }

                let _ = std::process::Command::new("mount")
                    .args(["-t", "bpf", "bpf", "/sys/fs/bpf"])
                    .status();
                let _ = std::fs::create_dir_all(&pin_path);

                for name in [
                    "blocklist",
                    "allowlist",
                    "blocklist_v6",
                    "allowlist_v6",
                    "stats",
                    "events",
                    "adaptive_config",
                    "monitor_only",
                    "cidr_blocklist_v4",
                    "cidr_allowlist_v4",
                    "cidr_blocklist_v6",
                    "cidr_allowlist_v6",
                ] {
                    let _ = std::fs::remove_file(format!("{}/{}", pin_path, name));
                }

                // Pin maps to bpffs for runtime control across CLI invocations and multi-NICs
                if let Some(map) = bpf.take_map("BLOCKLIST_MAP") {
                    let _ = map.pin(format!("{}/blocklist", pin_path));
                }
                if let Some(map) = bpf.take_map("ALLOWLIST_MAP") {
                    let _ = map.pin(format!("{}/allowlist", pin_path));
                }
                if let Some(map) = bpf.take_map("IPV6_BLOCKLIST_MAP") {
                    let _ = map.pin(format!("{}/blocklist_v6", pin_path));
                }
                if let Some(map) = bpf.take_map("IPV6_ALLOWLIST_MAP") {
                    let _ = map.pin(format!("{}/allowlist_v6", pin_path));
                }
                if let Some(map) = bpf.take_map("EVENTS_RINGBUF") {
                    let _ = map.pin(format!("{}/events", pin_path));
                }
                if let Some(map) = bpf.take_map("CIDR_BLOCKLIST_V4") {
                    let _ = map.pin(format!("{}/cidr_blocklist_v4", pin_path));
                }
                if let Some(map) = bpf.take_map("CIDR_ALLOWLIST_V4") {
                    let _ = map.pin(format!("{}/cidr_allowlist_v4", pin_path));
                }
                if let Some(map) = bpf.take_map("CIDR_BLOCKLIST_V6") {
                    let _ = map.pin(format!("{}/cidr_blocklist_v6", pin_path));
                }
                if let Some(map) = bpf.take_map("CIDR_ALLOWLIST_V6") {
                    let _ = map.pin(format!("{}/cidr_allowlist_v6", pin_path));
                }
                if let Some(map) = bpf.take_map("ADAPTIVE_CONFIG_MAP") {
                    let _ = map.pin(format!("{}/adaptive_config", pin_path));
                }
                if let Some(map) = bpf.take_map("MONITOR_ONLY_MAP") {
                    let mon_pin = format!("{}/monitor_only", pin_path);
                    map.pin(&mon_pin).with_context(|| {
                        format!("Failed to pin MONITOR_ONLY_MAP at {}", mon_pin)
                    })?;
                }

                // Background TTL expiration sweeper for BLOCKLIST_MAP and IPV6_BLOCKLIST_MAP
                let ttl_pin = pin_path.clone();
                tokio::spawn(async move {
                    loop {
                        sleep(Duration::from_secs(5)).await;
                        sweep_expired_blocklist_entries(&ttl_pin);
                    }
                });

                let stats_map: Option<PerCpuArray<MapData, PacketStats>> =
                    bpf.take_map("STATS_MAP").and_then(|m| {
                        let _ = m.pin(format!("{}/stats", pin_path));
                        PerCpuArray::<MapData, PacketStats>::try_from(m).ok()
                    });

                println!(
                    "[+] Pinned maps shared across {} interface(s) at {}",
                    iface.len(),
                    pin_path.cyan()
                );

                if let Some(stats_array) = stats_map {
                    monitor_stats_loop(stats_array).await?;
                } else {
                    monitor_live_stats(&format!("{}/stats", pin_path)).await?;
                }
            }

            #[cfg(not(target_os = "linux"))]
            {
                let _ = (per_ip_pps, subnet_pps, monitor_only);
                println!("[i] Host OS is Windows/macOS. XDP kernel loader requires Linux.");
                println!(
                    "[i] Target interface(s): {} (Mode: {})",
                    iface.join(", ").yellow(),
                    mode.green()
                );
                println!("[i] Pin path: {}", pin_path.cyan());
                println!("[i] Ready for execution under VMware Kali Linux or Linux WSL kernel.");
            }
        }

        Commands::Detach { iface } => {
            println!("Detaching XDP filter from {}...", iface.join(", "));
            #[cfg(target_os = "linux")]
            {
                for single_iface in &iface {
                    for mode_flag in ["xdp", "xdpdrv", "xdpgeneric", "xdpoffload"] {
                        let _ = std::process::Command::new("ip")
                            .args(["link", "set", "dev", single_iface, mode_flag, "off"])
                            .status();
                    }
                    println!(
                        "[+] Detached XDP hook from interface: {}",
                        single_iface.yellow()
                    );
                }
                let _ = std::fs::remove_dir_all(&pin_path);
                println!(
                    "[+] Pinned maps unpinned from {} and interfaces cleaned.",
                    pin_path
                );
            }
            #[cfg(not(target_os = "linux"))]
            {
                println!("[SIM] Interfaces {} detached.", iface.join(", "));
            }
        }

        Commands::Monitor { json, count } => {
            monitor_security_events(&pin_path, json, count).await?;
        }

        Commands::Tune {
            interval_secs,
            multiplier,
            min_pps,
            max_pps,
        } => {
            run_adaptive_tuner(&pin_path, interval_secs, multiplier, min_pps, max_pps).await?;
        }

        Commands::Block { target, ttl } => {
            let parsed = parse_cidr(&target)?;
            println!(
                "{} Inserting {} into kernel blocklist/LPM trie...",
                "[!]".red().bold(),
                target
            );
            #[cfg(target_os = "linux")]
            {
                let created_at = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs();
                let rule = RuleValue {
                    action: 1,
                    _pad: 0,
                    created_at,
                    ttl_secs: ttl,
                };
                match parsed {
                    CidrTarget::V4(ip, 32) => {
                        let map_path = format!("{}/blocklist", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut hash_map = HashMap::<MapData, u32, RuleValue>::try_from(
                                Map::HashMap(MapData::from_pin(&map_path)?),
                            )?;
                            hash_map.insert(u32::from(ip), rule, 0)?;
                            println!("{} IPv4 blocked in kernel.", "[SUCCESS]".green().bold());
                        } else {
                            anyhow::bail!("blocklist not pinned at {}. Run `attach` first.", map_path);
                        }
                    }
                    CidrTarget::V4(ip, prefix) => {
                        let map_path = format!("{}/cidr_blocklist_v4", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut lpm = LpmTrie::<MapData, u32, RuleValue>::try_from(
                                Map::LpmTrie(MapData::from_pin(&map_path)?),
                            )?;
                            lpm.insert(&LpmKey::new(prefix, u32::from(ip).to_be()), rule, 0)?;
                            println!(
                                "{} IPv4 CIDR /{prefix} blocked in LPM Trie.",
                                "[SUCCESS]".green().bold()
                            );
                        } else {
                            anyhow::bail!(
                                "cidr_blocklist_v4 not pinned at {}. Run `attach` first.",
                                map_path
                            );
                        }
                    }
                    CidrTarget::V6(ip, 128) => {
                        let map_path = format!("{}/blocklist_v6", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut hash_map = HashMap::<MapData, [u8; 16], RuleValue>::try_from(
                                Map::HashMap(MapData::from_pin(&map_path)?),
                            )?;
                            hash_map.insert(ip.octets(), rule, 0)?;
                            println!(
                                "{} IPv6 /128 blocked in kernel hash map.",
                                "[SUCCESS]".green().bold()
                            );
                        } else {
                            anyhow::bail!("blocklist_v6 not pinned at {}. Run `attach` first.", map_path);
                        }
                    }
                    CidrTarget::V6(ip, prefix) => {
                        let map_path = format!("{}/cidr_blocklist_v6", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut lpm = LpmTrie::<MapData, [u8; 16], RuleValue>::try_from(
                                Map::LpmTrie(MapData::from_pin(&map_path)?),
                            )?;
                            lpm.insert(&LpmKey::new(prefix, ip.octets()), rule, 0)?;
                            println!(
                                "{} IPv6 CIDR /{prefix} blocked in LPM Trie.",
                                "[SUCCESS]".green().bold()
                            );
                        } else {
                            anyhow::bail!("cidr_blocklist_v6 not pinned at {}. Run `attach` first.", map_path);
                        }
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            println!(
                "{} Configured {:?} (ttl={}) for kernel block.",
                "[SIM]".yellow(),
                parsed,
                ttl
            );
        }

        Commands::Unblock { target } => {
            let parsed = parse_cidr(&target)?;
            println!("Removing {} from kernel blocklist/LPM trie...", target);
            #[cfg(target_os = "linux")]
            {
                match parsed {
                    CidrTarget::V4(ip, 32) => {
                        let map_path = format!("{}/blocklist", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut hash_map = HashMap::<MapData, u32, RuleValue>::try_from(
                                Map::HashMap(MapData::from_pin(&map_path)?),
                            )?;
                            hash_map.remove(&u32::from(ip))?;
                            println!(
                                "{} IPv4 removed from kernel map.",
                                "[SUCCESS]".green().bold()
                            );
                        } else {
                            anyhow::bail!("blocklist not pinned at {}. Run `attach` first.", map_path);
                        }
                    }
                    CidrTarget::V4(ip, prefix) => {
                        let map_path = format!("{}/cidr_blocklist_v4", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut lpm = LpmTrie::<MapData, u32, RuleValue>::try_from(
                                Map::LpmTrie(MapData::from_pin(&map_path)?),
                            )?;
                            lpm.remove(&LpmKey::new(prefix, u32::from(ip).to_be()))?;
                            println!(
                                "{} IPv4 CIDR /{prefix} removed from LPM Trie.",
                                "[SUCCESS]".green().bold()
                            );
                        } else {
                            anyhow::bail!(
                                "cidr_blocklist_v4 not pinned at {}. Run `attach` first.",
                                map_path
                            );
                        }
                    }
                    CidrTarget::V6(ip, 128) => {
                        let map_path = format!("{}/blocklist_v6", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut hash_map = HashMap::<MapData, [u8; 16], RuleValue>::try_from(
                                Map::HashMap(MapData::from_pin(&map_path)?),
                            )?;
                            hash_map.remove(&ip.octets())?;
                            println!(
                                "{} IPv6 /128 removed from kernel hash map.",
                                "[SUCCESS]".green().bold()
                            );
                        } else {
                            anyhow::bail!("blocklist_v6 not pinned at {}. Run `attach` first.", map_path);
                        }
                    }
                    CidrTarget::V6(ip, prefix) => {
                        let map_path = format!("{}/cidr_blocklist_v6", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut lpm = LpmTrie::<MapData, [u8; 16], RuleValue>::try_from(
                                Map::LpmTrie(MapData::from_pin(&map_path)?),
                            )?;
                            lpm.remove(&LpmKey::new(prefix, ip.octets()))?;
                            println!(
                                "{} IPv6 CIDR /{prefix} removed from LPM Trie.",
                                "[SUCCESS]".green().bold()
                            );
                        } else {
                            anyhow::bail!("cidr_blocklist_v6 not pinned at {}. Run `attach` first.", map_path);
                        }
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            println!("{} {:?} cleared.", "[OK]".green(), parsed);
        }

        Commands::Allow { target } => {
            let parsed = parse_cidr(&target)?;
            println!("Adding {} to kernel allowlist/LPM trie...", target);
            #[cfg(target_os = "linux")]
            {
                let rule = RuleValue {
                    action: 0,
                    _pad: 0,
                    created_at: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)?
                        .as_secs(),
                    ttl_secs: 0,
                };
                match parsed {
                    CidrTarget::V4(ip, 32) => {
                        let map_path = format!("{}/allowlist", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut hash_map = HashMap::<MapData, u32, RuleValue>::try_from(
                                Map::HashMap(MapData::from_pin(&map_path)?),
                            )?;
                            hash_map.insert(u32::from(ip), rule, 0)?;
                            println!(
                                "{} Fast-path IPv4 allowlist updated.",
                                "[SUCCESS]".green().bold()
                            );
                        } else {
                            anyhow::bail!("allowlist not pinned at {}. Run `attach` first.", map_path);
                        }
                    }
                    CidrTarget::V4(ip, prefix) => {
                        let map_path = format!("{}/cidr_allowlist_v4", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut lpm = LpmTrie::<MapData, u32, RuleValue>::try_from(
                                Map::LpmTrie(MapData::from_pin(&map_path)?),
                            )?;
                            lpm.insert(&LpmKey::new(prefix, u32::from(ip).to_be()), rule, 0)?;
                            println!(
                                "{} IPv4 CIDR /{prefix} allowlisted in LPM Trie.",
                                "[SUCCESS]".green().bold()
                            );
                        } else {
                            anyhow::bail!(
                                "cidr_allowlist_v4 not pinned at {}. Run `attach` first.",
                                map_path
                            );
                        }
                    }
                    CidrTarget::V6(ip, 128) => {
                        let map_path = format!("{}/allowlist_v6", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut hash_map = HashMap::<MapData, [u8; 16], RuleValue>::try_from(
                                Map::HashMap(MapData::from_pin(&map_path)?),
                            )?;
                            hash_map.insert(ip.octets(), rule, 0)?;
                            println!(
                                "{} Fast-path IPv6 /128 allowlist updated.",
                                "[SUCCESS]".green().bold()
                            );
                        } else {
                            anyhow::bail!("allowlist_v6 not pinned at {}. Run `attach` first.", map_path);
                        }
                    }
                    CidrTarget::V6(ip, prefix) => {
                        let map_path = format!("{}/cidr_allowlist_v6", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut lpm = LpmTrie::<MapData, [u8; 16], RuleValue>::try_from(
                                Map::LpmTrie(MapData::from_pin(&map_path)?),
                            )?;
                            lpm.insert(&LpmKey::new(prefix, ip.octets()), rule, 0)?;
                            println!(
                                "{} IPv6 CIDR /{prefix} allowlisted in LPM Trie.",
                                "[SUCCESS]".green().bold()
                            );
                        } else {
                            anyhow::bail!("cidr_allowlist_v6 not pinned at {}. Run `attach` first.", map_path);
                        }
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            println!("{} {:?} whitelisted.", "[OK]".green(), parsed);
        }

        Commands::Unallow { target } => {
            let parsed = parse_cidr(&target)?;
            println!("Removing {} from kernel allowlist/LPM trie...", target);
            #[cfg(target_os = "linux")]
            {
                match parsed {
                    CidrTarget::V4(ip, 32) => {
                        let map_path = format!("{}/allowlist", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut hash_map = HashMap::<MapData, u32, RuleValue>::try_from(
                                Map::HashMap(MapData::from_pin(&map_path)?),
                            )?;
                            hash_map.remove(&u32::from(ip))?;
                            println!("{} IPv4 removed from allowlist.", "[SUCCESS]".green().bold());
                        } else {
                            anyhow::bail!("allowlist not pinned at {}. Run `attach` first.", map_path);
                        }
                    }
                    CidrTarget::V4(ip, prefix) => {
                        let map_path = format!("{}/cidr_allowlist_v4", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut lpm = LpmTrie::<MapData, u32, RuleValue>::try_from(
                                Map::LpmTrie(MapData::from_pin(&map_path)?),
                            )?;
                            lpm.remove(&LpmKey::new(prefix, u32::from(ip).to_be()))?;
                            println!(
                                "{} IPv4 CIDR /{prefix} removed from allowlist LPM Trie.",
                                "[SUCCESS]".green().bold()
                            );
                        } else {
                            anyhow::bail!(
                                "cidr_allowlist_v4 not pinned at {}. Run `attach` first.",
                                map_path
                            );
                        }
                    }
                    CidrTarget::V6(ip, 128) => {
                        let map_path = format!("{}/allowlist_v6", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut hash_map = HashMap::<MapData, [u8; 16], RuleValue>::try_from(
                                Map::HashMap(MapData::from_pin(&map_path)?),
                            )?;
                            hash_map.remove(&ip.octets())?;
                            println!(
                                "{} IPv6 /128 removed from allowlist hash map.",
                                "[SUCCESS]".green().bold()
                            );
                        } else {
                            anyhow::bail!("allowlist_v6 not pinned at {}. Run `attach` first.", map_path);
                        }
                    }
                    CidrTarget::V6(ip, prefix) => {
                        let map_path = format!("{}/cidr_allowlist_v6", pin_path);
                        if Path::new(&map_path).exists() {
                            let mut lpm = LpmTrie::<MapData, [u8; 16], RuleValue>::try_from(
                                Map::LpmTrie(MapData::from_pin(&map_path)?),
                            )?;
                            lpm.remove(&LpmKey::new(prefix, ip.octets()))?;
                            println!(
                                "{} IPv6 CIDR /{prefix} removed from allowlist LPM Trie.",
                                "[SUCCESS]".green().bold()
                            );
                        } else {
                            anyhow::bail!(
                                "cidr_allowlist_v6 not pinned at {}. Run `attach` first.",
                                map_path
                            );
                        }
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            println!("{} {:?} removed from allowlist.", "[OK]".green(), parsed);
        }

        Commands::SetLimits {
            per_ip_pps,
            per_ip_burst,
            subnet_pps,
            subnet_burst,
        } => {
            let ip_pps = per_ip_pps.max(1);
            let sub_pps = subnet_pps.max(1);
            let cfg = AdaptiveConfig {
                per_ip_capacity: per_ip_burst.max(1),
                per_ip_refill_ns: (1_000_000_000 / ip_pps).max(1),
                subnet_capacity: subnet_burst.max(1),
                subnet_refill_ns: (1_000_000_000 / sub_pps).max(1),
                baseline_pps: ip_pps,
                multiplier_x1000: 1000,
                enabled: 1,
            };
            #[cfg(target_os = "linux")]
            {
                let cfg_path = format!("{}/adaptive_config", pin_path);
                if Path::new(&cfg_path).exists() {
                    let mut arr = Array::<MapData, AdaptiveConfig>::try_from(Map::Array(
                        MapData::from_pin(&cfg_path)?,
                    ))?;
                    arr.set(0, cfg, 0)?;
                    println!(
                        "{} Runtime limits updated: per_ip={} pps (burst {}), subnet={} pps (burst {})",
                        "[SUCCESS]".green().bold(),
                        ip_pps,
                        cfg.per_ip_capacity,
                        sub_pps,
                        cfg.subnet_capacity
                    );
                } else {
                    eprintln!(
                        "[-] Error: adaptive_config map not found at {}. Run `attach` first.",
                        cfg_path
                    );
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = pin_path;
                println!("[SIM] Runtime limits configured: {:?}", cfg);
            }
        }

        Commands::Stats => {
            let stats_path = format!("{}/stats", pin_path);
            monitor_live_stats(&stats_path).await?;
        }

        Commands::Exporter { listen, stats_path } => {
            let resolved = stats_path.unwrap_or_else(|| format!("{}/stats", pin_path));
            run_exporter(&listen, &resolved).await?;
        }

        Commands::SetMode { mode } => {
            let val: u32 = match mode.as_str() {
                "enforce" | "enforcing" => 0,
                "monitor" | "monitor-only" => 1,
                other => anyhow::bail!("Invalid mode '{}'. Expected 'enforce' or 'monitor'.", other),
            };
            #[cfg(target_os = "linux")]
            {
                let mon_pin = format!("{}/monitor_only", pin_path);
                if !Path::new(&mon_pin).exists() {
                    anyhow::bail!("monitor_only map not pinned at {}. Run `attach` first.", mon_pin);
                }
                let mut arr =
                    Array::<MapData, u32>::try_from(Map::Array(MapData::from_pin(&mon_pin)?))?;
                arr.set(0, val, 0)?;
                println!(
                    "{} Runtime mode set to {} (monitor_only={})",
                    "[SUCCESS]".green().bold(),
                    if val == 0 { "ENFORCE".red().bold() } else { "MONITOR-ONLY".yellow().bold() },
                    val
                );
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (pin_path, val);
                println!("[SIM] Runtime mode set to {}", mode);
            }
        }

        Commands::SyncFeeds {
            map_path,
            spamhaus,
            abuseipdb,
            abuseipdb_key,
            custom_url,
            interval,
            ttl,
            allow_insecure_feed,
        } => {
            let mut providers = Vec::new();
            if spamhaus {
                providers.push(intel::ThreatFeedProvider::SpamhausDrop);
            }
            if abuseipdb {
                providers.push(intel::ThreatFeedProvider::AbuseIpDb {
                    api_key: abuseipdb_key,
                });
            }
            if let Some(url) = custom_url {
                if !allow_insecure_feed && !url.starts_with("https://") {
                    anyhow::bail!(
                        "Refusing non-HTTPS custom feed URL '{}'. Use https:// or pass --allow-insecure-feed.",
                        url
                    );
                }
                providers.push(intel::ThreatFeedProvider::CustomUrl(url));
            }

            if providers.is_empty() {
                eprintln!("[-] Error: No threat intelligence feeds selected. Enable --spamhaus or provide --custom-url");
                return Ok(());
            }

            let resolved_map_path = map_path.unwrap_or_else(|| format!("{}/blocklist", pin_path));
            if interval == 0 {
                println!("Running single threat intelligence sync cycle...");
                let stats = intel::run_threat_sync_cycle(&resolved_map_path, &providers, ttl).await?;
                println!(
                    "{} Feed sync complete: {} parsed, {} unique IPs, {} synced to kernel BPF (Errors: {})",
                    "[SUCCESS]".green().bold(),
                    stats.total_parsed,
                    stats.unique_ips,
                    stats.newly_blocked,
                    stats.errors
                );
            } else {
                intel::run_sync_daemon(&resolved_map_path, providers, interval, ttl).await?;
            }
        }
    }

    Ok(())
}

async fn run_exporter(listen_addr: &str, stats_path: &str) -> Result<()> {
    println!(
        "{}",
        "=====================================================".cyan()
    );
    println!(
        "  {} - Cloud-Native Prometheus Exporter",
        "XDP-GUARD".bold().green()
    );
    println!("  Listening address: http://{}", listen_addr.yellow());
    println!(
        "  Metrics endpoint:  http://{}/metrics",
        listen_addr.green()
    );
    println!("  Health endpoint:   http://{}/healthz", listen_addr.cyan());
    println!(
        "{}",
        "=====================================================".cyan()
    );

    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("Failed to bind HTTP server to {}", listen_addr))?;

    let stats_path_owned = stats_path.to_string();

    loop {
        let (mut socket, _peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                eprintln!("[!] Connection accept error: {}", e);
                continue;
            }
        };

        let path_clone = stats_path_owned.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let n = match socket.read(&mut buf).await {
                Ok(n) if n > 0 => n,
                _ => return,
            };

            let req_str = String::from_utf8_lossy(&buf[..n]);
            let first_line = req_str.lines().next().unwrap_or("");
            let req_path = first_line.split_whitespace().nth(1).unwrap_or("/");

            let (status_line, content_type, body) = match req_path {
                "/metrics" => {
                    let stats = fetch_stats(&path_clone);
                    let metrics = format_prometheus_metrics(&stats);
                    (
                        "HTTP/1.1 200 OK",
                        "text/plain; version=0.0.4; charset=utf-8",
                        metrics,
                    )
                }
                "/healthz" | "/" => (
                    "HTTP/1.1 200 OK",
                    "application/json",
                    "{\"status\":\"healthy\",\"service\":\"xdp-guard\"}\n".to_string(),
                ),
                _ => (
                    "HTTP/1.1 404 NOT FOUND",
                    "text/plain",
                    "404 Not Found\n".to_string(),
                ),
            };

            let response = format!(
                "{}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_line,
                content_type,
                body.len(),
                body
            );

            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.flush().await;
        });
    }
}

fn fetch_stats(stats_path: &str) -> PacketStats {
    #[cfg(target_os = "linux")]
    {
        if Path::new(stats_path).exists() {
            if let Ok(map_data) = MapData::from_pin(stats_path) {
                let map = Map::PerCpuArray(map_data);
                if let Ok(array) = PerCpuArray::<MapData, PacketStats>::try_from(map) {
                    if let Some(stats) = aggregate_per_cpu_stats(&array) {
                        return stats;
                    }
                }
            }
        }
    }
    let _ = stats_path;
    PacketStats::default()
}

fn format_prometheus_metrics(stats: &PacketStats) -> String {
    let total = stats.passed_packets + stats.dropped_packets;
    let ratio = if total > 0 {
        (stats.dropped_packets as f64 / total as f64) * 100.0
    } else {
        0.0
    };

    format!(
        "# HELP xdp_guard_packets_passed_total Total packets passed to OS network stack\n\
         # TYPE xdp_guard_packets_passed_total counter\n\
         xdp_guard_packets_passed_total {}\n\n\
         # HELP xdp_guard_bytes_passed_total Total payload bytes passed\n\
         # TYPE xdp_guard_bytes_passed_total counter\n\
         xdp_guard_bytes_passed_total {}\n\n\
         # HELP xdp_guard_packets_dropped_total Total packets dropped at XDP line-rate\n\
         # TYPE xdp_guard_packets_dropped_total counter\n\
         xdp_guard_packets_dropped_total {}\n\n\
         # HELP xdp_guard_bytes_dropped_total Total bytes dropped at XDP line-rate\n\
         # TYPE xdp_guard_bytes_dropped_total counter\n\
         xdp_guard_bytes_dropped_total {}\n\n\
         # HELP xdp_guard_admission_drops_total Total spoofed flood admission drops\n\
         # TYPE xdp_guard_admission_drops_total counter\n\
         xdp_guard_admission_drops_total {}\n\n\
         # HELP xdp_guard_subnet_drops_total Total /24 subnet aggregate rate limit drops\n\
         # TYPE xdp_guard_subnet_drops_total counter\n\
         xdp_guard_subnet_drops_total {}\n\n\
         # HELP xdp_guard_map_insert_failures_total Total BPF map insertion failures\n\
         # TYPE xdp_guard_map_insert_failures_total counter\n\
         xdp_guard_map_insert_failures_total {}\n\n\
         # HELP xdp_guard_tcp_syn_packets_total Total TCP SYN packets inspected\n\
         # TYPE xdp_guard_tcp_syn_packets_total counter\n\
         xdp_guard_tcp_syn_packets_total {}\n\n\
         # HELP xdp_guard_tcp_syn_drops_total Total TCP SYN flood packets dropped\n\
         # TYPE xdp_guard_tcp_syn_drops_total counter\n\
         xdp_guard_tcp_syn_drops_total {}\n\n\
         # HELP xdp_guard_udp_reflection_drops_total Total UDP amplification reflection packets dropped\n\
         # TYPE xdp_guard_udp_reflection_drops_total counter\n\
         xdp_guard_udp_reflection_drops_total {}\n\n\
         # HELP xdp_guard_ipv6_subnet_drops_total Total IPv6 /64 subnet aggregate rate limit drops\n\
         # TYPE xdp_guard_ipv6_subnet_drops_total counter\n\
         xdp_guard_ipv6_subnet_drops_total {}\n\n\
         # HELP xdp_guard_ipv6_per_ip_drops_total Total IPv6 /128 per-address rate limit drops\n\
         # TYPE xdp_guard_ipv6_per_ip_drops_total counter\n\
         xdp_guard_ipv6_per_ip_drops_total {}\n\n\
         # HELP xdp_guard_ipv6_blocklist_drops_total Total IPv6 blocklist drops\n\
         # TYPE xdp_guard_ipv6_blocklist_drops_total counter\n\
         xdp_guard_ipv6_blocklist_drops_total {}\n\n\
         # HELP xdp_guard_icmpv6_flood_drops_total Total ICMPv6 echo-request flood drops\n\
         # TYPE xdp_guard_icmpv6_flood_drops_total counter\n\
         xdp_guard_icmpv6_flood_drops_total {}\n\n\
         # HELP xdp_guard_drop_ratio_percent Instantaneous packet drop ratio percentage\n\
         # TYPE xdp_guard_drop_ratio_percent gauge\n\
         xdp_guard_drop_ratio_percent {:.2}\n",
        stats.passed_packets,
        stats.passed_bytes,
        stats.dropped_packets,
        stats.dropped_bytes,
        stats.admission_drops,
        stats.subnet_drops,
        stats.map_insert_failures,
        stats.tcp_syn_packets,
        stats.tcp_syn_drops,
        stats.udp_reflection_drops,
        stats.ipv6_subnet_drops,
        stats.ipv6_per_ip_drops,
        stats.ipv6_blocklist_drops,
        stats.icmpv6_flood_drops,
        ratio
    )
}

fn aggregate_per_cpu_stats(array: &PerCpuArray<MapData, PacketStats>) -> Option<PacketStats> {
    let per_cpu = array.get(&0, 0).ok()?;
    let mut total = PacketStats::default();
    for s in per_cpu.iter() {
        total.passed_packets += s.passed_packets;
        total.passed_bytes += s.passed_bytes;
        total.dropped_packets += s.dropped_packets;
        total.dropped_bytes += s.dropped_bytes;
        total.map_insert_failures += s.map_insert_failures;
        total.admission_drops += s.admission_drops;
        total.subnet_drops += s.subnet_drops;
        total.tcp_syn_packets += s.tcp_syn_packets;
        total.tcp_syn_drops += s.tcp_syn_drops;
        total.udp_reflection_drops += s.udp_reflection_drops;
        total.ipv6_subnet_drops += s.ipv6_subnet_drops;
        total.ipv6_per_ip_drops += s.ipv6_per_ip_drops;
        total.ipv6_blocklist_drops += s.ipv6_blocklist_drops;
        total.icmpv6_flood_drops += s.icmpv6_flood_drops;
    }
    Some(total)
}

async fn monitor_stats_loop(array: PerCpuArray<MapData, PacketStats>) -> Result<()> {
    println!(
        "{:<8} | {:<18} | {:<18} | {:<9} | {:<8} | {:<9} | {:<9} | {:<10} | {:<8}",
        "TIME",
        "PASSED",
        "DROPPED",
        "ADM DROPS",
        "SUBNET",
        "SYN DROPS",
        "UDP DROPS",
        "IPv6 SUB",
        "RATIO"
    );
    println!("----------------------------------------------------------------------------------------------------------------------------");

    let mut last_dropped = 0;
    let mut last_passed = 0;

    loop {
        if let Some(stats) = aggregate_per_cpu_stats(&array) {
            let delta_passed = stats.passed_packets.saturating_sub(last_passed);
            let delta_dropped = stats.dropped_packets.saturating_sub(last_dropped);
            let total = delta_passed + delta_dropped;
            let ratio = if total > 0 {
                (delta_dropped as f64 / total as f64) * 100.0
            } else {
                0.0
            };

            println!(
                "{} | P: {:<6} ({:<5}) | D: {:<6} ({:<5}) | Adm: {:<4} | Sub: {:<4} | SYN: {:<4} | UDP: {:<4} | v6S: {:<4} | {:.2}%",
                chrono::Local::now().format("%H:%M:%S"),
                delta_passed,
                ByteSize::b(stats.passed_bytes),
                delta_dropped,
                ByteSize::b(stats.dropped_bytes),
                stats.admission_drops,
                stats.subnet_drops,
                stats.tcp_syn_drops,
                stats.udp_reflection_drops,
                stats.ipv6_subnet_drops,
                ratio
            );

            last_passed = stats.passed_packets;
            last_dropped = stats.dropped_packets;
        }
        sleep(Duration::from_secs(1)).await;
    }
}

async fn monitor_live_stats(stats_path: &str) -> Result<()> {
    println!(
        "{:<8} | {:<18} | {:<18} | {:<9} | {:<8} | {:<9} | {:<9} | {:<10} | {:<8}",
        "TIME",
        "PASSED",
        "DROPPED",
        "ADM DROPS",
        "SUBNET",
        "SYN DROPS",
        "UDP DROPS",
        "IPv6 SUB",
        "RATIO"
    );
    println!("----------------------------------------------------------------------------------------------------------------------------");

    #[cfg(target_os = "linux")]
    {
        if Path::new(stats_path).exists() {
            let map_data = MapData::from_pin(stats_path)?;
            let map = Map::PerCpuArray(map_data);
            let array = PerCpuArray::<MapData, PacketStats>::try_from(map)?;
            monitor_stats_loop(array).await?;
        } else {
            eprintln!(
                "[-] Pinned stats map not found at {}. Is xdp-guard running?",
                stats_path
            );
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        println!(
            "[i] Reading kernel telemetry requires Linux bpffs mounted at {}",
            stats_path
        );
    }

    Ok(())
}

/// Max consecutive undersized/garbage ring buffer records before `monitor` gives up.
/// A healthy kernel program only ever writes full `SecurityEvent` records, so a long run of
/// anything else means the shared consumer position is corrupt and continuing would just spin.
const MAX_INVALID_RING_STREAK: u32 = 4096;

/// Lock file path used to keep a single `monitor` consumer per pin path.
fn monitor_lock_path(pin_path: &str, dir: &Path) -> std::path::PathBuf {
    let tag: String = pin_path
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    dir.join(format!("xdp-guard-monitor{}.lock", tag))
}

/// Takes an exclusive advisory lock so only one process reads the events ring buffer.
///
/// Aya caches the consumer position per reader and writes it back to the position page that all
/// readers share. Two concurrent readers therefore overwrite each other's position; observed
/// effect: one reader spins re-printing old events and the kernel stops accepting new ones
/// (ring looks full), silently killing the event log until xdp-guard is re-attached.
#[cfg(target_os = "linux")]
fn acquire_monitor_lock(pin_path: &str) -> Result<std::fs::File> {
    use std::fs::{OpenOptions, TryLockError};

    let mut last_err = None;
    for dir in [Path::new("/run"), std::env::temp_dir().as_path()] {
        let lock_path = monitor_lock_path(pin_path, dir);
        let file = match OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
        {
            Ok(f) => f,
            Err(e) => {
                last_err = Some(anyhow::Error::new(e).context(format!(
                    "cannot open monitor lock file {}",
                    lock_path.display()
                )));
                continue;
            }
        };
        return match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => Err(anyhow::anyhow!(
                "another `xdp-guard monitor` is already reading the event ring buffer (lock: {}). \
Running two readers corrupts the ring buffer position and stops event delivery. \
Use `tail -f` on the event log file (e.g. /var/log/xdp-guard-events.jsonl) instead.",
                lock_path.display()
            )),
            Err(TryLockError::Error(e)) => Err(anyhow::Error::new(e)
                .context(format!("cannot lock {}", lock_path.display()))),
        };
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no usable directory for monitor lock")))
}

/// Streams real-time forensic security incident events from kernel BPF RingBuffer.
async fn monitor_security_events(pin_path: &str, json: bool, count: u64) -> Result<()> {
    println!(
        "{}",
        "=====================================================".cyan()
    );
    println!(
        "  {} - Live Forensic Security Event Stream",
        "XDP-GUARD".bold().green()
    );
    println!("  Kernel BPF RingBuffer | Drop Telemetry & Forensics");
    println!(
        "{}",
        "=====================================================".cyan()
    );

    #[cfg(target_os = "linux")]
    {
        let ringbuf_path = format!("{}/events", pin_path);
        if !Path::new(&ringbuf_path).exists() {
            eprintln!(
                "[-] Error: Events ring buffer not found at {}. Is xdp-guard attached?",
                ringbuf_path
            );
            return Ok(());
        }

        // Must be taken before the ring buffer is opened and held until the function returns.
        let _monitor_lock = acquire_monitor_lock(pin_path)?;

        let map_data = MapData::from_pin(&ringbuf_path)?;
        let map = Map::RingBuf(map_data);
        let mut ring_buf = aya::maps::RingBuf::<MapData>::try_from(map)?;

        let mut events_seen = 0u64;
        let mut invalid_streak = 0u32;
        loop {
            while let Some(item) = ring_buf.next() {
                if item.len() < std::mem::size_of::<SecurityEvent>() {
                    invalid_streak += 1;
                    if invalid_streak > MAX_INVALID_RING_STREAK {
                        anyhow::bail!(
                            "event ring buffer position looks corrupt ({} consecutive invalid records). \
Restart xdp-guard to re-create the ring buffer; make sure only one `monitor` reader runs.",
                            invalid_streak
                        );
                    }
                    continue;
                }
                invalid_streak = 0;
                {
                    let event: SecurityEvent =
                        bytemuck::pod_read_unaligned(&item[..std::mem::size_of::<SecurityEvent>()]);
                    let src_ip_str = if event.ip_version == 4 {
                        format!(
                            "{}.{}.{}.{}",
                            event.src_ip[0], event.src_ip[1], event.src_ip[2], event.src_ip[3]
                        )
                    } else {
                        std::net::Ipv6Addr::from(event.src_ip).to_string()
                    };
                    let proto_str = match event.protocol {
                        6 => "TCP",
                        17 => "UDP",
                        58 => "ICMPv6",
                        _ => "OTHER",
                    };
                    let reason_str = drop_reasons::as_str(event.drop_reason);

                    if json {
                        println!(
                            "{{\"timestamp_ns\":{},\"src_ip\":\"{}\",\"src_port\":{},\"dst_port\":{},\"proto\":\"{}\",\"drop_reason\":\"{}\",\"packet_len\":{}}}",
                            event.timestamp_ns, src_ip_str, event.src_port, event.dst_port, proto_str, reason_str, event.packet_len
                        );
                    } else {
                        let dt = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
                        println!(
                            "[{}] {} Drop: {:<20} | Flow: {}:{} -> :{} ({}) | Wire: {} bytes",
                            dt,
                            "[INCIDENT]".red().bold(),
                            reason_str.yellow().bold(),
                            src_ip_str,
                            event.src_port,
                            event.dst_port,
                            proto_str.cyan(),
                            event.packet_len
                        );
                    }

                    events_seen += 1;
                    if count > 0 && events_seen >= count {
                        return Ok(());
                    }
                }
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        println!("[SIM] Security incident ring buffer listener ready. (Active on Linux kernel).");
        let _ = (pin_path, json, count);
        Ok(())
    }
}

/// Dynamic rate-limit threshold auto-tuning daemon.
async fn run_adaptive_tuner(
    pin_path: &str,
    interval_secs: u64,
    multiplier: f32,
    min_pps: u64,
    max_pps: u64,
) -> Result<()> {
    println!(
        "{}",
        "=====================================================".cyan()
    );
    println!(
        "  {} - Adaptive Rate-Limit Auto-Tuning Daemon",
        "XDP-GUARD".bold().green()
    );
    println!("  Dynamic BPF Map Auto-Tuning | EWMA Baseline Tracking");
    println!(
        "  Interval: {}s | Multiplier: {:.1}x | Floor: {} pps | Ceiling: {} pps",
        interval_secs, multiplier, min_pps, max_pps
    );
    println!(
        "{}",
        "=====================================================".cyan()
    );

    #[cfg(target_os = "linux")]
    {
        let stats_path = format!("{}/stats", pin_path);
        let config_path = format!("{}/adaptive_config", pin_path);

        if !Path::new(&stats_path).exists() {
            eprintln!(
                "[-] Error: stats map not found at {}. Is xdp-guard attached?",
                stats_path
            );
            return Ok(());
        }

        let mut last_total_packets = if let Ok(md) = MapData::from_pin(&stats_path) {
            PerCpuArray::<MapData, PacketStats>::try_from(Map::PerCpuArray(md))
                .ok()
                .and_then(|arr| aggregate_per_cpu_stats(&arr))
                .map(|s| s.passed_packets + s.dropped_packets)
                .unwrap_or(0)
        } else {
            0
        };
        let mut last_check = std::time::Instant::now();
        let mut baseline_pps: Option<u64> = None;

        loop {
            sleep(Duration::from_secs(interval_secs)).await;

            let elapsed = last_check.elapsed().as_secs_f64();
            last_check = std::time::Instant::now();

            if let Ok(map_data) = MapData::from_pin(&stats_path) {
                let stats_array =
                    PerCpuArray::<MapData, PacketStats>::try_from(Map::PerCpuArray(map_data))?;
                if let Some(stats) = aggregate_per_cpu_stats(&stats_array) {
                    let total_now = stats.passed_packets + stats.dropped_packets;
                    let diff = total_now.saturating_sub(last_total_packets);
                    last_total_packets = total_now;

                    let current_pps = if elapsed > 0.0 {
                        (diff as f64 / elapsed).round() as u64
                    } else {
                        0
                    };

                    let base = match baseline_pps {
                        None => {
                            let init = current_pps.max(1);
                            baseline_pps = Some(init);
                            init
                        }
                        Some(prev) => {
                            // Slowly adapt EWMA baseline only when not surging above trigger
                            let next = if (current_pps as f64) <= (prev as f64) * (multiplier as f64) {
                                ((prev as f64) * 0.8 + (current_pps as f64) * 0.2).round() as u64
                            } else {
                                prev
                            }
                            .max(1);
                            baseline_pps = Some(next);
                            next
                        }
                    };

                    let tuned = AdaptiveConfig::compute_tightened(
                        current_pps,
                        base,
                        multiplier,
                        min_pps,
                        max_pps,
                    );

                    println!(
                        "[{}] Host: {} pps (Baseline: {} pps) -> Per-IP Limit: {} pps (Burst: {}, Refill: {}ns)",
                        chrono::Local::now().format("%H:%M:%S"),
                        current_pps.to_string().cyan(),
                        base.to_string().yellow(),
                        (1_000_000_000 / tuned.per_ip_refill_ns).to_string().green().bold(),
                        tuned.per_ip_capacity,
                        tuned.per_ip_refill_ns
                    );

                    if Path::new(&config_path).exists() {
                        if let Ok(cfg_map_data) = MapData::from_pin(&config_path) {
                            let mut cfg_array = Array::<MapData, AdaptiveConfig>::try_from(
                                Map::Array(cfg_map_data),
                            )?;
                            let _ = cfg_array.set(0, tuned, 0);
                        }
                    }
                }
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        println!("[SIM] Adaptive auto-tuning engine configured.");
        let _ = (pin_path, interval_secs, multiplier, min_pps, max_pps);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CidrTarget {
    V4(Ipv4Addr, u32),
    V6(Ipv6Addr, u32),
}

fn parse_cidr(input: &str) -> Result<CidrTarget> {
    if let Some((ip_str, prefix_str)) = input.split_once('/') {
        let addr: IpAddr = ip_str
            .parse()
            .with_context(|| format!("Invalid IP address in CIDR: {}", input))?;
        let prefix: u32 = prefix_str
            .parse()
            .with_context(|| format!("Invalid CIDR prefix length: {}", input))?;
        match addr {
            IpAddr::V4(v4) if prefix <= 32 => Ok(CidrTarget::V4(v4, prefix)),
            IpAddr::V6(v6) if prefix <= 128 => Ok(CidrTarget::V6(v6, prefix)),
            _ => anyhow::bail!("CIDR prefix out of range: {}", input),
        }
    } else {
        let addr: IpAddr = input
            .parse()
            .with_context(|| format!("Invalid IP address: {}", input))?;
        match addr {
            IpAddr::V4(v4) => Ok(CidrTarget::V4(v4, 32)),
            IpAddr::V6(v6) => Ok(CidrTarget::V6(v6, 128)),
        }
    }
}

fn is_rule_expired(rule: &RuleValue, now_unix: u64) -> bool {
    rule.ttl_secs > 0 && now_unix >= rule.created_at.saturating_add(rule.ttl_secs)
}

#[cfg(target_os = "linux")]
fn load_ebpf_program(ebpf_path: &str) -> Result<Ebpf> {
    if ebpf_path == DEFAULT_EBPF_PATH {
        #[cfg(has_embedded_ebpf)]
        {
            let bytes = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp-guard-ebpf"));
            println!(
                "[+] Loading embedded eBPF bytecode ({} bytes) into Linux kernel...",
                bytes.len()
            );
            return Ebpf::load(bytes).context("Failed to load embedded eBPF program into kernel");
        }
    }

    if Path::new(ebpf_path).exists() {
        println!(
            "Loading eBPF bytecode from {} into Linux kernel...",
            ebpf_path
        );
        let data = std::fs::read(ebpf_path)
            .with_context(|| format!("Failed to read eBPF binary from {}", ebpf_path))?;
        println!("[+] eBPF binary loaded into memory ({} bytes)", data.len());
        return Ebpf::load(&data).context("Failed to load eBPF program into kernel");
    }

    anyhow::bail!(
        "eBPF bytecode not found at {} and no embedded ELF was compiled in. Run `cargo xtask build-ebpf` or pass `--ebpf-path`.",
        ebpf_path
    )
}

#[cfg(target_os = "linux")]
fn sweep_lpm_blocklist<K: aya::Pod>(path: &str, now_unix: u64) {
    if let Ok(md) = MapData::from_pin(path) {
        if let Ok(mut trie) = LpmTrie::<MapData, K, RuleValue>::try_from(Map::LpmTrie(md)) {
            let expired: Vec<LpmKey<K>> = trie
                .iter()
                .filter_map(|item| item.ok())
                .filter(|(_, rule)| is_rule_expired(rule, now_unix))
                .map(|(k, _)| k)
                .collect();
            for k in expired {
                let _ = trie.remove(&k);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn sweep_expired_blocklist_entries(pin_path: &str) {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if let Ok(md) = MapData::from_pin(format!("{}/blocklist", pin_path)) {
        if let Ok(mut map) = HashMap::<MapData, u32, RuleValue>::try_from(Map::HashMap(md)) {
            let expired: Vec<u32> = map
                .iter()
                .filter_map(|item| item.ok())
                .filter(|(_, rule)| is_rule_expired(rule, now_unix))
                .map(|(k, _)| k)
                .collect();
            for k in expired {
                let _ = map.remove(&k);
            }
        }
    }

    if let Ok(md6) = MapData::from_pin(format!("{}/blocklist_v6", pin_path)) {
        if let Ok(mut map6) =
            HashMap::<MapData, [u8; 16], RuleValue>::try_from(Map::HashMap(md6))
        {
            let expired6: Vec<[u8; 16]> = map6
                .iter()
                .filter_map(|item| item.ok())
                .filter(|(_, rule)| is_rule_expired(rule, now_unix))
                .map(|(k, _)| k)
                .collect();
            for k in expired6 {
                let _ = map6.remove(&k);
            }
        }
    }

    sweep_lpm_blocklist::<u32>(&format!("{}/cidr_blocklist_v4", pin_path), now_unix);
    sweep_lpm_blocklist::<[u8; 16]>(&format!("{}/cidr_blocklist_v6", pin_path), now_unix);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn test_monitor_lock_is_exclusive() {
        let pin = format!("/tmp/xdp-guard-test-pin-{}", std::process::id());
        let first = acquire_monitor_lock(&pin).expect("first reader gets the lock");
        let second = acquire_monitor_lock(&pin);
        assert!(second.is_err(), "second reader must be refused");
        assert!(second.unwrap_err().to_string().contains("already reading"));
        drop(first);
        assert!(
            acquire_monitor_lock(&pin).is_ok(),
            "lock is released when the first reader exits"
        );
        let _ = std::fs::remove_file(monitor_lock_path(&pin, Path::new("/run")));
        let _ = std::fs::remove_file(monitor_lock_path(&pin, &std::env::temp_dir()));
    }

    #[test]
    fn test_monitor_lock_path_is_per_pin_path() {
        let a = monitor_lock_path("/sys/fs/bpf/xdp_guard", Path::new("/run"));
        let b = monitor_lock_path("/sys/fs/bpf/other", Path::new("/run"));
        assert_ne!(a, b);
        assert!(a.to_string_lossy().starts_with("/run/xdp-guard-monitor"));
        assert!(!a.to_string_lossy()[5..].contains('/'));
    }

    #[test]
    fn test_parse_cidr_v4_and_v6() {
        assert_eq!(
            parse_cidr("192.0.2.0/24").unwrap(),
            CidrTarget::V4("192.0.2.0".parse().unwrap(), 24)
        );
        assert_eq!(
            parse_cidr("10.10.0.2").unwrap(),
            CidrTarget::V4("10.10.0.2".parse().unwrap(), 32)
        );
        assert_eq!(
            parse_cidr("2001:db8::/32").unwrap(),
            CidrTarget::V6("2001:db8::".parse().unwrap(), 32)
        );
        assert!(parse_cidr("192.0.2.0/33").is_err());
        assert!(parse_cidr("2001:db8::/129").is_err());
    }

    #[test]
    fn test_rule_ttl_expiration() {
        let perm = RuleValue { action: 1, _pad: 0, created_at: 100, ttl_secs: 0 };
        assert!(!is_rule_expired(&perm, 99999));

        let temp = RuleValue { action: 1, _pad: 0, created_at: 100, ttl_secs: 60 };
        assert!(!is_rule_expired(&temp, 159));
        assert!(is_rule_expired(&temp, 160));
    }
}

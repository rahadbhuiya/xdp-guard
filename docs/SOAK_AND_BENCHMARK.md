# Soak & Benchmark Runbook

CI verifies that `xdp-guard` compiles, passes the verifier, and drops packets on a `veth` pair. Before enabling `enforce` mode on production hosts, run through the phases below in order.

| Phase | Scope | Duration | Deliverable |
|-------|-------|----------|-------------|
| 0 | Out-of-band access, allowlist, dead-man switch | 30 min | Safe rollback path |
| 1 | `--monitor-only` soak on production traffic | 7-14 days | False-positive review |
| 2 | Hardware lab benchmark (`pktgen` / TRex) | 1-2 days | ns/pkt and Mpps table |
| 3 | Failure & robustness checks | 1 day | Behavior under churn/restarts |
| 4 | Kernel & NIC driver matrix | 1 day | Verified kernel/driver list |
| 5 | Go / no-go review | 1 hour | Rollout sign-off |

---

## Phase 0: Safety Net

1. **Out-of-band access:** Keep serial console, IPMI/iDRAC, or an unfiltered management NIC available before attaching on a remote host.
2. **Allowlist management and infrastructure ranges first:**
   ```bash
   sudo xdp-guard allow 203.0.113.10
   sudo xdp-guard allow 198.51.100.0/24
   ```
3. **Dead-man switch before the first `enforce` test:**
   ```bash
   sudo systemd-run --unit=xdpguard-deadman --on-active=10m \
        /usr/local/bin/xdp-guard set-mode monitor
   # Cancel once connectivity is confirmed:
   sudo systemctl stop xdpguard-deadman.timer
   ```
4. **Kill switches:**
   - Soft rollback (keep telemetry, stop dropping): `xdp-guard set-mode monitor`
   - Hard detach: `xdp-guard detach --iface eth0`

---

## Phase 1: Monitor-Only Soak (7-14 Days)

**Shortcut:** `scripts/soak-start.sh` automates Phase 0 + the setup below (always starts in `--monitor-only`):

```bash
sudo scripts/soak-start.sh start -i eth0 -a 198.51.100.0/24
sudo scripts/soak-start.sh status
sudo scripts/soak-start.sh enforce -m 10   # arms dead-man switch, then sets enforce
sudo scripts/soak-start.sh stop -i eth0
```

Run in `--monitor-only` so `xdp-guard` logs and counts what it would drop without dropping real traffic.

### Systemd Units

```ini
# /etc/systemd/system/xdp-guard.service
[Unit]
Description=xdp-guard (canary, monitor-only)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/xdp-guard attach --iface eth0 --mode skb --monitor-only
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
```

```ini
# /etc/systemd/system/xdp-guard-exporter.service
[Unit]
Description=xdp-guard metrics exporter
After=xdp-guard.service

[Service]
ExecStart=/usr/local/bin/xdp-guard exporter --listen 127.0.0.1:9184
Restart=always

[Install]
WantedBy=multi-user.target
```

Because the XDP link is bound to the `attach` process, restarting `xdp-guard.service` leaves a brief unfiltered window (measured in Phase 3, R4). Start with `--mode skb` and switch to `--mode drv` only after confirming native XDP support on the NIC driver.

### Telemetry Collection

**Only one process may read the event ring buffer.** The `xdp-guard-events` unit is that reader. Do not run `xdp-guard monitor` by hand while it is running: use `tail -f /var/log/xdp-guard-events.jsonl`. (Two readers corrupt the shared consumer position, the kernel then stops accepting events, and the log silently stops growing until `systemctl restart xdp-guard`. Newer builds refuse to start a second `monitor`.) Sanity check: `soak-start.sh status` prints would-drop packets next to events logged; the two should grow together.

```bash
sudo xdp-guard monitor --json | grep --line-buffered '^{' >> /var/log/xdp-guard-events.jsonl
```

Event fields: `timestamp_ns`, `src_ip`, `src_port`, `dst_port`, `proto`, `drop_reason`, `packet_len`.
Drop reasons: `BLOCKLIST`, `PER_IP_RATE_LIMIT`, `SUBNET_RATE_LIMIT`, `TCP_SYN_FLOOD`, `UDP_REFLECTION`, `ADMISSION_EXHAUSTION`, `IPV6_ICMPV6_FLOOD`, `IPV6_EXT_HDR_EVASION`.

Scrape `http://127.0.0.1:9184/metrics` (all counters end in `_total`):
`xdp_guard_packets_passed`, `xdp_guard_packets_dropped`, `xdp_guard_admission_drops`, `xdp_guard_subnet_drops`, `xdp_guard_tcp_syn_drops`, `xdp_guard_udp_reflection_drops`, `xdp_guard_ipv6_per_ip_drops`, `xdp_guard_ipv6_subnet_drops`, `xdp_guard_icmpv6_flood_drops`, `xdp_guard_map_insert_failures`.
Alert on `rate()` of these counters rather than `drop_ratio_percent` (which is a lifetime average). Also record baseline host PPS, per-core CPU, and application p99 latency before and after attaching.

### Daily Event Review

```bash
jq -r .drop_reason /var/log/xdp-guard-events.jsonl | sort | uniq -c | sort -rn
jq -r '[.drop_reason,.src_ip] | @tsv' /var/log/xdp-guard-events.jsonl | sort | uniq -c | sort -rn | head -50
jq -r .src_ip /var/log/xdp-guard-events.jsonl | sort -u | grep -Fxf known_good.txt
```

Common false-positive sources to check:
- `UDP_REFLECTION`: large DNS/CLDAP responses from legitimate resolvers (ports 53/389) — allowlist your resolvers.
- `PER_IP_RATE_LIMIT` / `SUBNET_RATE_LIMIT`: NAT/CGNAT gateways, corporate egress IPs, load balancers, health checks.
- `ADMISSION_EXHAUSTION`: spikes during deploys or traffic bursts (the admission bucket is global).
- `TCP_SYN_FLOOD`: health checkers or aggressive client retry loops.
- `IPV6_ICMPV6_FLOOD`: Neighbor Discovery / Router Advertisements from gateways must never be dropped.
- `IPV6_EXT_HDR_EVASION`: should be near zero on normal traffic.

**Exit criterion:** Every event from a known-good source is explained and resolved (allowlist or threshold adjustment), with 3 consecutive clean days.

---

## Phase 2: Lab Benchmark

Use two physical hosts connected back-to-back (generator -> DUT). `veth` pairs are fine for functional checks, not Mpps measurements. Use kernel `pktgen` (`IPSRC_RND`, `UDPSRC_RND`) or TRex.

Enable kernel BPF runtime stats on the DUT to measure ns/packet directly:

```bash
sudo sysctl -w kernel.bpf_stats_enabled=1
sudo bpftool prog show name xdp_guard_filter
```

Monitor `mpstat -P ALL 1`, `ethtool -S <nic>`, and `xdp-guard stats`. Run at 64B, 512B, and 1500B with 1 RX queue and full RSS, in both `--mode skb` and `--mode drv`:

| ID | Config | Traffic | Target Path |
|----|--------|---------|-------------|
| B0 | no XDP | UDP, multi-flow | Baseline host stack ceiling |
| B1 | monitor-only | same as B0 | Pass-all filter overhead |
| B2 | enforce | same as B0, below per-IP limit | Normal pass path |
| B3 | enforce | single source IP above limit | Per-IP drop path |
| B4 | enforce | random-source IPv4 UDP | Admission + LRU churn |
| B5 | enforce | random-source IPv4 TCP ACK flood | ACK limiter path |
| B6 | enforce | random-source TCP SYN flood | SYN limiter path |
| B7 | enforce | UDP src port 53, >1232B | Reflection rule |
| B8 | enforce | random-source IPv6 | IPv6 path |
| B9 | enforce | IPv6 with 1..5 chained ext headers | Ext-header walk + evasion drop |
| B10 | enforce | `/32` hash block vs. `/24` LPM block | Blocklist lookup cost |

Record zero-loss Mpps, per-core CPU %, avg ns/pkt from `bpftool`, and any `dmesg` warnings:

| ID | Pkt Size | Queues | Mode | Mpps (zero-loss) | CPU % | ns/pkt | Notes |
|----|----------|--------|------|------------------|-------|--------|-------|
| B0 |          |        |      |                  |       |        |       |

---

## Phase 3: Failure & Robustness Checks

| ID | Test | Purpose | Pass Criterion |
|----|------|---------|----------------|
| R1 | Attach under live load (`iperf3 -P 64` or `wrk`) | Existing flows hit ACK admission on first packet post-attach | No prolonged stall; retransmits recover within a few seconds |
| R2 | Spoofed ACK/UDP flood alongside legit `curl` loop | Global admission budget contention | Acceptable new-connection success rate (or document limit) |
| R3 | Exceed LRU `max_entries` with an active long-lived flow | Evicted flow re-enters admission | Flow survives without reset |
| R4 | `systemctl restart xdp-guard` during active flood from blocked IP | Measure link-restart gap | Unfiltered window is measured and acceptable |
| R5 | Flip `set-mode enforce` / `set-mode monitor` under load | Runtime mode switch | Zero drop for legitimate flows, immediate effect |
| R6 | Run `sync-feeds` with live feeds and inspect map utilization | Map headroom & sweeper cost | `xdp_guard_map_insert_failures_total == 0` |
| R7 | Insert thousands of `--ttl 60` CIDR entries | Sweeper CPU & expiry timing | Entries expire on schedule without CPU spike |
| R8 | 100x `attach` / `detach` loop | Resource/FD/map leaks | `bpftool map show \| wc -l` and open FDs remain flat |
| R9 | `ip -6 neigh flush` + gateway ping during IPv6 flood | IPv6 Neighbor Discovery survivability | Gateway remains reachable throughout |
| R10 | Accidentally block own mgmt IP and recover via Phase 0 kill switches | Validate lockout recovery | Access restored without physical console |

---

## Phase 4: Kernel & NIC Matrix

Run `test_xdp_guard.sh` plus B2/B3 on:
- Minimum supported kernel (5.8+ required for BPF RingBuffer)
- Target LTS kernels (e.g., 5.15, 6.1, 6.6/6.8)

Verify `--mode drv` explicitly in attach logs (`hw -> drv -> skb` falls back to `skb` if a driver lacks native XDP).

---

## Phase 5: Go / No-Go Checklist

- [ ] Phase 0 safety net verified (R10 passed)
- [ ] 7-14 day soak completed with 3 clean trailing days
- [ ] Management, monitoring, load-balancer, and DNS resolver ranges allowlisted
- [ ] B0-B10 measurements recorded and within CPU/latency budget
- [ ] R1, R2, R4, R9 reviewed (R9 failure is a hard blocker)
- [ ] Target kernel and NIC driver matrix tested
- [ ] Exporter bound to `127.0.0.1` (or firewalled) with alerts on `xdp_guard_map_insert_failures_total`
- [ ] Rollout staged: 1 host -> 10% -> fleet, using `set-mode monitor` as the fast rollback

*Note: Host-level XDP cannot mitigate volumetric floods that saturate the upstream link before reaching the NIC; upstream scrubbing is still required for link-saturation attacks.*

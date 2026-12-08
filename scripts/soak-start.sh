#!/usr/bin/env bash
# Phase 0/1 helper for docs/SOAK_AND_BENCHMARK.md
#
#   sudo scripts/soak-start.sh start   -i eth0 [-a CIDR]... [--mode skb|drv]
#   sudo scripts/soak-start.sh status
#   sudo scripts/soak-start.sh enforce [-m MINUTES]     # arms dead-man switch, then flips to enforce
#   sudo scripts/soak-start.sh stop    -i eth0
#
# `start` NEVER drops traffic: it attaches with --monitor-only, allowlists your SSH client,
# default gateway(s) and any -a ranges, and installs systemd units for the attach process,
# the localhost metrics exporter and the JSON event log.
set -euo pipefail

BIN="${XDP_GUARD_BIN:-/usr/local/bin/xdp-guard}"
PIN="${XDP_GUARD_PIN:-/sys/fs/bpf/xdp_guard}"
EVENTS_LOG="${XDP_GUARD_EVENTS_LOG:-/var/log/xdp-guard-events.jsonl}"
UNIT_DIR=/etc/systemd/system
ALLOW_FILE=/etc/xdp-guard/allow.list

die()  { echo "error: $*" >&2; exit 1; }
info() { echo "[*] $*"; }

[ "$(id -u)" -eq 0 ] || die "run as root"
[ -x "$BIN" ] || die "$BIN not found (install first, or set XDP_GUARD_BIN)"
command -v systemctl >/dev/null || die "systemd required"

cmd="${1:-}"; [ -n "$cmd" ] && shift || true

IFACE=""; MODE="skb"; MINUTES=10; EXTRA_ALLOW=()
while [ $# -gt 0 ]; do
  case "$1" in
    -i|--iface)   IFACE="$2"; shift 2 ;;
    --mode)       MODE="$2"; shift 2 ;;
    -a|--allow)   EXTRA_ALLOW+=("$2"); shift 2 ;;
    -m|--minutes) MINUTES="$2"; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done

detect_allow_targets() {
  local t=()
  # Whoever is SSH'd in right now (SSH_CONNECTION="client_ip client_port server_ip server_port")
  if [ -n "${SSH_CONNECTION:-}" ]; then t+=("${SSH_CONNECTION%% *}"); fi
  # Default gateways (v4 + v6) so a mistake can't cut the host off from its own router
  while read -r gw; do [ -n "$gw" ] && t+=("$gw"); done < <(ip -4 route show default 2>/dev/null | awk '/via/ {for(i=1;i<=NF;i++) if($i=="via") print $(i+1)}')
  while read -r gw; do [ -n "$gw" ] && t+=("$gw"); done < <(ip -6 route show default 2>/dev/null | awk '/via/ {for(i=1;i<=NF;i++) if($i=="via") print $(i+1)}')
  t+=("${EXTRA_ALLOW[@]}")
  printf '%s\n' "${t[@]}" | awk 'NF' | sort -u
}

case "$cmd" in
start)
  [ -n "$IFACE" ] || die "need -i <iface>"
  ip link show "$IFACE" >/dev/null 2>&1 || die "interface $IFACE not found"
  [ "$MODE" = skb ] || [ "$MODE" = drv ] || die "--mode must be skb or drv"
  mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf

  info "Writing systemd units"
  cat > "$UNIT_DIR/xdp-guard.service" <<EOF
[Unit]
Description=xdp-guard (canary, monitor-only)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$BIN --pin-path $PIN attach --iface $IFACE --mode $MODE --monitor-only
ExecStartPost=/bin/sh -c 'sleep 2; [ -f $ALLOW_FILE ] && while read -r t; do $BIN --pin-path $PIN allow "\$\$t" || true; done < $ALLOW_FILE; true'
ExecStopPost=-$BIN --pin-path $PIN detach --iface $IFACE
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
  cat > "$UNIT_DIR/xdp-guard-exporter.service" <<EOF
[Unit]
Description=xdp-guard metrics exporter (localhost only)
After=xdp-guard.service
Requires=xdp-guard.service

[Service]
ExecStart=$BIN --pin-path $PIN exporter --listen 127.0.0.1:9184
Restart=always

[Install]
WantedBy=multi-user.target
EOF
  cat > "$UNIT_DIR/xdp-guard-events.service" <<EOF
[Unit]
Description=xdp-guard JSON event log
After=xdp-guard.service
Requires=xdp-guard.service

[Service]
ExecStart=/bin/sh -c '$BIN --pin-path $PIN monitor --json | grep --line-buffered "^{" >> $EVENTS_LOG'
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload

  info "Starting canary (monitor-only) on $IFACE, mode $MODE"
  systemctl enable --now xdp-guard.service

  for _ in $(seq 1 20); do [ -d "$PIN" ] && break; sleep 0.5; done
  [ -d "$PIN" ] || { journalctl -u xdp-guard -n 30 --no-pager; die "maps were not pinned at $PIN; attach failed (see log above)"; }

  info "Allowlisting management / gateway / extra ranges (saved to $ALLOW_FILE, re-applied on every service restart)"
  mkdir -p "$(dirname "$ALLOW_FILE")"
  detect_allow_targets > "$ALLOW_FILE"
  while read -r tgt; do
    [ -n "$tgt" ] || continue
    if "$BIN" --pin-path "$PIN" allow "$tgt"; then echo "    allowed $tgt"; else echo "    WARN: could not allow $tgt" >&2; fi
  done < "$ALLOW_FILE"

  systemctl enable --now xdp-guard-exporter.service xdp-guard-events.service
  info "Done. Mode is MONITOR-ONLY; nothing is being dropped."
  echo
  echo "Check:   sudo $0 status"
  echo "Events:  tail -f $EVENTS_LOG"
  echo "Metrics: curl -s http://127.0.0.1:9184/metrics | grep xdp_guard_"
  echo "Note: restarting xdp-guard.service leaves a short unfiltered gap (runbook R4)."
  ;;

status)
  systemctl --no-pager --lines=0 status xdp-guard xdp-guard-exporter xdp-guard-events 2>&1 | grep -E "●|Active:" || true
  echo
  "$BIN" --pin-path "$PIN" stats 2>&1 | head -5 &
  sp=$!; sleep 3; kill "$sp" 2>/dev/null || true; wait "$sp" 2>/dev/null || true
  echo
  drops=$(curl -s --max-time 2 http://127.0.0.1:9184/metrics 2>/dev/null | awk '/^xdp_guard_packets_dropped_total/ {print $2}')
  events=$(wc -l < "$EVENTS_LOG" 2>/dev/null || echo 0)
  restarts=$(systemctl show -p NRestarts --value xdp-guard-events 2>/dev/null || echo 0)
  since=$(systemctl show -p ActiveEnterTimestamp --value xdp-guard-events 2>/dev/null || true)
  up_s=-1
  [ -n "$since" ] && up_s=$(( $(date +%s) - $(date -d "$since" +%s 2>/dev/null || echo "$(date +%s)") ))
  echo "would-drop packets since last attach: ${drops:-n/a}   (counter resets on every attach/restart)"
  echo "events in log (all time, across restarts): ${events}"
  echo "events service: ${restarts:-0} restart(s) since systemd last reset it, running for ${up_s}s"
  # NRestarts is cumulative; only a recent (re)start means it may be crash-looping right now.
  if [ "${restarts:-0}" -gt 3 ] 2>/dev/null && [ "$up_s" -ge 0 ] && [ "$up_s" -lt 60 ]; then
    echo "WARN: events service restarted less than a minute ago and has restarted ${restarts} times."
    echo "      Usually another 'xdp-guard monitor' holds the reader lock:"
    echo "      sudo journalctl -u xdp-guard-events -n 10 --no-pager ; pgrep -a 'xdp-guard monitor'"
  fi
  echo "(Compare growth over time, not the totals: run status twice a minute apart while traffic flows;"
  echo " if would-drop grows but the log does not, the event ring is stuck: sudo systemctl restart xdp-guard)"
  echo
  [ -f "$EVENTS_LOG" ] && { echo "Top drop reasons so far:"; command -v jq >/dev/null && jq -r .drop_reason "$EVENTS_LOG" | sort | uniq -c | sort -rn | head; } || true
  ;;

enforce)
  info "Arming dead-man switch: monitor mode returns in ${MINUTES} min unless you cancel it"
  systemctl stop xdpguard-deadman.timer 2>/dev/null || true
  systemd-run --unit=xdpguard-deadman --on-active="${MINUTES}m" "$BIN" --pin-path "$PIN" set-mode monitor
  "$BIN" --pin-path "$PIN" set-mode enforce
  echo
  echo "ENFORCING. Test access from a NEW terminal now (ssh, your service, IPv6 gateway ping)."
  echo "Fine?   sudo systemctl stop xdpguard-deadman.timer   # keeps enforce"
  echo "Not OK? do nothing, or: sudo $BIN --pin-path $PIN set-mode monitor"
  echo "Note: the unit still starts with --monitor-only, so a service restart goes back to monitor."
  ;;

stop)
  [ -n "$IFACE" ] || die "need -i <iface>"
  systemctl disable --now xdp-guard-events.service xdp-guard-exporter.service xdp-guard.service 2>/dev/null || true
  "$BIN" --pin-path "$PIN" detach --iface "$IFACE" || true
  info "Detached from $IFACE"
  ;;

*)
  sed -n '2,10p' "$0"; exit 1 ;;
esac

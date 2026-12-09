#!/usr/bin/env bash
# Summarise an xdp-guard soak run as Markdown. Safe to run any time (read-only).
#   sudo scripts/soak-report.sh > soak-$(date +%F).md
# Run it once a day and keep the files: they are your soak evidence.
set -uo pipefail

EVENTS_LOG="${XDP_GUARD_EVENTS_LOG:-/var/log/xdp-guard-events.jsonl}"
METRICS_URL="${XDP_GUARD_METRICS_URL:-http://127.0.0.1:9184/metrics}"
BIN="${XDP_GUARD_BIN:-/usr/local/bin/xdp-guard}"

command -v jq >/dev/null || { echo "jq is required (sudo apt install jq)" >&2; exit 1; }

echo "# xdp-guard soak report"
echo
echo "- Generated: $(date -Is)"
echo "- Host: $(hostname), kernel $(uname -r), $(nproc) CPU(s)"
echo "- xdp-guard: $("$BIN" --version 2>/dev/null | head -1 || echo unknown)"
UNIT_EXEC=$(systemctl cat xdp-guard 2>/dev/null | awk -F= '/^ExecStart=/{print $2; exit}')
echo "- Command: \`${UNIT_EXEC:-unknown}\`"
since=$(systemctl show -p ActiveEnterTimestamp --value xdp-guard 2>/dev/null)
echo "- Attached since: ${since:-unknown}"
echo "- Events service restarts: $(systemctl show -p NRestarts --value xdp-guard-events 2>/dev/null || echo n/a)"
pid=$(systemctl show -p MainPID --value xdp-guard 2>/dev/null)
if [ -n "${pid:-}" ] && [ "$pid" != 0 ]; then
  echo "- xdp-guard process: $(ps -o etime=,cputime=,rss= -p "$pid" | awk '{printf "up %s, CPU time %s, RSS %d MB", $1, $2, $3/1024}')"
fi
echo
echo "> Monitor-only mode: \"dropped\" below means *would have been dropped*. Nothing was blocked."
echo
echo "## Counters (since last attach)"
echo
echo '```'
curl -s --max-time 3 "$METRICS_URL" 2>/dev/null | grep -E '^xdp_guard_[a-z_]+ ' || echo "exporter not reachable at $METRICS_URL"
echo '```'
echo

if [ ! -s "$EVENTS_LOG" ]; then
  echo "## Events"; echo; echo "No events in $EVENTS_LOG."; exit 0
fi

total=$(wc -l < "$EVENTS_LOG")
echo "## Events (all time in log: $total)"
echo
echo "### By reason"; echo '```'
jq -r .drop_reason "$EVENTS_LOG" | sort | uniq -c | sort -rn
echo '```'
echo "### Top 15 sources (reason, source)"; echo '```'
jq -r '[.drop_reason,.src_ip]|@tsv' "$EVENTS_LOG" | sort | uniq -c | sort -rn | head -15
echo '```'
echo "### Top 10 destination ports"; echo '```'
jq -r '[.proto,.dst_port]|@tsv' "$EVENTS_LOG" | sort | uniq -c | sort -rn | head -10
echo '```'
echo "### Packet size (bytes)"; echo '```'
jq -s '{min: (map(.packet_len)|min), avg: ((map(.packet_len)|add)/length|floor), max: (map(.packet_len)|max)}' "$EVENTS_LOG"
echo '```'
echo
echo "## Review notes (fill in by hand)"
echo
echo "- Known-good sources seen above (resolvers, load balancers, monitoring, CGNAT): "
echo "- Confirmed false positives and the fix (allowlist / limit change): "
echo "- Anything unexplained: "

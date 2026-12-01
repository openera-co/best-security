#!/usr/bin/env bash
# End-to-end self-patching loop, all on localhost:
#   vuln app (:9000)  <--  shield (:8080)  <--  test harness
#   misses -> learner -> new rules -> shield hot-reloads -> retest
#
# Usage: ./run_loop.sh [rounds]   (default 3)
set -euo pipefail
cd "$(dirname "$0")"
ROUNDS="${1:-3}"
mkdir -p logs findings

cleanup() { kill "${VULN_PID:-0}" "${SHIELD_PID:-0}" 2>/dev/null || true; }
trap cleanup EXIT

echo "== building shield =="
( cd shield && cargo build --release -q )

echo "== regenerating builtin rules =="
python3 rules/build_builtin_rules.py

echo "== starting vuln app (127.0.0.1:9000) =="
python3 lab/vulnapp.py --port 9000 &
VULN_PID=$!

echo "== starting shield (127.0.0.1:8080 -> 9000) =="
SHIELD_LISTEN=127.0.0.1:8080 SHIELD_UPSTREAM=http://127.0.0.1:9000 \
  SHIELD_RULES=rules/rules.json SHIELD_PROFILE=rules/profile.json \
  SHIELD_LOG=logs/events.jsonl SHIELD_THRESHOLD=5 \
  ./shield/target/release/shield &
SHIELD_PID=$!

# wait for both to accept connections
for _ in $(seq 1 50); do
  if curl -fsS -o /dev/null "http://127.0.0.1:8080/__shield/stats" 2>/dev/null; then break; fi
  sleep 0.1
done

: > findings/misses.jsonl
rm -f findings/.processed

for r in $(seq 1 "$ROUNDS"); do
  echo
  echo "############## ROUND $r ##############"
  python3 attacker/agent.py --shield http://127.0.0.1:8080 --direct http://127.0.0.1:9000 || true
  echo "---- learner ----"
  python3 learner/learn.py --once
  sleep 1   # let the shield hot-reload
done

echo
echo "== final shield stats =="
curl -fsS "http://127.0.0.1:8080/__shield/stats" | python3 -m json.tool

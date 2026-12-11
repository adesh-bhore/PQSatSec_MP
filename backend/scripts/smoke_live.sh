#!/usr/bin/env bash
# Live smoke of the v2 three-terminal demo over REAL UDP (spec §11).
set -u
cd "$(dirname "$0")/.."
RUN=smoke1
rm -rf "runs/$RUN"
python3 -m pqsatsec link --run-id $RUN > /tmp/link.log 2>&1 &
LINK=$!
python3 -m pqsatsec viz --run-id $RUN > /tmp/viz.log 2>&1 &
VIZ=$!
sleep 1.5

( echo "evs"; sleep 30; echo "obc status"; echo "fdir status"; echo "recovery"; echo "sec status"; echo "quit" ) \
  | timeout 65 python3 -m pqsatsec sat --run-id $RUN > /tmp/sat.out 2>&1 &
SAT=$!
sleep 1
( echo "sniff"; sleep 7; echo "cap"; sleep 1; echo "oracle escrow"; sleep 1; echo "entropy";
  sleep 2; echo "oracle decrypt 4"; sleep 2; echo "forge --downgrade"; sleep 2;
  echo "tamper 4 body --bit 12"; sleep 2; echo "flood --pps 300 --seconds 8"; sleep 14;
  echo "observe"; sleep 8; echo "probe old-session"; sleep 3; echo "recovery"; echo "loot"; echo "quit" ) \
  | timeout 85 python3 -m pqsatsec atk --run-id $RUN > /tmp/atk.out 2>&1 &
ATK=$!
sleep 2
( echo "sec session start --suite P2"; sleep 4; echo "sec status"; echo "tc send NOOP"; sleep 3;
  echo "tc list"; sleep 26; echo "tm show"; echo "recovery"; echo "trace $RUN"; echo "status"; echo "quit" ) \
  | timeout 80 python3 -m pqsatsec gs --run-id $RUN > /tmp/gs.out 2>&1 &
GS=$!

wait $SAT $GS $ATK 2>/dev/null
sleep 1
echo "=== viz api ==="; curl -s http://127.0.0.1:8080/api/events | python3 -c "import json,sys; e=json.load(sys.stdin); print('events:', len(e)); print(sorted({x['event_type'] for x in e}))"
kill $LINK $VIZ 2>/dev/null
echo SMOKE-DONE

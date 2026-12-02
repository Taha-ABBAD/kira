#!/bin/sh
# KIRA Tamarin analysis. Run from tamarin/: sh run.sh [outdir]
# Proves every lemma of every model in its own tamarin-prover process, with
# the heuristic and time limit listed below, and prints one result line per
# lemma. Tamarin 1.12.0 / Maude 3.5.1; KEM library from fetch_kemlib.sh.
# The results reported in the paper are in results/ (summary.txt).
set -u
OUT=${1:-results}
mkdir -p "$OUT"

# file  lemma  heuristic  timeout(s)  [extra flags]
JOBS='
kira_handshake.spthy executable_honest_run S 900
kira_handshake.spthy executable_self_session S 900
kira_handshake.spthy ske_secret C 900
kira_handshake.spthy kR_secret C 900
kira_handshake.spthy key_match C 900
kira_handshake.spthy sid_unique_per_role C 900
kira_handshake.spthy origin_partner_unique_responder C 900
kira_handshake.spthy origin_partner_unique_initiator C 900
kira_handshake_tb.spthy executable_honest_run s 900
kira_handshake_tb.spthy executable_self_session s 900
kira_handshake_tb.spthy kI_secret s 900
kira_handshake_tb.spthy auth_initiator s 900
kira_handshake_tb.spthy auth_responder s 3600
kira_handshake_tb.spthy secrecy_initiator s 900
kira_handshake_tb.spthy secrecy_responder s 900
kira_handshake_tb.spthy key_independence s 900
kira_handshake_tb.spthy key_independence_responder s 900
kira_handshake_tb.spthy f3_exception_needed s 900
kira_handshake_tb.spthy key_match s 900
kira_handshake_tb.spthy sid_implies_key s 900
kira_handshake_tb.spthy sid_unique_per_role s 900
kira_handshake_tb.spthy origin_partner_unique_responder s 900
kira_handshake_tb.spthy origin_partner_unique_initiator s 900
kira_reflection.spthy no_reflection_accept s 900
kira_reflection.spthy accept_reachable_with_corruption s 900
kira_reflection.spthy no_reflection_accept s 900 -D=NoIndex
kira_reflection.spthy accept_reachable_with_corruption s 900 -D=NoIndex
kira_ratchet.spthy executable_full_schedule S 900
kira_ratchet.spthy roots_agree_after_clean_rekey C 900
kira_ratchet.spthy fs_epoch0_record0 S 900
kira_ratchet.spthy fs_epoch0_record1 S 900
kira_ratchet.spthy fs_epoch1_record0 S 900
kira_ratchet.spthy pcs_epoch1_record0 S 1800
kira_ratchet.spthy pcs_epoch1_record1 S 1800
kira_ratchet.spthy desync_attack_witness C 900
'

echo "$JOBS" | while read -r F L H T X; do
  [ -n "${F:-}" ] || continue
  TAG=$(basename "$F" .spthy).$L${X:+.NoIndex}
  START=$(date +%s)
  # the KEM library's tactics are not used; only the built-in heuristics
  timeout "$T" tamarin-prover "$F" --prove="$L" --heuristic="$H" ${X:-} \
    --output="$OUT/$TAG.proof.spthy" > "$OUT/$TAG.log" 2>&1
  END=$(date +%s)
  RES=$(grep -E "^  $L \((all-traces|exists-trace)\)" "$OUT/$TAG.log" | sed 's/^ *//')
  [ -n "$RES" ] || RES="$L: no result within ${T}s"
  echo "$F ${X:-} [$H] $RES ($((END - START)) s)"
done | tee "$OUT/summary.txt"

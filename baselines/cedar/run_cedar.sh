#!/usr/bin/env bash
# Comparison with the Cedar policy engine (cedar-policy 4.16.0) as baseline A's
# decision point. Runs the same harness and workloads as the main evaluation for
# A (source interpreter), A with Cedar, and PNM-ABAC, then writes the table.
#
#   bash baselines/cedar/run_cedar.sh            full run (about 35-45 min)
#   QUICK=1 bash baselines/cedar/run_cedar.sh    short run that exercises every step
#
# Output: results/cedar/ (raw CSV), results/cedar/tables/ (LaTeX table, numbers).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
OUT=${OUT:-$ROOT/results/cedar}
mkdir -p "$OUT"
cd "$HERE"
cargo build --release 2>&1 | tail -1
cargo build --release --examples 2>&1 | tail -1
cargo test --release 2>&1 | grep -E "test result" | head -1
BIN=$HERE/target/release/pnm-cedar

{
  echo "date: $(date -Is)"
  echo "uname: $(uname -a)"
  echo "rustc: $(rustc --version)"
  echo "cedar-policy: $(grep -A1 'name = "cedar-policy"$' Cargo.lock | grep version | cut -d'"' -f2)"
  echo "nproc: $(nproc)"
  if grep -qi microsoft /proc/version 2>/dev/null; then echo "environment: WSL2 (lightweight VM)"; fi
  echo "filesystem of $OUT: $(df -T "$OUT" | tail -1 | awk '{print $2}')"
  free -h | head -2
  lscpu
} > "$OUT/machine.txt"

N=$(nproc)
TH=""; t=1
while [ $t -le "$N" ]; do TH="$TH,$t"; t=$((t*2)); done
case ",$TH," in *",$N,"*) ;; *) TH="$TH,$N";; esac
TH="${TH#,},$((2*N))"
echo "thread counts: $TH" | tee -a "$OUT/machine.txt"

Q=""; [ "${QUICK:-0}" = "1" ] && Q="--quick"
SYS=A,A-ext,C+
"$BIN" x1  $Q --out "$OUT"
"$BIN" e2  $Q --out "$OUT" --systems A,A-ext,C+,C+:d
"$BIN" e3  $Q --out "$OUT" --systems $SYS
"$BIN" e7  $Q --out "$OUT" --systems $SYS
"$BIN" e8  $Q --out "$OUT" --systems $SYS
"$BIN" e9  $Q --out "$OUT" --systems $SYS --threads "$TH"
"$BIN" e12    --out "$OUT" --systems $SYS
NS=200000; [ -n "$Q" ] && NS=20000
"$HERE/target/release/examples/cedar_split" $NS > "$OUT/cedar_split.csv"
rm -rf "$OUT/tmp"
python3 "$ROOT/scripts/make_cedar_table.py" --res "$OUT" --out "$OUT/tables"
echo "done: $OUT/tables"

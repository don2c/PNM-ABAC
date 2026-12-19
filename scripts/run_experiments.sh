#!/usr/bin/env bash
# Builds the prototype, runs experiments E1-E12 and the no-op padding variant of E7,
# and writes the evaluation tables.
#
#   bash scripts/run_experiments.sh           full run (about 70-90 min on 12 hardware threads)
#   QUICK=1 bash scripts/run_experiments.sh   short run that exercises every experiment
#
# Output: results/ (raw CSV), results/padding_nop/ (E7 with no-op padding),
#         results/tables/ (LaTeX tables and numbers.md).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${OUT:-$ROOT/results}
mkdir -p "$OUT"
cd "$ROOT/prototype"
cargo build --release 2>&1 | tail -1
cargo test --release 2>&1 | grep -E "test result" | head -1
BIN=$ROOT/prototype/target/release/pnm

{
  echo "date: $(date -Is)"
  echo "uname: $(uname -a)"
  echo "rustc: $(rustc --version)"
  echo "nproc: $(nproc)"
  if grep -qi microsoft /proc/version 2>/dev/null; then echo "environment: WSL2 (lightweight VM)"; fi
  echo "filesystem of $OUT: $(df -T "$OUT" | tail -1 | awk '{print $2}')"
  echo "cpu governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo not-exposed)"
  free -h | head -2
  lscpu
} > "$OUT/machine.txt"

# thread counts: powers of two up to nproc, nproc, 2*nproc
N=$(nproc)
TH=""; t=1
while [ $t -le "$N" ]; do TH="$TH,$t"; t=$((t*2)); done
case ",$TH," in *",$N,"*) ;; *) TH="$TH,$N";; esac
TH="${TH#,},$((2*N))"
echo "thread counts: $TH" | tee -a "$OUT/machine.txt"

Q=""; [ "${QUICK:-0}" = "1" ] && Q="--quick"
for e in e1 e2 e3 e4 e5 e6 e7 e8 e9 e10 e11 e12; do
  echo "== $e"
  "$BIN" $e $Q --out "$OUT" --threads "$TH"
done

echo "== e7 with no-op padding"
mkdir -p "$OUT/padding_nop"
cp "$OUT/machine.txt" "$OUT/padding_nop/"
PNM_PAD=nop "$BIN" e7 $Q --out "$OUT/padding_nop" --threads "$TH"

rm -rf "$OUT/tmp" "$OUT/padding_nop/tmp"
python3 "$ROOT/scripts/make_tables.py" --prototype "$OUT" --nop "$OUT/padding_nop" --dpu "$ROOT/data/dpu" --out "$OUT/tables"
echo "done: raw results in $OUT, tables in $OUT/tables"

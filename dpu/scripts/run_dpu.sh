#!/usr/bin/env bash
# Runs the PNM-ABAC release path on a cycle-level UPMEM DPU model (uPIMulator).
# Usage: bash dpu/scripts/run_dpu.sh [--quick]
# Results: dpu/results (runs.csv, logs, machine.txt) and dpu/results/tables.
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
QUICK=0; [ "${1:-}" = "--quick" ] && QUICK=1
PNM=$(cd "$HERE/../prototype" && pwd)
UPIM_COMMIT=870d916334e9ff0b190f555f951a9ec3c4257781
UPMEM_IMAGE=johnramsden/upmem@sha256:3e367d203c11966a20b4122c2c10fc1b217edf3a55fe99a2ce59b6fc995fec18
for t in docker go git python3 cargo gcc; do command -v $t >/dev/null || { echo "missing: $t"; exit 1; }; done
docker info >/dev/null 2>&1 || { echo "docker is not usable by this user (see README step 1)"; exit 1; }

WORK=$HERE/work; RES=$HERE/results; mkdir -p "$WORK" "$RES/logs"
if [ ! -d "$WORK/uPIMulator" ]; then
  mkdir -p "$WORK/uPIMulator"
  git -C "$WORK/uPIMulator" init -q
  git -C "$WORK/uPIMulator" remote add origin https://github.com/VIA-Research/uPIMulator.git
  git -C "$WORK/uPIMulator" fetch -q --depth 1 origin "$UPIM_COMMIT"
  git -C "$WORK/uPIMulator" checkout -q FETCH_HEAD
fi
U=$WORK/uPIMulator/golang/uPIMulator
# overlay: benchmark, workload loader, registration, build only this benchmark
rm -rf "$U/benchmark/PNMABAC"; cp -r "$HERE/benchmark/PNMABAC" "$U/benchmark/"
mkdir -p "$U/benchmark/PNMABAC/data"
cp "$HERE/src/assembler/prim/pnmabac.go" "$U/src/assembler/prim/"
grep -q '"PNMABAC"' "$U/src/assembler/assembler.go" || \
  sed -i 's|\tthis.assemblables\["VA"\] = new(prim.Va)|\tthis.assemblables["VA"] = new(prim.Va)\n\tthis.assemblables["PNMABAC"] = new(prim.Pnmabac)|' "$U/src/assembler/assembler.go"
printf 'cmake_minimum_required(VERSION 3.16)\n\nproject(benchmark)\n\nadd_subdirectory(PNMABAC)\n' > "$U/benchmark/CMakeLists.txt"
# UPMEM's SDK download links are gone; build uPIMulator's compile image on a
# prebuilt UPMEM toolchain image and expose its compiler at the path uPIMulator expects.
cat > "$U/docker/Dockerfile" <<'DF'
FROM johnramsden/upmem@sha256:3e367d203c11966a20b4122c2c10fc1b217edf3a55fe99a2ce59b6fc995fec18
USER root
RUN if command -v apt-get >/dev/null; then apt-get update && apt-get install -y cmake ninja-build python3; fi
RUN mkdir -p /root/upmem-2023.2.0-Linux-x86_64 && ln -sfn /opt/upmem/bin /root/upmem-2023.2.0-Linux-x86_64/bin
ENV PATH=/opt/upmem/bin:$PATH
WORKDIR /root/uPIMulator
DF
docker pull -q "$UPMEM_IMAGE" >/dev/null
docker build -q -t bongjoonhyun/upimulator "$U/docker" >/dev/null
docker run --rm bongjoonhyun/upimulator sh -c "cmake --version | head -1; ninja --version; python3 --version; /root/upmem-2023.2.0-Linux-x86_64/bin/dpu-upmem-dpurte-clang --version | head -1" \
  || { echo "compile image check failed"; exit 1; }
# simulator fixes (xor, nxor, rol, ror, !big loads, extending loads) and an assembly
# filter that runs inside the compile container after each build
if [ ! -f "$U/.pnm_patched" ]; then
  (cd "$U" && patch -p1 < "$HERE/patches/upimulator-fixes.patch") && touch "$U/.pnm_patched"
fi
for d in benchmark sdk; do
  cp "$HERE/patches/pnm_asmfilter.py" "$U/$d/"
  grep -q pnm_asmfilter "$U/$d/build.py" || printf '\nimport sys\nsys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\nimport pnm_asmfilter\npnm_asmfilter.run(build_dir_path)\n' >> "$U/$d/build.py"
done
(cd "$U/script" && python3 build.py)
[ -x "$U/build/uPIMulator" ] || { echo "uPIMulator build failed"; exit 1; }

# workload generator (prototype) and native cross-check of the kernel source
(cd "$PNM" && cargo build --release --bin dpuexport -q)
EXP=$PNM/target/release/dpuexport
gcc -O2 -w -DHOSTSIM -Dmain=dpu_main -c "$HERE/benchmark/PNMABAC/dpu/task.c" -o "$WORK/task.o"
gcc -O2 "$HERE/hosttest/run.c" "$WORK/task.o" -o "$WORK/hostcheck"

{
  echo "date: $(date -Iseconds)"
  echo "uPIMulator commit: $(git -C "$WORK/uPIMulator" rev-parse HEAD)"
  echo "uPIMulator defaults: logic 350 MHz, memory 2400 MHz (src/main.go)"
  echo "cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2)"
  echo "kernel: $(uname -r)"; go version; docker --version
  echo "upmem toolchain image: $UPMEM_IMAGE"
  docker run --rm bongjoonhyun/upimulator sh -c "dpu-upmem-dpurte-clang --version | head -1; ls /opt/upmem | head -20"
} > "$RES/machine.txt"

echo "id,group,mode,npred,mix,tasklets,n,status,logic_cycle,num_instructions,wall_s" > "$RES/runs.csv"
grep -v '^#' "$HERE/scripts/workloads.tsv" | while IFS=$'\t' read -r id grp mode np mix tk n; do
  if [ $QUICK = 1 ] && [ "$id" != 7 ] && [ "$id" != 8 ]; then continue; fi
  f="$U/benchmark/PNMABAC/data/w$id.bin"
  "$EXP" --out "$f" --n "$n" --npred "$np" --mode "$mode" --mix "$mix" --seed $((20261216 + id)) > "$RES/logs/w$id.export.txt"
  "$WORK/hostcheck" "$f" > "$RES/logs/w$id.hostcheck.txt"
  BIN="$WORK/bin_w$id"; rm -rf "$BIN"; mkdir -p "$BIN"
  echo "== workload $id ($grp mode=$mode npred=$np mix=$mix tasklets=$tk n=$n)"
  t0=$(date +%s.%N)
  if "$U/build/uPIMulator" --root_dirpath "$U" --bin_dirpath "$BIN" --benchmark PNMABAC \
      --num_channels 1 --num_ranks_per_channel 1 --num_dpus_per_rank 1 \
      --num_tasklets "$tk" --data_prep_params "$id" < /dev/null > "$RES/logs/w$id.stdout.txt" 2>&1; then st=verified; else st=FAILED; fi
  t1=$(date +%s.%N)
  cp "$BIN/log.txt" "$RES/logs/w$id.log.txt" 2>/dev/null || true
  lc=$(grep -h '^Logic\[0_0_0\]_logic_cycle:' "$BIN/log.txt" 2>/dev/null | awk '{print $2}' || true); lc=${lc:-NA}
  ni=$(grep -h '^Logic\[0_0_0\]_num_instructions:' "$BIN/log.txt" 2>/dev/null | awk '{print $2}' || true); ni=${ni:-NA}
  echo "$id,$grp,$mode,$np,$mix,$tk,$n,$st,$lc,$ni,$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f", b-a}')" >> "$RES/runs.csv"
  echo "   $st  logic_cycle=$lc"
  if [ "$st" = FAILED ]; then echo "   last lines of $RES/logs/w$id.stdout.txt:"; tail -n 15 "$RES/logs/w$id.stdout.txt" | sed 's/^/   | /'; fi
done
python3 "$HERE/../scripts/make_tables.py" --prototype /nonexistent --nop /nonexistent --dpu "$RES" --out "$RES/tables"
echo "done: $RES (tables in $RES/tables)"

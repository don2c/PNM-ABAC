# PNM-ABAC: Near-Memory Authorization-Bound Release for Attribute-Based Access Control

Code and data for the paper. The repository contains:

- a Rust prototype of PNM-ABAC and the baselines A, B and B+ (`prototype/`);
- the experiments E1-E12 behind the evaluation (`prototype/src/bin/pnm.rs`);
- the PNM-ABAC release path as an UPMEM DPU program, run on the cycle-level
  simulator uPIMulator (`dpu/`);
- the raw results reported in the paper (`data/`);
- one script that turns raw results into Tables IV-XVII and the numbers quoted in
  the text (`scripts/make_tables.py`), and the generated output (`tables/`).

## Quick start

```
python3 scripts/make_tables.py          # tables from the shipped raw results (about 30 s)
bash scripts/run_experiments.sh         # rerun E1-E12 on this machine, then build tables
bash dpu/scripts/run_dpu.sh             # rerun the DPU workloads, then build tables
```

`make tables`, `make experiments`, `make quick` and `make dpu` do the same.

## Requirements

| Part | Needs |
|---|---|
| Tables from shipped data | Python 3.8+ (standard library only) |
| Prototype experiments | Rust stable (tested with 1.100.1; no external crates), Linux, Python 3 |
| DPU experiments | Docker, Go 1.21+, git, gcc, cmake, Python 3, `patch` |

The paper's runs used an AMD Ryzen 5 230 (6 cores, 12 hardware threads) under WSL2
with Ubuntu 24.04 and Rust 1.100.1 (`data/prototype/machine.txt`,
`data/dpu/machine.txt`).

## Layout

```
prototype/            Rust crate pnmabac
  src/policy.rs       language L, compiler (Algorithm 1), padded constant-work evaluator
  src/state.rs        versioned stores, update channel U, RDM, stripe locks, audit log, recovery, PRD
  src/systems.rs      A, B, B+, PNM-ABAC (Algorithms 2-4) and ablations
  src/sha256.rs       SHA-256 and HMAC-SHA256
  src/bin/pnm.rs      experiments E1-E12
  src/bin/dpuexport.rs  workload generator and reference output for the DPU runs
dpu/                  DPU kernel, uPIMulator loader, simulator fixes, runner
data/prototype/       raw results of E1-E12 used in the paper
data/padding_nop/     E7 with no-op padding (PNM_PAD=nop)
data/dpu/             raw results of the 27 DPU workloads
scripts/              run_experiments.sh, make_tables.py
tables/               tables generated from data/
```

## Experiments and tables

| Id | Experiment | Output in the paper |
|---|---|---|
| e1 | decision equivalence: source interpreter, microcode, padded microcode, independent Python interpreter (in make_tables.py), 17 rejected policies | Section XI-B |
| e2 | lifecycle races, one decision-reversing update per protocol point, 10 repetitions | Table IV |
| e3 | randomized stress with and without clock moves | Table V |
| e4 | invalidation with 1024 pending releases | Table VI |
| e5 | attacks on the software model | Table VII |
| e6 | audit correspondence: concurrency, power loss, failed syncs, SIGKILL and abort() | Table IX |
| e7 | host-view timing leakage (dudect style) | Table X |
| e8 | single-thread latency | Table XI |
| e9 | closed-loop throughput and Welch/Holm tests | Tables VIII and XIII |
| e10 | cost of individual mechanisms | Table XII |
| e11 | aborts under update load | Table XIV |
| e12 | metadata bytes per request | Table XV |
| dpu | release path on one simulated UPMEM DPU | Tables XVI and XVII |

`tables/numbers.md` lists the values quoted in the text of Section XI.
`scripts/make_tables.py --prototype DIR --nop DIR --dpu DIR --out DIR` builds the same
tables from any results directory.

Timing results (Tables VIII and X-XIII) depend on the machine and vary between runs.
Correctness results (Tables IV-VII, IX, XIV-XV) and the DPU cycle counts
(Tables XVI-XVII) are deterministic or seeded.

## Labels in the raw files

| Raw label | Paper |
|---|---|
| `A (CPU-resident)` | A |
| `B (TxPIM)` | B |
| `B+ (per-key)`, `B+ (TxPIM, per-key)` | B+ |
| `C+ (PNM v2)`, `C+ v2`, `C+ v2 fast path`, `C+ v2 deferred` | PNM-ABAC |
| `C+ store-level keys`, `C+ without RDM`, `C+ without v_CLK`, `C+ without CT eval.`, `C+ one stripe`, `C+ no CT` | PNM-ABAC ablations |
| `C v1, ...`, rows marked `(v1)` or version `v1` | configuration C, run by the harness but not reported in the paper |

## DPU experiments

`dpu/scripts/run_dpu.sh` fetches uPIMulator at commit `870d916`, builds its compile
image on a pinned UPMEM toolchain image (UPMEM clang 10), applies
`dpu/patches/`, generates each workload with `dpuexport`, checks the kernel natively
against the prototype, and runs the simulator. uPIMulator compares the DPU output
region with the prototype's expected output byte for byte.

`dpu/patches/pnm_asmfilter.py` rewrites compiler output that uPIMulator's linker
cannot parse (debug directives, `,unique,N` section suffixes, `.comm` symbols); it does
not change instructions. `dpu/patches/upimulator-fixes.patch` corrects functional
errors in uPIMulator: `xor` and `nxor` returned the second operand, `rol` and `ror`
set the low bits to 1, the `!big` load modifier was ignored, and `lw.u`/`lw.s` loads
into a register pair were missing. Timing code is unchanged.

Workloads are listed in `dpu/scripts/workloads.tsv`. Per-request values are the
difference between runs with two request counts, which removes the fixed set-up cost.

## Scope

- The protected release domain is emulated: isolation comes from address checks in an
  emulated memory controller, not from CPU, IOMMU or DRAM hardware.
- A, B and B+ are models on the same code base, not production engines.
- Workloads are synthetic: 400 credentials, 500 patients, 2048 objects of 4 KiB.
- The DPU runs model one DPU and do not include locks, concurrent updates or log
  durability. Energy and area are not measured.
- The prototype accepts any increasing update sequence number and does not implement
  the heartbeat of Section VII.

## License

MIT, see `LICENSE`.

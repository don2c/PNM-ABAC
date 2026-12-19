#!/usr/bin/env python3
"""Table and numbers for the comparison with the Cedar policy engine.

Reads the raw CSV written by baselines/cedar/run_cedar.sh (Python standard library only):
  x1_engine_equivalence.csv  e2_races.csv  e3_stress.csv  e7_leak.csv
  e8_latency_samples.csv     e9_throughput.csv  e12_metadata.csv  cedar_split.csv
"""
import argparse, collections, csv, gzip, math, os, statistics as st
from functools import lru_cache

ap = argparse.ArgumentParser()
ap.add_argument("--res", required=True)
ap.add_argument("--out", required=True)
A = ap.parse_args()
os.makedirs(A.out, exist_ok=True)

A_SRC, A_CED, PNM = "A (CPU-resident)", None, "C+ (PNM v2)"


def rows(name):
    for p, op in ((os.path.join(A.res, name), open), (os.path.join(A.res, name + ".gz"), gzip.open)):
        if os.path.exists(p):
            with op(p, "rt") as f:
                return list(csv.DictReader(f))
    return []


def c(n):
    return f"{int(n):,}".replace(",", "{,}")


def s3(v):
    if v == 0:
        return "0"
    if abs(v) >= 1000:
        p = 10 ** (int(math.floor(math.log10(abs(v)))) - 2)
        return c(round(v / p) * p)
    return f"{v:#.3g}".rstrip(".")


def pct(v, q):
    v = sorted(v)
    return v[int(round((len(v) - 1) * q))]


def betacf(a, b, x):
    MAXIT, EPS, FPMIN = 300, 3e-14, 1e-300
    qab, qap, qam = a + b, a + 1, a - 1
    cc, d = 1.0, 1 - qab * x / qap
    d = 1 / (d if abs(d) > FPMIN else FPMIN)
    h = d
    for m in range(1, MAXIT + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1 + aa * d; d = FPMIN if abs(d) < FPMIN else d
        cc = 1 + aa / cc; cc = FPMIN if abs(cc) < FPMIN else cc
        d = 1 / d; h *= d * cc
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1 + aa * d; d = FPMIN if abs(d) < FPMIN else d
        cc = 1 + aa / cc; cc = FPMIN if abs(cc) < FPMIN else cc
        d = 1 / d; de = d * cc; h *= de
        if abs(de - 1) < EPS:
            break
    return h


def ibeta(a, b, x):
    if x <= 0: return 0.0
    if x >= 1: return 1.0
    bt = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1 - x))
    return bt * betacf(a, b, x) / a if x < (a + 1) / (a + b + 2) else 1 - bt * betacf(b, a, 1 - x) / b


def t_p2(t, df):
    return ibeta(df / 2, 0.5, df / (df + t * t))


def t_crit(df, alpha=0.05):
    lo, hi = 0.0, 100.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if t_p2(mid, df) > alpha: lo = mid
        else: hi = mid
    return (lo + hi) / 2


def mean_ci(v):
    if len(v) < 2:
        return st.mean(v), 0.0
    return st.mean(v), t_crit(len(v) - 1) * st.stdev(v) / math.sqrt(len(v))


def welch_p(x, y):
    mx, my, vx, vy = st.mean(x), st.mean(y), st.variance(x), st.variance(y)
    se2 = vx / len(x) + vy / len(y)
    if se2 == 0: return 1.0
    t = (mx - my) / math.sqrt(se2)
    df = se2 ** 2 / ((vx / len(x)) ** 2 / (len(x) - 1) + (vy / len(y)) ** 2 / (len(y) - 1))
    return t_p2(abs(t), df)


def holm(ps):
    order = sorted(range(len(ps)), key=lambda i: ps[i])
    adj, run = [0.0] * len(ps), 0.0
    for k, i in enumerate(order):
        run = max(run, min(1.0, (len(ps) - k) * ps[i]))
        adj[i] = run
    return adj


def mw_greater(x, y):
    n, m = len(x), len(y)
    u = sum((a > b) + 0.5 * (a == b) for a in x for b in y)

    @lru_cache(None)
    def cnt(i, j, k):
        if k < 0: return 0
        if i == 0 or j == 0: return 1 if k == 0 else 0
        return cnt(i - 1, j, k - j) + cnt(i, j - 1, k)
    return sum(cnt(n, m, k) for k in range(int(math.ceil(u)), n * m + 1)) / math.comb(n + m, n)


notes = []
note = lambda t: notes.append(t)

# engine name and equivalence
x1 = rows("x1_engine_equivalence.csv")
eng = x1[0]["engine"]
A_CED = f"A ({eng})"
ev = sum(int(r["evaluations"]) for r in x1)
mm = sum(int(r["mismatches"]) for r in x1)
fg = sum(int(r["false_grants"]) for r in x1)
fd = sum(int(r["false_denials"]) for r in x1)
pols = sum(int(r["policies"]) for r in x1)
note(f"engine: {eng}")
note(f"equivalence vs source interpreter: {pols} policies, {ev} evaluations, {mm} mismatches, {fg} false grants, {fd} false denials")
COLS = [A_SRC, A_CED, PNM]

# races
race = collections.defaultdict(lambda: [0, 0])
for r in rows("e2_races.csv"):
    race[r["system"]][0] += int(r["stale"]) > 0
    race[r["system"]][1] += 1
for s, v in race.items():
    note(f"races {s}: {v[0]}/{v[1]} stale")
race_cell = lambda s: f"{race[s][0]}/{race[s][1]}"
pnm_race = f"{race[PNM][0] + race[PNM + ' deferred'][0]}/{race[PNM][1] + race[PNM + ' deferred'][1]}"

# stress
stress = {(r["system"], r["clock_moves"]): r for r in rows("e3_stress.csv")}
for (s, cm), r in stress.items():
    note(f"stress {s}, clock moves {cm}: {r['stale']} stale of {r['releases']} releases, deadlocks {r['deadlocks']}, duplicates {r['duplicates']}")

# leakage
lk = collections.defaultdict(list)
for r in rows("e7_leak.csv"):
    lk[(r["histories"], r["system"])].append(float(r["max_abs_t"]))
tests = [s for s in COLS if ("8 vs 96 predicates", s) in lk]
ps = holm([mw_greater(lk[("8 vs 96 predicates", s)], lk[("identical (control)", s)]) for s in tests])
holm_p = dict(zip(tests, ps))
for s in tests:
    note(f"leak {s}: mean |t| 8 vs 96 = {st.mean(lk[('8 vs 96 predicates', s)]):.2f}, control = {st.mean(lk[('identical (control)', s)]):.2f}, "
         f"Holm p = {holm_p[s]:.2g} ({len(lk[('8 vs 96 predicates', s)])} pairs)")
leak_cell = lambda s: f"{s3(st.mean(lk[('8 vs 96 predicates', s)]))} ({s3(st.mean(lk[('identical (control)', s)]))})"

# latency
lat = collections.defaultdict(list)
for r in rows("e8_latency_samples.csv"):
    lat[(r["audit"], r["system"])].append(float(r["latency_us"]))
for (au, s), v in sorted(lat.items()):
    note(f"latency {au} {s}: median {pct(v, .5):.2f} us, p99 {pct(v, .99):.2f} us ({len(v)} releases)")

# throughput
tp = collections.defaultdict(list)
ths = set()
for r in rows("e9_throughput.csv"):
    tp[(r["audit"], r["system"], int(r["threads"]))].append(float(r["kops"]))
    ths.add(int(r["threads"]))
tmax = max(ths)
tests_t, keys_t = [], []
for au in ("nosync", "group"):
    for th in sorted(ths):
        x, y = tp[(au, A_CED, th)], tp[(au, PNM, th)]
        if len(x) > 1 and len(y) > 1:
            tests_t.append(welch_p(x, y)); keys_t.append((au, th))
adj_t = dict(zip(keys_t, holm(tests_t)))
for au in ("nosync", "fsync", "group"):
    for th in sorted(ths):
        for s in COLS:
            v = tp[(au, s, th)]
            if v:
                m, h = mean_ci(v)
                note(f"throughput {au} {th} thr {s}: {m:.3f} +- {h:.3f} k req/s ({len(v)} runs)")
        if (au, th) in adj_t:
            note(f"throughput {au} {th} thr Cedar vs PNM-ABAC: ratio {st.mean(tp[(au, A_CED, th)]) / st.mean(tp[(au, PNM, th)]):.3f}, Holm p = {adj_t[(au, th)]:.2g}")


def tp_cell(au, s, th):
    m, h = mean_ci(tp[(au, s, th)])
    return f"{m:.1f}$\\pm${h:.1f}"

# metadata
meta = {r["system"]: r for r in rows("e12_metadata.csv")}
for s, r in meta.items():
    note(f"metadata {s}: host-visible {r['host_visible_B_per_req']} B/req, near-memory {r['near_memory_B_per_req']} B/req")

# timing split
for r in rows("cedar_split.csv"):
    note(f"Cedar time split, {r['preds']} predicates: request build {r['build_us']} us, authorization {r['authorize_us']} us ({r['decisions']} decisions)")

hdr = ["Metric", "A (model)", "A (Cedar)", "PNM-ABAC"]
body = [
    ["Stale releases, injected races", race_cell(A_SRC), race_cell(A_CED), pnm_race],
    ["Stale releases, stress with clock moves", c(stress[(A_SRC, 'yes')]["stale"]), c(stress[(A_CED, 'yes')]["stale"]), c(stress[(PNM, 'yes')]["stale"])],
    ["Mean $|t|$, 8 vs 96 pred. (control)", leak_cell(A_SRC), leak_cell(A_CED), leak_cell(PNM)],
    ["Median latency, no sync ($\\mu$s)"] + [s3(pct(lat[("nosync", s)], .5)) for s in COLS],
    ["Median latency, group commit ($\\mu$s)"] + [s3(pct(lat[("group", s)], .5)) for s in COLS],
    ["Throughput, no sync, 1 thr (k/s)"] + [tp_cell("nosync", s, 1) for s in COLS],
    [f"Throughput, no sync, {tmax} thr (k/s)"] + [tp_cell("nosync", s, tmax) for s in COLS],
    [f"Throughput, group, {tmax} thr (k/s)"] + [tp_cell("group", s, tmax) for s in COLS],
    ["Host-visible metadata (B/req)"] + [s3(float(meta[s]["host_visible_B_per_req"])) for s in COLS],
]
runs = len(tp[("nosync", PNM, 1)])
pairs = len(lk[("8 vs 96 predicates", PNM)])
cap = (f"Comparison with the {eng.split()[0]} policy engine as decision point of A, on the same harness and workloads. "
       f"{eng.split()[0]} matched the source interpreter on {c(ev)} evaluations. "
       f"Leakage: {pairs} instance pairs; throughput: mean $\\pm$ 95\\% CI over {runs} runs.")
out = ["\\begin{table}[!t]", "\\centering", "\\scriptsize", f"\\caption{{{cap}}}", "\\label{tab:cedar}",
       "\\setlength{\\tabcolsep}{3pt}", "\\resizebox{\\columnwidth}{!}{%", "\\begin{tabular}{lrrr}", "\\toprule",
       " & ".join(hdr) + " \\\\", "\\midrule"] + [" & ".join(r) + " \\\\" for r in body] + ["\\bottomrule", "\\end{tabular}}", "\\end{table}"]
open(os.path.join(A.out, "tab_cedar.tex"), "w").write("\n".join(out) + "\n")
open(os.path.join(A.out, "numbers_cedar.md"), "w").write("# Cedar comparison: numbers\n\n" + "\n".join(f"- {n}" for n in notes) + "\n")
print(f"wrote {A.out}/tab_cedar.tex and numbers_cedar.md")

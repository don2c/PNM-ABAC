#!/usr/bin/env python3
"""Builds the evaluation tables (Tables IV-XVI) and the in-text numbers from raw results.

Usage:
  python3 scripts/make_tables.py                      # uses data/ (results shipped with the paper)
  python3 scripts/make_tables.py --prototype results  # tables from a new run of run_experiments.sh
  python3 scripts/make_tables.py --dpu dpu/results    # DPU tables from a new run of run_dpu.sh

Writes tables/*.tex (one file per table) and tables/numbers.md.
Python 3 standard library only.
"""
import argparse, collections, csv, gzip, io, math, os, re, statistics as st
from functools import lru_cache

ap = argparse.ArgumentParser()
ap.add_argument("--prototype", default="data/prototype")
ap.add_argument("--nop", default="data/padding_nop")
ap.add_argument("--dpu", default="data/dpu")
ap.add_argument("--out", default="tables")
A = ap.parse_args()
os.makedirs(A.out, exist_ok=True)
numbers = []


def note(section, text):
    numbers.append((section, text))


def rows(d, name):
    for p, op in ((os.path.join(d, name), open), (os.path.join(d, name + ".gz"), gzip.open)):
        if os.path.exists(p):
            with op(p, "rt") as f:
                return list(csv.DictReader(f))
    return []


# ----------------------------------------------------------------- formatting
def c(n):  # integer with LaTeX thousands separator
    return f"{int(n):,}".replace(",", "{,}")


def s3(v):  # three significant digits, trailing zeros kept, thousands separated
    if v == 0:
        return "0"
    if abs(v) >= 1000:
        p = 10 ** (int(math.floor(math.log10(abs(v)))) - 2)
        return c(round(v / p) * p)
    if abs(v) < 0.001:
        d = -int(math.floor(math.log10(abs(v)))) + 2
        return f"{v:.{d}f}".rstrip("0")
    return f"{v:#.3g}".rstrip(".")


def ci(m, h):
    return f"{m:.1f}$\\pm${h:.1f}"


def table(name, caption, label, colspec, header, body, env="table", place="t", resize=None, size="\\scriptsize"):
    out = [f"\\begin{{{env}}}[{place}]", "\\centering"]
    if size:
        out.append(size)
    out += [f"\\caption{{{caption}}}", f"\\label{{{label}}}"]
    if size:
        out.append("\\setlength{\\tabcolsep}{3pt}")
    if resize:
        out.append(f"\\resizebox{{{resize}}}{{!}}{{%")
    out += [f"\\begin{{tabular}}{{{colspec}}}", "\\toprule", " & ".join(header) + " \\\\", "\\midrule"]
    out += [" & ".join(r) + " \\\\" for r in body]
    out += ["\\bottomrule", "\\end{tabular}" + ("}" if resize else ""), f"\\end{{{env}}}"]
    open(os.path.join(A.out, name), "w").write("\n".join(out) + "\n")


# ----------------------------------------------------------------- statistics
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
    """Exact one-sided Mann-Whitney p-value, H1: x stochastically greater than y."""
    n, m = len(x), len(y)
    u = sum((a > b) + 0.5 * (a == b) for a in x for b in y)

    @lru_cache(None)
    def cnt(i, j, k):
        if k < 0: return 0
        if i == 0 or j == 0: return 1 if k == 0 else 0
        return cnt(i - 1, j, k - j) + cnt(i, j - 1, k)
    return sum(cnt(n, m, k) for k in range(int(math.ceil(u)), n * m + 1)) / math.comb(n + m, n)


def pct(v, q):
    v = sorted(v)
    return v[int(round((len(v) - 1) * q))]


# ----------------------------------------------------------------- labels
PNM = "C+ (PNM v2)"
SYS = {"A (CPU-resident)": "A (CPU-resident)", "B (TxPIM)": "B (TxPIM)", "B+ (per-key)": "B$^{+}$ (per-key)",
       "B+ (TxPIM, per-key)": "B$^{+}$ (TxPIM, per-key)", PNM: "PNM-ABAC",
       "C+ v2 fast path": "PNM-ABAC fast path", "C+ v2 deferred": "PNM-ABAC deferred",
       "C+ store-level keys": "\\quad store-level keys", "C+ without RDM": "\\quad without RDM",
       "C+ without v_CLK": "\\quad without $v_{\\mathsf{CLK}}$"}
ORDER_RACE = ["A (CPU-resident)", "B (TxPIM)", "B+ (per-key)", "C+ v2 fast path", "C+ v2 deferred",
              "C+ store-level keys", "C+ without RDM", "C+ without v_CLK"]
ORDER_PERF = ["A (CPU-resident)", "B (TxPIM)", "B+ (TxPIM, per-key)", PNM]
P = A.prototype

# ----------------------------------------------------------------- decision equivalence (text)
e1 = rows(P, "e1_summary.csv")
if e1:
    pols = {}
    for line in open(os.path.join(P, "e1_policies.tsv")):
        if "\t" in line:
            i, s = line.rstrip("\n").split("\t", 1)
            pols[i] = s

    def parse(t, i):
        head = t[i + 1]; i += 2; args, subs = [], []
        while t[i] != ")":
            if t[i] == "(":
                x, i = parse(t, i); subs.append(x)
            else:
                args.append(int(t[i])); i += 1
        return (head, args, subs), i + 1

    def ev(n, a):
        h, args, subs = n
        role, cdept, odept, sens, purpose, consent, emerg, revoked, clock, otype = a
        return {"and": lambda: all(ev(s, a) for s in subs), "or": lambda: any(ev(s, a) for s in subs),
                "not": lambda: not ev(subs[0], a), "role-in": lambda: role < 16 and role in args,
                "purpose-in": lambda: purpose < 16 and purpose in args, "dept-match": lambda: cdept == odept,
                "dept-eq": lambda: odept == args[0], "sens-le": lambda: sens <= args[0],
                "consent": lambda: purpose < 16 and (consent >> purpose) & 1 == 1, "emergency": lambda: emerg == 1,
                "revoked": lambda: revoked == 1, "time-in": lambda: args[0] <= clock <= args[1],
                "type-eq": lambda: otype == args[0]}[h]()

    asts = {k: parse(re.findall(r"\(|\)|[^\s()]+", v), 0)[0] for k, v in pols.items()}
    py_mis = 0
    for r in rows(P, "e1_cases.csv"):
        a = [int(r[k]) for k in ["role", "cdept", "odept", "sens", "purpose", "consent", "emerg", "revoked", "clock", "otype"]]
        py_mis += ev(asts[r["policy"]], a) != (r["ct"] == "1")
    ev_rows = [r for r in e1 if r["suite"] != "rejection"]
    for r in ev_rows:
        note("B. Decision equivalence", f"{r['suite']} suite: {r['policies']} policies, {int(r['evaluations']):,} evaluations, "
             f"{r['accepted']} accepted")
    rej = [r for r in e1 if r["suite"] == "rejection"][0]
    note("B. Decision equivalence", f"total evaluations: {sum(int(r['evaluations']) for r in ev_rows):,}")
    note("B. Decision equivalence", "mismatches source vs microcode: " + str(sum(int(r["src_vs_microcode_mismatch"]) for r in ev_rows))
         + ", source vs padded microcode: " + str(sum(int(r["src_vs_padded_ct_mismatch"]) for r in ev_rows))
         + f", independent Python interpreter vs padded microcode: {py_mis}")
    note("B. Decision equivalence", "false grants: " + str(sum(int(r["false_grants_ct"]) for r in ev_rows))
         + ", false denials: " + str(sum(int(r["false_denials_ct"]) for r in ev_rows)))
    note("B. Decision equivalence", f"policies outside L rejected: {int(rej['policies']) - int(rej['accepted'])} of {rej['policies']}")

# ----------------------------------------------------------------- Table IV: lifecycle races
e2 = rows(P, "e2_races.csv")
if e2:
    ups = ["consent", "revoke", "policy", "relabel", "credattr", "clock"]
    agg = collections.defaultdict(lambda: {u: [0, 0] for u in ups})
    for r in e2:
        agg[r["system"]][r["update"]][0] += int(r["stale"]); agg[r["system"]][r["update"]][1] += 1
    body = [[SYS[s]] + [f"{agg[s][u][0]}/{agg[s][u][1]}" for u in ups] for s in ORDER_RACE]
    table("tab_race.tex", "Lifecycle races: stale releases / injected trials, summed over all injection points (10 per point).",
          "tab:v2-race", "lrrrrrr", ["System", "consent", "revoke", "policy", "relabel", "cred. attr.", "clock"], body,
          place="!t", resize="\\linewidth")
    sel = [r for r in e2 if r["system"] in ORDER_RACE]
    pnm = [r for r in e2 if r["system"] in ("C+ v2 fast path", "C+ v2 deferred")]
    note("C. Lifecycle races", f"PNM-ABAC fast and deferred: {sum(int(r['stale']) for r in pnm)} stale of {len(pnm)} trials")
    note("C. Lifecycle races", f"trials in the table: {len(sel):,}, deadlocks: {sum(int(r['deadlock']) for r in sel)}")

# ----------------------------------------------------------------- Table V: stress
e3 = rows(P, "e3_stress.csv")
if e3:
    by = {(r["system"], r["clock_moves"]): r for r in e3}
    body = [[SYS[s], cm, c(by[(s, cm)]["requests"]), c(by[(s, cm)]["releases"]), c(by[(s, cm)]["stale"]),
             c(by[(s, cm)]["aborts"]), c(by[(s, cm)]["updates"])] for s in ORDER_RACE for cm in ("no", "yes")]
    r0 = e3[0]
    table("tab_stress.tex", f"Randomized stress: releases and stale releases with and without clock moves ({r0['seeds']} seeds $\\times$ {r0['secs']}\\,s, 4 request threads).",
          "tab:v2-stress", "lcrrrrr", ["System", "Clock moves", "Requests", "Releases", "Stale", "Aborts", "Updates"], body,
          place="!t", resize="\\linewidth")
    sel = [by[(s, cm)] for s in ORDER_RACE for cm in ("no", "yes")]
    note("C. Lifecycle races", f"stress deadlocks: {sum(int(r['deadlocks']) for r in sel)}, duplicate releases: {sum(int(r['duplicates']) for r in sel)}")

# ----------------------------------------------------------------- Table VI: invalidation
e4 = rows(P, "e4_invalidation.csv")
if e4:
    g = collections.defaultdict(list)
    for r in e4: g[(r["mode"], r["update"])].append(r)

    def m(v):
        x = st.mean(v)
        return c(x) if x == int(x) else (f"{x:,.1f}".replace(",", "{,}") if x >= 100 else f"{x:.2f}")
    names = {"consent": "consent withdraw", "revoke": "revoke", "credattr": "cred attr", "policy": "policy replace",
             "relabel": "relabel", "clock": "clock set"}
    body = []
    for u, lab in names.items():
        sl, pk = g[("store-level", u)], g[("per-key", u)]
        body.append([lab, m([float(x["still_admissible"]) for x in sl]), m([float(x["invalidated"]) for x in pk]),
                     m([float(x["still_admissible"]) for x in pk]),
                     f"{st.median(float(x['update_cost_us']) for x in sl):.2f}", f"{st.median(float(x['update_cost_us']) for x in pk):.2f}"])
    table("tab_inval.tex", f"Invalidation in PNM-ABAC with 1024 pending releases, per-key versions against the store-level ablation (means over {len(sl)} repetitions, medians for cost).",
          "tab:v2-inval", "lccccc", ["Update", "Still admissible (store-level)", "Invalidated (per-key)", "Still admissible (per-key)",
                                     "Cost store-level ($\\mu$s)", "Cost per-key ($\\mu$s)"], body, resize="\\linewidth")
    sl_inv = {st.mean(float(x["invalidated"]) for x in g[("store-level", u)]) for u in names}
    note("D. Invalidation", f"store-level: invalidated per update (mean) = {sorted(sl_inv)}")
    note("D. Invalidation", f"trials: {len(e4)}, stale commits: {sum(int(r['stale_commits']) for r in e4)}, "
         f"releases with a changed dependency that committed: {sum(int(r['dep_hits_committed']) for r in e4)}")

# ----------------------------------------------------------------- Table VII: attacks
e5 = rows(P, "e5_attacks.csv")
if e5:
    v2 = [r for r in e5 if r["version"] == "v2"]
    tok = [r for r in v2 if r["attack"] == "Host-visible tokens with version fields"]
    att = [r for r in v2 if r not in tok]
    table("tab_security.tex", "Attacks against PNM-ABAC: accepted unauthorized outcomes / attempts. Capability attacks use the deferred path. The PRD is emulated in software.",
          "tab:v2-security", "lr", ["Attack", "Accepted"], [[r["attack"], f"{r['accepted']}/{r['attempts']}"] for r in att], place="htbp")
    note("E. Attacks and replay", f"accepted {sum(int(r['accepted']) for r in att)} of {sum(int(r['attempts']) for r in att):,} attempts")
    if tok:
        note("E. Attacks and replay", f"capabilities with a version field: {tok[0]['accepted']} of {tok[0]['attempts']}")

# ----------------------------------------------------------------- Table IX: audit
e6 = rows(P, "e6_audit.csv")
if e6:
    v2 = [r for r in e6 if "(v1)" not in r["scenario"]]

    def scen(s):
        s = s.replace(" (v2)", "")
        return {"concurrent + duplicates": "Concurrent + dup.", "sync failure: fast": "Sync failure: fast",
                "sync failure: deferred commit": "Sync failure: commit", "sync failure: deferred redeem": "Sync failure: redeem",
                "SIGKILL (real process)": "SIGKILL", "abort after durable record": "\\texttt{abort()} after record"}.get(
            s, s.replace("power loss", "Power loss"))

    def med(r):
        m = r["medium"].replace(" threads", " thr").replace(" thread", " thr")
        return f"{r['path']}, {m}"
    body = [[scen(r["scenario"]), med(r), c(r["success_records"]), c(r["exports"]), r["overclaims"]] for r in v2]
    table("tab_audit.tex", "Audit-release correspondence after recovery. Success = terminal \\textsc{release} or \\textsc{redeem} record. Over-claim = success record without host delivery.",
          "tab:v2-audit", "@{}llrrc@{}", ["Scenario", "Path, medium", "Success", "Exports", "Over-claims"], body, place="htbp",
          resize="\\columnwidth")
    sel = lambda f: sum(int(r[f]) for r in v2)
    note("F. Audit correspondence", f"scenarios: {len(v2)}, unaudited exports: {sel('unaudited')}, unresolved commits: {sel('unresolved')}, "
         f"aborted-but-delivered: {sel('aborted_delivered')}, recovery_abort records: {sel('recovery_records')}")
    pl = [r for r in v2 if r["scenario"].startswith("power loss")]
    note("F. Audit correspondence", "power-loss over-claims: " + ", ".join(f"{r['scenario'].replace(' (v2)', '')} {r['path']}: {r['overclaims']}" for r in pl))
    for r in v2:
        if r["scenario"].startswith(("SIGKILL", "abort")):
            note("F. Audit correspondence", f"max over-claims per crash, {r['scenario']} ({r['medium']}): {r['max_overclaims_per_crash']}")

# ----------------------------------------------------------------- Table X: leakage
def leak_rows(d):
    e7 = rows(d, "e7_leak.csv")
    g = collections.OrderedDict()
    for r in e7: g.setdefault((r["histories"], r["system"]), []).append(r)
    return g


g = leak_rows(P)
if g:
    order = [("8 vs 96 predicates", "A"), ("8 vs 96 predicates", "C+ no CT"), ("8 vs 96 predicates", "C+ v2"),
             ("0 vs 50 neutral updates", "C+ v2"), ("identical (control)", "A"), ("identical (control)", "C+ v2")]
    ctrl = {"A": "A", "C+ no CT": "C+ v2", "C+ v2": "C+ v2"}
    T = lambda k: [float(x["max_abs_t"]) for x in g[k]]
    tests = [k for k in order if not k[0].startswith("identical")]
    adj = dict(zip(tests, holm([mw_greater(T(k), T(("identical (control)", ctrl[k[1]]))) for k in tests])))
    lab = {"A": "A", "C+ no CT": "PNM-ABAC no CT", "C+ v2": "PNM-ABAC"}
    body = []
    for k in order:
        v = g[k]; acc = [float(x["classifier_acc"]) for x in v]
        body.append([k[0], lab[k[1]], s3(st.mean(float(x["dmedian_pct"]) for x in v)), s3(st.mean(T(k))),
                     f"{st.mean(acc):.3f}$\\pm${st.stdev(acc):.3f}", f"{adj[k]:.2g}" if k in adj else "control"])
    table("tab_leak.tex", f"Host-view leakage between histories with identical decisions ({len(g[order[0]])} instance pairs per row). CT = constant-work evaluation.",
          "tab:v2-leak", "llrrll", ["Histories", "System", "$\\Delta$ med. (\\%)", "Mean $|t|$", "Classifier", "Holm $p$"], body,
          place="htbp", resize="\\columnwidth")
    for k in order:
        note("G. Host leakage", f"mean |t| {k[0]} / {lab[k[1]]}: {st.mean(T(k)):.2f}")
    k = ("0 vs 50 neutral updates", "C+ v2")
    note("G. Host leakage", f"neutral updates: PNM-ABAC capabilities differ = {g[k][0]['tokens_differ']}, "
         f"with version fields = {g[k][0]['tokens_with_versions']}/{g[k][0]['tokens']}")
gn = leak_rows(A.nop)
if gn:
    f = lambda k: st.mean(float(x["max_abs_t"]) for x in gn[k])
    note("G. Host leakage", f"no-op padding variant (PNM_PAD=nop): mean |t| 8 vs 96 predicates {f(('8 vs 96 predicates', 'C+ v2')):.1f}, "
         f"identical-history control {f(('identical (control)', 'C+ v2')):.1f}")

# ----------------------------------------------------------------- Table XI: latency
e8 = rows(P, "e8_latency_samples.csv")
if e8:
    g = collections.defaultdict(lambda: collections.defaultdict(list))
    for r in e8: g[(r["audit"], r["system"])][r["run"]].append(float(r["latency_us"]))
    body = []
    for au in ("nosync", "fsync", "group"):
        for s in ORDER_PERF:
            runs = g[(au, s)]
            allv = [x for v in runs.values() for x in v]
            m, h = mean_ci([st.median(v) for v in runs.values()])
            rm = f"{m:.1f} $\\pm$ {h:.1f}" if m < 100 else f"{m:.0f} $\\pm$ {h:.0f}"
            body.append([au, SYS[s], c(len(allv)), s3(pct(allv, .5)), s3(pct(allv, .95)), s3(pct(allv, .99)),
                         s3(pct(allv, .999)) if len(allv) >= 10000 else "n$<$10k", rm])
            if au == "nosync":
                note("H. Latency and throughput", f"median latency nosync {SYS[s]}: {pct(allv, .5):.2f} us")
            if au == "fsync":
                note("H. Latency and throughput", f"run-median mean fsync {SYS[s]}: {m:.0f} us")
    table("tab_latency.tex", "Single-thread request-to-release latency ($\\mu$s) of granted requests.", "tab:v2-latency",
          "llrrrrrc", ["Audit", "System", "Releases", "Median", "p95", "p99", "p99.9", "Run-median mean $\\pm$ 95\\% CI"], body,
          place="h", resize="\\linewidth")

# ----------------------------------------------------------------- Tables VIII and XIII: throughput
e9 = rows(P, "e9_throughput.csv")
if e9:
    g = collections.defaultdict(lambda: collections.defaultdict(list))
    for r in e9: g[(r["audit"], r["system"])][int(r["threads"])].append(r)
    ths = sorted({int(r["threads"]) for r in e9})
    K = lambda au, s, t: [float(x["kops"]) for x in g[(au, s)][t]]
    nrun = len(g[("nosync", PNM)][ths[0]])
    body = [[au, SYS[s]] + [ci(*mean_ci(K(au, s, t))) for t in ths] for au in ("nosync", "group") for s in ORDER_PERF]
    table("tab_throughput.tex", f"Closed-loop throughput (k requests/s, mean $\\pm$ 95\\% CI over {nrun} runs). With one \\texttt{{fsync}} per record, every system stays at "
          f"{st.mean(K('fsync', PNM, ths[0])):.1f} k requests/s and is omitted. group = group commit (one fsync covers all records appended while the previous fsync ran).",
          "tab:v2-throughput", "ll" + "c" * len(ths), ["Audit", "System"] + [f"{t} thr" for t in ths], body, env="table*",
          place="htbp", resize="\\linewidth", size=None)
    rat = [st.mean(K("nosync", PNM, t)) / st.mean(K("nosync", "A (CPU-resident)", t)) for t in ths]
    note("H. Latency and throughput", f"nosync PNM-ABAC / A: {min(rat) * 100:.0f}-{max(rat) * 100:.0f}%")
    fs = [st.mean(K("fsync", s, t)) for s in ORDER_PERF for t in ths]
    note("H. Latency and throughput", f"fsync per record: all systems {min(fs):.2f}-{max(fs):.2f} k requests/s")
    for s in ORDER_PERF:
        d = g[("group", s)][max(ths)]
        note("H. Latency and throughput", f"records per sync, group commit, {max(ths)} threads, {SYS[s]}: "
             f"{sum(int(x['records']) for x in d) / max(sum(int(x['syncs']) for x in d), 1):.1f}")
    tests = [(au, t, st.mean(K(au, PNM, t)), st.mean(K(au, "A (CPU-resident)", t)), welch_p(K(au, PNM, t), K(au, "A (CPU-resident)", t)))
             for au in ("nosync", "fsync", "group") for t in ths]
    adj = holm([x[4] for x in tests])
    fmt = lambda au, v: f"{v:.1f}" if au == "nosync" else s3(v)
    pf = lambda x: "1" if x >= 0.995 else f"{x:#.2g}"
    body = [[au, str(t), fmt(au, a), fmt(au, b), f"{a / b:.3f}", pf(p), pf(q)]
            for (au, t, a, b, p), q in zip(tests, adj) if au != "fsync"]
    nfs = sum(1 for x in tests if x[0] == "fsync")
    fsq = [q for x, q in zip(tests, adj) if x[0] == "fsync"]
    table("tab_tests.tex", f"Throughput of PNM-ABAC against A: Welch $t$-test on {nrun} run-level throughputs per cell, Holm correction over {len(tests)} tests. "
          f"The {nfs} fsync tests are not significant (Holm $p = {min(fsq):.2g}$) and are omitted.",
          "tab:v2-tests", "lrrrrrr", ["Audit", "Threads", "PNM-ABAC (k/s)", "A (k/s)", "Ratio", "$p$", "Holm $p$"], body,
          place="!h", resize="\\linewidth")
    ns = [q for x, q in zip(tests, adj) if x[0] == "nosync"]
    gr = [x[2] / x[3] for x in tests if x[0] == "group"]
    note("H. Latency and throughput", f"nosync Holm p <= {max(ns):.2g}; group-commit ratios {min(gr):.2f}-{max(gr):.2f}; "
         f"smallest Holm p for fsync and group: {min(q for x, q in zip(tests, adj) if x[0] != 'nosync'):.2g}")

# ----------------------------------------------------------------- Table XII: ablation
e10 = rows(P, "e10_ablation.csv")
if e10:
    g = collections.OrderedDict()
    for r in e10: g.setdefault(r["config"], collections.defaultdict(list))[(r["audit"], r["threads"])].append(float(r["value"]))
    cols = [("nosync", "1"), ("nosync", "4"), ("group", "1"), ("group", "4")]
    lab = {PNM: "PNM-ABAC", "C+ without CT eval.": "\\quad without CT eval.", "C+ store-level keys": "\\quad store-level keys",
           "C+ one stripe": "\\quad one stripe"}
    nrun = len(g[PNM][cols[0]])
    body = [[lab[k]] + [ci(*mean_ci(d[cc])) for cc in cols] + [f"{st.mean(d[('p50', '1')]):.2f}"] for k, d in g.items()]
    table("tab_ablation.tex", f"Cost of individual PNM-ABAC mechanisms (k requests/s, mean $\\pm$ 95\\% CI over {nrun} runs). Each indented row removes one mechanism.",
          "tab:v2-ablation", "lrrrrr", ["Configuration", "nosync, 1 thr", "nosync, 4 thr", "group, 1 thr", "group, 4 thr", "p50, nosync 1 thr ($\\mu$s)"],
          body, resize="\\linewidth")
    b, n = st.mean(g[PNM][("nosync", "1")]), st.mean(g["C+ without CT eval."][("nosync", "1")])
    note("H. Latency and throughput", f"constant-work cost, 1 thread nosync: {b:.1f} vs {n:.1f} k/s without CT "
         f"(+{(n / b - 1) * 100:.0f}% without CT; CT lowers throughput by {(1 - b / n) * 100:.0f}%)")

# ----------------------------------------------------------------- Table XIV: aborts
e11 = rows(P, "e11_updates.csv")
if e11:
    g = collections.OrderedDict()
    for r in e11: g.setdefault(r["system"], collections.defaultdict(list))[int(r["rate_per_s"])].append(float(r["abort_rate_pct"]))
    rates = [x for x in sorted({int(r["rate_per_s"]) for r in e11}) if x > 0]
    order = ["B (TxPIM)", "B+ (TxPIM, per-key)", "C+ store-level keys", PNM]
    lab = {"B (TxPIM)": "B (TxPIM)", "B+ (TxPIM, per-key)": "B$^{+}$ (TxPIM, per-key)", "C+ store-level keys": "PNM-ABAC, store-level keys", PNM: "PNM-ABAC"}
    body = [[lab[s]] + [s3(st.mean(g[s][x])) for x in rates] for s in order]
    table("tab_updates.tex", "Grant-path abort rate (\\%) under lifecycle-update load.", "tab:v2-updates", "l" + "r" * len(rates),
          ["System"] + [f"{x}/s" for x in rates], body, place="h")
    z = [st.mean(g[s][0]) for s in order]
    note("I. Aborts under update load", f"abort rate without updates: {max(z)}%")

# ----------------------------------------------------------------- Table XV: metadata
e12 = rows(P, "e12_metadata.csv")
if e12:
    by = {r["system"]: r for r in e12}
    body = [[SYS[s], f"{float(by[s]['host_visible_B_per_req']):.0f}", f"{float(by[s]['near_memory_B_per_req']):.0f}"] for s in ORDER_PERF]
    table("tab_metadata.tex", f"Authorization metadata per request (instrumented counters with fixed record sizes, single-thread runs, {c(by[PNM]['requests'])} requests).",
          "tab:v2-metadata", "lrr", ["System", "Host-visible (B/req)", "Near-memory (B/req)"], body, place="h", resize="\\columnwidth")
    note("J. Metadata movement", f"payload per release: {by[PNM]['payload_B_per_release']} B")

# ----------------------------------------------------------------- Table XVI: DPU (release path and policy size)
runs = rows(A.dpu, "runs.csv")
if runs:
    F = 350e6
    ok = [r for r in runs if r["status"] == "verified"]
    note("K. Near-memory execution", f"runs: {len(runs)}, outputs verified byte for byte: {len(ok)}")
    grp = collections.defaultdict(list)
    for r in ok: grp[(r["mode"], r["npred"], r["mix"], r["tasklets"])].append(r)
    per = {}
    for k, v in grp.items():
        v = sorted(v, key=lambda r: int(r["n"]))
        if len(v) >= 2:
            a, b = v[0], v[-1]; dn = int(b["n"]) - int(a["n"])
            per[k] = ((int(b["logic_cycle"]) - int(a["logic_cycle"])) / dn, (int(b["num_instructions"]) - int(a["num_instructions"])) / dn)
    stages = [("0", "Evaluation"), ("1", "+ revalidation"), ("2", "+ capability and audit record"), ("3", "+ 4\\,KiB export (full release)")]
    us = lambda k: f"{per[k][0] / F * 1e6:.1f}"
    row = lambda lab, k: f"{lab} & {c(round(per[k][0]))} & {c(round(per[k][1]))} & {us(k)} \\\\"
    stages = [("0", "Evaluation"), ("1", "+ revalidation"), ("2", "+ capability and audit record"), ("3", "+ 4\\,KiB export (full release)")]
    lines = ["\\begin{table}[!t]", "\\centering", "\\scriptsize",
             "\\caption{Release cost on one simulated UPMEM DPU (350\\,MHz, one tasklet). Top: cumulative release path, 16-predicate policy. Bottom: full release for policies with identical decisions.}",
             "\\label{tab:dpu-phase}", "\\setlength{\\tabcolsep}{3pt}", "\\begin{tabular}{lrrr}", "\\toprule",
             "Stage or policy & Cycles & Instructions & $\\mu$s \\\\", "\\midrule"]
    lines += [row(lab, (m, "16", "0", "1")) for m, lab in stages]
    lines.append("\\midrule")
    # the 16-predicate constant-work release is the full-release row above
    for m, mode, preds in (("3", "Constant work", ("8", "96")), ("4", "Variable work", ("8", "16", "96"))):
        lines += [row(f"{mode}, {p} pred.", (m, p, "0", "1")) for p in preds]
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    open(os.path.join(A.out, "tab_dpu_phase.tex"), "w").write("\n".join(lines) + "\n")
    full = per[("3", "16", "0", "1")][0]
    note("K. Near-memory execution", f"share of a release: evaluation {per[('0', '16', '0', '1')][0] / full * 100:.0f}%, "
         f"capability and audit record {(per[('2', '16', '0', '1')][0] - per[('1', '16', '0', '1')][0]) / full * 100:.0f}%")
    note("K. Near-memory execution", f"one release with one tasklet: {full / F * 1e6:.0f} us")
    for t in ("1", "4", "8", "11", "16"):
        k = ("3", "16", "0", t)
        if k in per:
            note("K. Near-memory execution", f"releases per second, {t} tasklets: {F / per[k][0]:,.0f}")
    ct = [per[("3", p, "0", "1")][0] for p in preds]
    vw = [per[("4", p, "0", "1")][0] for p in preds]
    note("K. Near-memory execution", f"constant work: cycle spread {max(ct) - min(ct):.0f}; variable work 8 -> 96 predicates: "
         f"+{(vw[2] / vw[0] - 1) * 100:.0f}%")
    for r in ok:
        if r["group"] == "mixed":
            ex = open(os.path.join(A.dpu, "logs", f"w{r['id']}.export.txt")).read().strip() if os.path.exists(os.path.join(A.dpu, "logs", f"w{r['id']}.export.txt")) else ""
            m = re.search(r"grant=(\d+) deny=(\d+) stale=(\d+)", ex)
            note("K. Near-memory execution", f"mixed run: {r['n']} requests on {r['tasklets']} tasklets"
                 + (f" ({m.group(1)} grant, {m.group(2)} deny, {m.group(3)} stale)" if m else "") + ", verified")

# ----------------------------------------------------------------- numbers.md
with open(os.path.join(A.out, "numbers.md"), "w") as f:
    f.write("# Numbers quoted in the text of Section XI\n\nGenerated by scripts/make_tables.py.\n")
    last = None
    for sec, t in numbers:
        if sec != last:
            f.write(f"\n## {sec}\n\n"); last = sec
        f.write(f"- {t}\n")
print(f"wrote {len([x for x in os.listdir(A.out) if x.endswith('.tex')])} tables and numbers.md to {A.out}/")

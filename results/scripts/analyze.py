#!/usr/bin/env python3
"""KIRA: statistics over the raw benchmark samples.

Usage: python3 analyze.py RESULTS_DIR
Reads RESULTS_DIR/raw/*.csv (one sample in ns per line), sizes.json, tls.json
and loss.json (if present); writes RESULTS_DIR/summary.json and
RESULTS_DIR/tables.md.

Per series: n, median, 95% bootstrap CI of the median (percentile method,
2,000 resamples, seed 1), p95, max, mean. Differences of medians (e.g. the
authentication overhead) use an independent two-sample bootstrap of the
difference. Standard library only.
"""
import glob
import json
import os
import random
import statistics
import sys

B = 2000
SEED = 1
# The bootstrap draws from one RNG stream, so the series order fixes every CI.
# This is the order of the run reported in the paper.
FAMILY_ORDER = ["kemonly", "prim", "kira", "rec", "sigma", "sweep", "tls"]


def quantile(sorted_v, q):
    """nearest-rank quantile (q in [0, 1])"""
    if not sorted_v:
        return float("nan")
    k = max(0, min(len(sorted_v) - 1, int(round(q * (len(sorted_v) - 1)))))
    return sorted_v[k]


def boot_median_ci(v, rng):
    n = len(v)
    meds = sorted(statistics.median(rng.choices(v, k=n)) for _ in range(B))
    return quantile(meds, 0.025), quantile(meds, 0.975)


def boot_diff_ci(a, b, rng):
    na, nb = len(a), len(b)
    d = sorted(statistics.median(rng.choices(a, k=na)) - statistics.median(rng.choices(b, k=nb))
               for _ in range(B))
    return quantile(d, 0.025), quantile(d, 0.975)


def load(d):
    series = {}
    paths = glob.glob(os.path.join(d, "raw", "*.csv"))
    key = lambda p: (FAMILY_ORDER.index(os.path.basename(p).split(".")[0]), os.path.basename(p))
    for path in sorted(paths, key=key):
        name = os.path.basename(path)[:-4]
        with open(path) as f:
            series[name] = [int(x) for x in f if x.strip()]
    return series


def summarize(series):
    rng = random.Random(SEED)
    out = {}
    for name, v in series.items():
        s = sorted(v)
        lo, hi = boot_median_ci(v, rng)
        out[name] = {
            "n": len(v),
            "median": statistics.median(v),
            "ci_lo": lo,
            "ci_hi": hi,
            "p95": quantile(s, 0.95),
            "max": s[-1],
            "mean": statistics.fmean(v),
        }
    return out


def us(x):
    return f"{x / 1000:,.1f}"


def ms(x):
    return f"{x / 1e6:,.2f}"


def row_us(summ, name, label):
    s = summ[name]
    return (f"|{label}|{us(s['median'])}|{us(s['ci_lo'])}–{us(s['ci_hi'])}|"
            f"{us(s['p95'])}|{us(s['max'])}|{s['n']}|")


def main(d):
    series = load(d)
    summ = summarize(series)
    sizes = json.load(open(os.path.join(d, "sizes.json")))
    tls = json.load(open(os.path.join(d, "tls.json")))
    loss = None
    if os.path.exists(os.path.join(d, "loss.json")):
        loss = json.load(open(os.path.join(d, "loss.json")))
    rng = random.Random(SEED + 1)
    derived = {}

    L = []
    hdr = "|Series|median (µs)|95% CI of median (µs)|p95 (µs)|max (µs)|n|\n|---|---|---|---|---|---|"

    L.append("## Primitives\n")
    L.append(hdr)
    for n in sorted(k for k in summ if k.startswith("prim.")):
        L.append(row_us(summ, n, n[5:]))

    L.append("\n## Handshakes (per step and per party)\n")
    L.append(hdr)
    for pfx in ["kira.s1", "kira.s2", "kira.s3", "kemonly.s1", "kemonly.s2", "kemonly.s3",
                "sigma.s1_mldsa44", "sigma.s2_mldsa44", "sigma.s2_mldsa65"]:
        for step in ["I1", "R1", "I2", "R2", "I_total", "R_total", "total"]:
            n = f"{pfx}.{step}"
            if n in summ:
                L.append(row_us(summ, n, n))

    L.append("\n## TLS 1.3 (OpenSSL, in-memory, mutual ML-DSA certificates)\n")
    L.append(hdr)
    for n in sorted(k for k in summ if k.startswith("tls.")):
        L.append(row_us(summ, n, n))

    L.append("\n## Records and in-channel re-key\n")
    L.append(hdr)
    for n in sorted(k for k in summ if k.startswith("rec.")):
        L.append(row_us(summ, n, n))

    # derived comparisons
    L.append("\n## Derived comparisons (difference of medians, 95% bootstrap CI)\n")
    L.append("|Comparison|median difference (µs)|95% CI (µs)|ratio of medians|\n|---|---|---|---|")
    comps = []
    for s in (1, 2, 3):
        comps.append((f"auth overhead suite {s} (kira − kemonly), total", f"kira.s{s}.total", f"kemonly.s{s}.total"))
        comps.append((f"auth overhead suite {s}, initiator", f"kira.s{s}.I_total", f"kemonly.s{s}.I_total"))
        comps.append((f"auth overhead suite {s}, responder", f"kira.s{s}.R_total", f"kemonly.s{s}.R_total"))
    comps += [
        ("sigma(512, ML-DSA-44) − kira suite 1, initiator", "sigma.s1_mldsa44.I_total", "kira.s1.I_total"),
        ("sigma(512, ML-DSA-44) − kira suite 1, responder", "sigma.s1_mldsa44.R_total", "kira.s1.R_total"),
        ("sigma(768, ML-DSA-65) − kira suite 2, initiator", "sigma.s2_mldsa65.I_total", "kira.s2.I_total"),
        ("sigma(768, ML-DSA-65) − kira suite 2, responder", "sigma.s2_mldsa65.R_total", "kira.s2.R_total"),
        ("sigma(768, ML-DSA-44) − kira suite 2, total", "sigma.s2_mldsa44.total", "kira.s2.total"),
        ("TLS X25519MLKEM768+ML-DSA-65 − kira suite 2, total", "tls.x25519mlkem768_mldsa65.total", "kira.s2.total"),
        ("full handshake re-run − in-channel re-key, suite 1", "kira.s1.total", "rec.s1.rekey.total"),
        ("full handshake re-run − in-channel re-key, suite 2", "kira.s2.total", "rec.s2.rekey.total"),
        ("OpenSSL − mlkem-native ML-KEM-768 encaps", "prim.openssl_mlkem768.encaps", "prim.mlkem768.encaps"),
        ("OpenSSL − mlkem-native ML-KEM-768 decaps", "prim.openssl_mlkem768.decaps", "prim.mlkem768.decaps"),
    ]
    for label, a, b in comps:
        if a in series and b in series:
            lo, hi = boot_diff_ci(series[a], series[b], rng)
            dm = summ[a]["median"] - summ[b]["median"]
            ratio = summ[a]["median"] / summ[b]["median"]
            derived[label] = {"diff": dm, "ci_lo": lo, "ci_hi": hi, "ratio": ratio}
            L.append(f"|{label}|{us(dm)}|{us(lo)}–{us(hi)}|{ratio:.2f}|")

    # public-key operation floor: sum of primitive medians (and means) per
    # party; the remainder is hashing, KMAC, AEAD, CBOR encoding and copies.
    # Means are additive (E[X+Y] = E[X] + E[Y]); medians are not, which
    # matters for variable-time ML-DSA signing.
    L.append("\n## Public-key operation floor vs measured (per party; remainder = symmetric + encoding)\n")
    L.append("|Protocol|party|operations|floor of medians (µs)|measured median (µs)|remainder share (medians)|"
             "floor of means (µs)|measured mean (µs)|remainder share (means)|\n|---|---|---|---|---|---|---|---|---|")
    kem = {1: "mlkem512", 2: "mlkem768", 3: "mlkem1024"}
    plans = []
    for s in (1, 2, 3):
        k = kem[s]
        plans.append((f"kira.s{s}", "I", [f"{k}.keygen", f"{k}.encaps", f"{k}.decaps", f"{k}.decaps"]))
        plans.append((f"kira.s{s}", "R", [f"{k}.decaps", f"{k}.encaps", f"{k}.encaps"]))
        plans.append((f"kemonly.s{s}", "I", [f"{k}.keygen", f"{k}.decaps"]))
        plans.append((f"kemonly.s{s}", "R", [f"{k}.encaps"]))
    for tag, s, sig in (("s1_mldsa44", 1, "mldsa44"), ("s2_mldsa44", 2, "mldsa44"), ("s2_mldsa65", 2, "mldsa65")):
        k = kem[s]
        plans.append((f"sigma.{tag}", "I", [f"{k}.keygen", f"{k}.decaps", f"{sig}.sign", f"{sig}.verify"]))
        plans.append((f"sigma.{tag}", "R", [f"{k}.encaps", f"{sig}.sign", f"{sig}.verify"]))
    for p, party, ops in plans:
        meas = f"{p}.{party}_total"
        if meas not in summ or not all("prim." + o in summ for o in ops):
            continue
        floor = sum(summ["prim." + o]["median"] for o in ops)
        m = summ[meas]["median"]
        floor_mean = sum(summ["prim." + o]["mean"] for o in ops)
        mm = summ[meas]["mean"]
        derived[f"floor.{p}.{party}"] = {"floor": floor, "measured": m, "floor_mean": floor_mean, "measured_mean": mm}
        L.append(f"|{p}|{party}|{' + '.join(o.split('.')[1] for o in ops)}|{us(floor)}|{us(m)}|"
                 f"{(m - floor) / m:.0%}|{us(floor_mean)}|{us(mm)}|{(mm - floor_mean) / mm:.0%}|")

    L.append("\n## Responder (gateway) throughput, one core, derived from the R_total median\n")
    L.append("|Protocol|R_total median (µs)|handshakes/s/core|\n|---|---|---|")
    for n in ["kira.s1.R_total", "kira.s2.R_total", "kira.s3.R_total", "kemonly.s1.R_total",
              "kemonly.s2.R_total", "sigma.s1_mldsa44.R_total", "sigma.s2_mldsa65.R_total",
              "tls.x25519mlkem768_mldsa65.server", "tls.mlkem512_mldsa44.server"]:
        if n in summ:
            m = summ[n]["median"]
            derived["throughput." + n] = 1e9 / m
            L.append(f"|{n}|{us(m)}|{1e9 / m:,.0f}|")

    L.append("\n## Bytes on the wire (KIRA packet format; TLS records as sent)\n")
    L.append("|Protocol|m1|m2|m3|total|flows|\n|---|---|---|---|---|---|")
    for p in ["kira.s1", "kira.s2", "kira.s3", "kemonly.s1", "kemonly.s2", "kemonly.s3",
              "sigma.s1_mldsa44", "sigma.s2_mldsa44", "sigma.s2_mldsa65"]:
        m = [sizes.get(f"bytes.{p}.m{i}") for i in (1, 2, 3)]
        tot = sum(x for x in m if x)
        flows = sum(1 for x in m if x)
        L.append(f"|{p}|{m[0]}|{m[1]}|{m[2] if m[2] else '—'}|{tot:,}|{flows}|")
    for tag, t in tls.items():
        if isinstance(t, dict):
            L.append(f"|tls.{tag}|c→s {t['bytes_c2s']:,}|s→c {t['bytes_s2c']:,}|—|"
                     f"{t['bytes_c2s'] + t['bytes_s2c']:,}|{t['flights']}|")
    for s in (1, 2, 3):
        L.append(f"|re-key suite {s} (REKEY_EK + REKEY_CT records)|{sizes[f'bytes.rec.s{s}.rekey_ek']}|"
                 f"{sizes[f'bytes.rec.s{s}.rekey_ct']}|—|"
                 f"{sizes[f'bytes.rec.s{s}.rekey_ek'] + sizes[f'bytes.rec.s{s}.rekey_ct']:,}|2|")

    L.append("\n## Re-key interval sweep (1,000 I→R records of 16 B, incl. the initial handshake)\n")
    L.append("|Suite|Policy|CPU time median (ms)|95% CI (ms)|bytes sent|\n|---|---|---|---|---|")
    for s in (1, 2):
        for pol in ["rekey0", "rekey100", "rekey50", "rekey10", "rekey1", "rerun100", "rerun50", "rerun10"]:
            n = f"sweep.s{s}.{pol}"
            if n in summ:
                x = summ[n]
                label = {"rekey0": "no re-key"}.get(pol, pol.replace("rekey", "re-key every ").replace("rerun", "handshake re-run every "))
                L.append(f"|{s}|{label}|{ms(x['median'])}|{ms(x['ci_lo'])}–{ms(x['ci_hi'])}|"
                         f"{sizes[f'bytes.{n}']:,}|")

    L.append("\n## Memory (host arm64; indicative only)\n")
    L.append("|Item|bytes|\n|---|---|")
    for k in sorted(k for k in sizes if k.startswith("stack.") or k.startswith("sizeof.")):
        L.append(f"|{k}|{sizes[k]:,}|")

    if loss:
        L.append("\n## Simulated lossy 802.15.4 link (see lossim.py for the model)\n")
        L.append("|Protocol|transport|frame loss|completion rate|median time (s)|p95 time (s)|mean frames sent|airtime at p=0 (ms)|\n|---|---|---|---|---|---|---|---|")
        for r in loss["rows"]:
            L.append(f"|{r['protocol']}|{r['transport']}|{r['p']:.2f}|{r['completion']:.4f}|{r['t_med']:.2f}|"
                     f"{r['t_p95']:.2f}|{r['frames_mean']:.1f}|{r['airtime0_ms']:.1f}|")

    with open(os.path.join(d, "tables.md"), "w") as f:
        f.write("# KIRA benchmark tables (generated by scripts/analyze.py)\n\n")
        f.write("\n".join(L) + "\n")
    with open(os.path.join(d, "summary.json"), "w") as f:
        json.dump({"series": summ, "derived": derived}, f, indent=1)
    print(f"analyze.py: {len(summ)} series -> {d}/tables.md, summary.json")


if __name__ == "__main__":
    main(sys.argv[1])

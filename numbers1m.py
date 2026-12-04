"""Every number the paper, README and trailer quote, computed from the final scan in one place.

usage: python3 numbers1m.py data/1m/final.jsonl [badkeys.json gcd.json] > data/1m/numbers.json
Definitions (one per metric, used everywhere):
  dkim domain    a domain with at least one live (non-revoked, parseable) key under our selectors
  weakest        the shortest live RSA key of a domain (Wang et al. convention)
  strongest      the longest live RSA key of a domain (DNSVerdict convention)
  enforcing      DMARC p=reject or p=quarantine
"""

import collections
import json
import sys

from analyze import live_keys

BUCKETS = [(1, 1000), (1001, 10000), (10001, 100000), (100001, 1000000)]
N_SEL = 55


def pct(a: int, b: int) -> float:
    return round(100 * a / b, 1) if b else 0.0


def main(path: str, extra: list[str]) -> None:
    rows = collections.defaultdict(collections.Counter)  # bucket -> counters
    mod = {}  # modulus -> [bits, set(domains), set(enforcing domains), Counter(sel)]
    sel_err = sel_total = 0
    for line in open(path):
        r = json.loads(line)
        b = next(f"{lo}-{hi}" for lo, hi in BUCKETS if lo <= r["rank"] <= hi)
        c = rows[b]
        c["domains"] += 1
        sel_err += r.get("sel_errs", 0)
        sel_total += N_SEL
        rsa = [k for k in live_keys(r) if k.get("alg") == "rsa" and k.get("bits")]
        if not live_keys(r):
            continue
        c["dkim"] += 1
        if not rsa:
            continue
        lo_b, hi_b = min(k["bits"] for k in rsa), max(k["bits"] for k in rsa)
        enf = ((r.get("dmarc") or {}).get("p") or "") in ("reject", "quarantine")
        c["weakest_le1024"] += lo_b <= 1024
        c["weakest_lt1024"] += lo_b < 1024
        c["weakest_le512"] += lo_b <= 512
        c["strongest_le1024"] += hi_b <= 1024
        c["stale_mix"] += lo_b <= 1024 and hi_b >= 2048
        c["weakest_le1024_enforcing"] += lo_b <= 1024 and enf
        for k in rsa:
            m = mod.setdefault(k["n"], [k["bits"], set(), set(), collections.Counter()])
            m[1].add(r["d"])
            if enf:
                m[2].add(r["d"])
            m[3][k["sel"]] += 1
    tot = collections.Counter()
    for c in rows.values():
        tot.update(c)
    rows["all"] = tot
    top10k = rows["1-1000"] + rows["1001-10000"]
    rows["1-10000"] = top10k
    table = {}
    for b, c in rows.items():
        d = c["dkim"]
        table[b] = {**dict(c), "pct_weakest_le1024": pct(c["weakest_le1024"], d),
                    "pct_strongest_le1024": pct(c["strongest_le1024"], d), "pct_stale_mix": pct(c["stale_mix"], d),
                    "pct_dkim": pct(d, c["domains"])}
    m1024 = [m for m in mod.values() if m[0] == 1024]
    shared10 = sorted((m for m in m1024 if len(m[1]) >= 10), key=lambda m: -len(m[1]))
    out = {
        "by_bucket": table,
        "selector_query_fail_pct": round(100 * sel_err / sel_total, 2),
        "distinct_moduli": len(mod),
        "distinct_1024": len(m1024),
        "distinct_1024_single_domain": sum(1 for m in m1024 if len(m[1]) == 1),
        "distinct_1024_shared_10plus": len(shared10),
        "domains_on_1024_shared_10plus": len(set().union(*(m[1] for m in shared10))) if shared10 else 0,
        "largest_1024_groups": [{"domains": len(m[1]), "enforcing": len(m[2]), "sel": m[3].most_common(1)[0][0]}
                                for m in shared10[:5]],
        "distinct_lt1024": sum(1 for m in mod.values() if m[0] < 1024),
        "distinct_le512": sum(1 for m in mod.values() if m[0] <= 512),
    }
    for p in extra:
        out[p.rsplit("/", 1)[-1].removesuffix(".json")] = json.load(open(p))
    json.dump(out, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])

# /// script
# requires-python = ">=3.11"
# dependencies = ["dnspython", "cryptography"]
# ///
"""Item 6f: re-query selectors the 55-selector list missed (brevo1, brevo2, m1) for the domains
whose strongest live RSA key is <= 1024 bits, and recompute the headline shares.

DNS reads only, paced (default 150 qps) against a public resolver. Resumable: raw answers are
appended to a cache file, a rerun skips domains already done.

usage: uv run rescan_selectors.py FINAL.jsonl NUMBERS.json OUT.json [--ns 1.1.1.1] [--qps 150]
"""

import argparse
import asyncio
import collections
import json
import time
from pathlib import Path

import dns.asyncresolver
import dns.exception
import dns.rdatatype
import dns.resolver
from analyze import live_keys
from scan import parse_key

SELECTORS = ["brevo1", "brevo2", "m1"]
BUCKETS = [
    ("1-1000", 1, 1000),
    ("1-10000", 1, 10000),
    ("1001-10000", 1001, 10000),
    ("10001-100000", 10001, 100000),
    ("100001-1000000", 100001, 1000000),
]


def population(final: str) -> list[dict]:
    pop = []
    for line in Path(final).read_text().splitlines():
        r = json.loads(line)
        rsa = [k for k in live_keys(r) if k.get("alg") == "rsa" and k.get("bits")]
        if rsa and max(k["bits"] for k in rsa) <= 1024:
            pop.append(
                {
                    "rank": r["rank"],
                    "d": r["d"],
                    "lo": min(k["bits"] for k in rsa),
                    "hi": max(k["bits"] for k in rsa),
                    "wild": bool(r.get("wild")),
                }
            )
    return pop


class Pacer:
    def __init__(self, qps: float):
        self.step, self.next, self.lock = 1 / qps, 0.0, asyncio.Lock()

    async def wait(self) -> None:
        async with self.lock:
            now = time.monotonic()
            self.next = max(self.next, now) + self.step
            delay = self.next - self.step - now
        if delay > 0:
            await asyncio.sleep(delay)


async def query(r: dns.asyncresolver.Resolver, pacer: Pacer, name: str) -> dict:
    for attempt in range(3):
        await pacer.wait()
        try:
            ans = await r.resolve(name, "TXT", raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return {"st": "nx"}
        except (dns.resolver.NoNameservers, dns.exception.Timeout):
            await asyncio.sleep(1 + attempt)
            continue
        except Exception as e:  # noqa: BLE001
            return {"st": f"err:{type(e).__name__}"}
        cname = ans.canonical_name.to_text().rstrip(".").lower()
        out: dict = {"st": "nodata"}
        if cname != name.lower():
            out["cname"] = cname
        for rd in ans.rrset or []:
            if rd.rdtype == dns.rdatatype.TXT:
                t = b"".join(rd.strings).decode("utf-8", "replace")
                if "p=" in t or "v=dkim1" in t.lower():
                    k = parse_key(t)
                    out["st"] = "ok"
                    out["key"] = {
                        x: k[x] for x in ("bits", "sha256", "revoked", "k", "err") if x in k
                    }
                    break
        return out
    return {"st": "fail"}


def load_cache(cache: Path) -> dict[str, dict]:
    done: dict[str, dict] = {}
    if cache.exists():
        for line in cache.read_text().splitlines():
            o = json.loads(line)
            done[o["d"]] = o["res"]
    return done


async def run(pop: list[dict], ns: str, qps: float, done: dict[str, dict], fh) -> None:
    todo = [p for p in pop if p["d"] not in done]
    r = dns.asyncresolver.Resolver(configure=False)
    r.nameservers = [ns]
    r.lifetime, r.timeout = 6.0, 3.0
    pacer, sem = Pacer(qps), asyncio.Semaphore(300)
    n = 0

    async def one(p: dict) -> None:
        nonlocal n
        async with sem:
            res = dict(
                zip(
                    SELECTORS,
                    await asyncio.gather(
                        *(query(r, pacer, f"{s}._domainkey.{p['d']}") for s in SELECTORS)
                    ),
                )
            )
        done[p["d"]] = res
        fh.write(json.dumps({"d": p["d"], "res": res}) + "\n")
        n += 1
        if n % 2000 == 0:
            fh.flush()
            print(f"{n}/{len(todo)}", flush=True)

    await asyncio.gather(*(one(p) for p in todo))


def summarize(pop: list[dict], done: dict[str, dict], numbers: dict) -> dict:
    per_sel = {s: collections.Counter() for s in SELECTORS}
    cn: dict[str, collections.Counter] = {s: collections.Counter() for s in SELECTORS}
    bucket = {b: collections.Counter() for b, _, _ in BUCKETS}
    for p in pop:
        res = done[p["d"]]
        new = []
        for s in SELECTORS:
            o = res[s]
            per_sel[s][o["st"]] += 1
            k = o.get("key")
            if o["st"] == "ok" and k and k.get("bits") and not k.get("revoked"):
                new.append(k["bits"])
                per_sel[s]["live"] += 1
                per_sel[s][
                    "ge2048" if k["bits"] >= 2048 else "le1024" if k["bits"] <= 1024 else "mid"
                ] += 1
                if p["wild"]:
                    per_sel[s]["on_wild_zone"] += 1
                if o.get("cname"):
                    parts = o["cname"].split(".")
                    cn[s][".".join(parts[-3:])] += 1
        hi = max([p["hi"], *new])
        lo = min([p["lo"], *new])
        for b, a, z in BUCKETS:
            if a <= p["rank"] <= z:
                c = bucket[b]
                c["population"] += 1
                c["gain_any"] += bool(new)
                c["gain_ge2048"] += max(new, default=0) >= 2048
                c["to_mixed"] += hi >= 2048  # lo <= 1024 always holds here
                c["to_mid"] += 1024 < hi < 2048
                c["new_le1024_key"] += any(x <= 1024 for x in new)
                c["weakest_drops_below_old"] += lo < p["lo"]
    base = numbers["by_bucket"]
    table = {}
    for b, c in bucket.items():
        o = base[b]
        d = o["dkim"]
        sle = o["strongest_le1024"] - c["to_mixed"] - c["to_mid"]
        mix = o["stale_mix"] + c["to_mixed"]
        table[b] = {
            **dict(c),
            "dkim_domains": d,
            "old_pct_strongest_le1024": o["pct_strongest_le1024"],
            "new_pct_strongest_le1024": round(100 * sle / d, 1),
            "old_pct_stale_mix": o["pct_stale_mix"],
            "new_pct_stale_mix": round(100 * mix / d, 1),
            "pct_weakest_le1024": o["pct_weakest_le1024"],
            "population_check": o["strongest_le1024"],
        }
    return {
        "selectors": SELECTORS,
        "population": len(pop),
        "per_selector": {s: dict(c) for s, c in per_sel.items()},
        "cname_suffix_of_live_keys": {s: cn[s].most_common(8) for s in SELECTORS},
        "by_bucket": table,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("final")
    ap.add_argument("numbers")
    ap.add_argument("out")
    ap.add_argument("--ns", default="1.1.1.1")
    ap.add_argument("--qps", type=float, default=150)
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    pop = population(a.final)
    if a.limit:
        pop = pop[: a.limit]
    cache = Path(a.out).with_suffix(".cache.jsonl")
    done = load_cache(cache)
    with cache.open("a") as fh:
        asyncio.run(run(pop, a.ns, a.qps, done, fh))
    out = summarize(pop, done, json.loads(Path(a.numbers).read_text()))
    out["per_domain_gain"] = {
        p["d"]: {s: done[p["d"]][s] for s in SELECTORS if done[p["d"]][s].get("key")}
        for p in pop
        if any(done[p["d"]][s].get("key") for s in SELECTORS)
    }
    Path(a.out).write_text(json.dumps(out, indent=1))
    print(json.dumps({k: v for k, v in out.items() if k != "per_domain_gain"}, indent=1))


if __name__ == "__main__":
    main()

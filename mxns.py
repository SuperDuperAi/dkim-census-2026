# /// script
# requires-python = ">=3.11"
# dependencies = ["dnspython>=2.6"]
# ///
"""MX and NS for every domain that has live DKIM in a scan: who receives its mail and who
hosts its DNS. One JSON line per domain."""

import argparse
import asyncio
import json

import dns.asyncresolver


async def q(r, name, t):
    try:
        a = await r.resolve(name, t, raise_on_no_answer=False)
        return sorted(x.to_text().split()[-1].rstrip(".").lower() for x in (a.rrset or []))
    except Exception:  # noqa: BLE001
        return None


async def main(a):
    r = dns.asyncresolver.Resolver(configure=a.ns is None)
    if a.ns:
        r.nameservers = [a.ns]
    r.lifetime = 8
    doms = []
    for line in open(a.scan):
        rec = json.loads(line)
        if any(not k.get("revoked") and not k.get("err") for k in rec["keys"]):
            doms.append(rec["d"])
    sem = asyncio.Semaphore(a.concurrency)
    with open(a.out, "w") as f:

        async def one(d):
            async with sem:
                mx, ns = await asyncio.gather(q(r, d, "MX"), q(r, d, "NS"))
            f.write(json.dumps({"d": d, "mx": mx, "ns": ns}) + "\n")

        for i in range(0, len(doms), 5000):
            await asyncio.gather(*(one(d) for d in doms[i : i + 5000]))
    print("domains", len(doms))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("scan")
    ap.add_argument("--out", required=True)
    ap.add_argument("--ns", default=None)
    ap.add_argument("--concurrency", type=int, default=300)
    asyncio.run(main(ap.parse_args()))

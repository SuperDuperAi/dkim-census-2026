# /// script
# requires-python = ">=3.11"
# dependencies = ["dnspython>=2.6", "cryptography>=42"]
# ///
"""DKIM key census: for each domain, query <selector>._domainkey.<domain> TXT over a
fixed selector list, plus _dmarc.<domain>. One JSON line per domain. Resumable.

Passive: only public DNS TXT lookups, the same a receiving mail server makes.
"""

import argparse
import asyncio
import base64
import collections
import csv
import hashlib
import json
import sys
import time
from pathlib import Path

import dns.asyncresolver
import dns.exception
import dns.rdatatype
import dns.resolver
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa


def parse_tags(txt: str) -> dict[str, str]:
    tags = {}
    for part in txt.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = "".join(v.split())
    return tags


def parse_key(txt: str) -> dict:
    """Describe one DKIM key record. Never raises."""
    tags = parse_tags(txt)
    out: dict = {"k": tags.get("k", "rsa").lower()}
    if "t" in tags:
        out["t"] = tags["t"]
    p = tags.get("p")
    if p is None:
        out["err"] = "no-p"
        return out
    if p == "":
        out["revoked"] = True
        return out
    try:
        der = base64.b64decode(p + "=" * (-len(p) % 4))
    except Exception:  # noqa: BLE001
        out["err"] = "b64"
        return out
    out["sha256"] = hashlib.sha256(der).hexdigest()[:16]
    key = None
    try:
        key = serialization.load_der_public_key(der)
    except Exception:  # noqa: BLE001
        # some publishers put a bare PKCS#1 RSAPublicKey instead of SPKI
        try:
            pem = b"-----BEGIN RSA PUBLIC KEY-----\n" + base64.encodebytes(der) + b"-----END RSA PUBLIC KEY-----\n"
            key = serialization.load_pem_public_key(pem)
            out["pkcs1"] = True
        except Exception:  # noqa: BLE001  parse_key never raises
            if out["k"] == "ed25519" and len(der) == 32:
                out["bits"] = 256
                return out
            out["err"] = "der"
            out["plen"] = len(der)
            return out
    if isinstance(key, rsa.RSAPublicKey):
        nums = key.public_numbers()
        out["alg"] = "rsa"
        out["bits"] = key.key_size
        out["e"] = nums.e
        out["n"] = format(nums.n, "x")
    elif isinstance(key, ed25519.Ed25519PublicKey):
        out["alg"] = "ed25519"
        out["bits"] = 256
    else:
        out["alg"] = type(key).__name__
    return out


class Scanner:
    def __init__(self, nameserver: str | None, timeout: float, selectors: list[str], shortcut: bool, inflight: int = 1500):
        r = dns.asyncresolver.Resolver(configure=nameserver is None)
        if nameserver:
            r.nameservers = [nameserver]
        r.lifetime = timeout
        r.timeout = timeout / 2
        self.r = r
        self.selectors = selectors
        self.shortcut = shortcut
        # cap on DNS queries in flight: above unbound's request list it drops them silently
        self.qsem = asyncio.Semaphore(inflight)

    async def txt(self, name: str) -> tuple[str, list[str], str | None]:
        """-> (status, [txt strings], cname target). One retry on timeout/servfail."""
        st = await self._txt(name)
        if st[0] in ("timeout", "servfail"):
            await asyncio.sleep(1.0)
            st2 = await self._txt(name)
            if st2[0] not in ("timeout", "servfail"):
                return st2
        return st

    async def _txt(self, name: str) -> tuple[str, list[str], str | None]:
        async with self.qsem:
            return await self._txt_raw(name)

    async def _txt_raw(self, name: str) -> tuple[str, list[str], str | None]:
        try:
            ans = await self.r.resolve(name, "TXT", raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return "nx", [], None
        except dns.resolver.NoNameservers:
            return "servfail", [], None
        except dns.exception.Timeout:
            return "timeout", [], None
        except Exception as e:  # noqa: BLE001
            return f"err:{type(e).__name__}", [], None
        cname = None
        if ans.canonical_name and ans.canonical_name.to_text().rstrip(".").lower() != name.lower():
            cname = ans.canonical_name.to_text().rstrip(".")
        txts = []
        if ans.rrset is not None:
            for rd in ans.rrset:
                if rd.rdtype == dns.rdatatype.TXT:
                    txts.append(b"".join(rd.strings).decode("utf-8", "replace"))
        return ("ok" if txts else "nodata"), txts, cname

    async def domain(self, rank: int, d: str) -> dict:
        rec: dict = {"rank": rank, "d": d}
        dm_task = asyncio.create_task(self.txt(f"_dmarc.{d}"))
        ent_status, _, _ = await self.txt(f"_domainkey.{d}")
        rec["ent"] = ent_status
        # a selector nobody uses: if it answers, the zone has a *._domainkey wildcard
        _wst, wtx, _ = await self.txt(f"zq7xk2-nosuch._domainkey.{d}")
        if wtx:
            rec["wild"] = wtx[0][:120]
        keys = []
        if not (self.shortcut and ent_status == "nx"):
            res = await asyncio.gather(*(self.txt(f"{s}._domainkey.{d}") for s in self.selectors))
            errs = collections.Counter()
            for s, (st, txts, cname) in zip(self.selectors, res):
                if st not in ("ok", "nx", "nodata"):
                    errs[st] += 1
                for t in txts:
                    if "p=" not in t and "v=dkim1" not in t.lower():
                        continue
                    k = parse_key(t)
                    k["sel"] = s
                    if cname:
                        k["cname"] = cname
                    keys.append(k)
            if errs:
                rec["sel_errs"] = sum(errs.values())
                rec["sel_err_kinds"] = dict(errs)
        rec["keys"] = keys
        dst, dtxts, _ = await dm_task
        dmarc = [t for t in dtxts if t.lower().startswith("v=dmarc1")]
        if dmarc:
            tags = parse_tags(dmarc[0])
            rec["dmarc"] = {"p": tags.get("p", "").lower(), "sp": tags.get("sp", "").lower(), "pct": tags.get("pct", "")}
        else:
            rec["dmarc_status"] = dst
        return rec


def read_tranco(path: Path, start: int, limit: int) -> list[tuple[int, str]]:
    out = []
    with path.open() as f:
        for row in csv.reader(f):
            rank = int(row[0])
            if rank < start:
                continue
            if rank >= start + limit:
                break
            out.append((rank, row[1].strip().lower()))
    return out


async def main_async(a: argparse.Namespace) -> None:
    selectors = [s.strip() for s in Path(a.selectors).read_text().split() if s.strip()]
    todo = read_tranco(Path(a.tranco), a.start, a.limit)
    out = Path(a.out)
    done: set[str] = set()
    if out.exists():
        for line in out.open():
            try:
                done.add(json.loads(line)["d"])
            except Exception:  # noqa: BLE001, S112
                continue
    todo = [x for x in todo if x[1] not in done]
    print(f"{len(todo)} domains to scan ({len(done)} already done), {len(selectors)} selectors", file=sys.stderr)
    sc = Scanner(a.ns, a.timeout, selectors, not a.no_shortcut, a.inflight)
    sem = asyncio.Semaphore(a.concurrency)
    t0 = time.time()
    n = 0
    with out.open("a") as f:

        async def one(rank: int, d: str) -> None:
            nonlocal n
            async with sem:
                rec = await sc.domain(rank, d)
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
            n += 1
            if n % 1000 == 0:
                f.flush()
                el = time.time() - t0
                print(f"{n}/{len(todo)} {n / el:.1f} dom/s", file=sys.stderr)

        # feed in chunks so we do not hold a million tasks at once
        chunk = 5000
        for i in range(0, len(todo), chunk):
            await asyncio.gather(*(one(r, d) for r, d in todo[i : i + chunk]))
    print(f"done {n} in {time.time() - t0:.0f}s", file=sys.stderr)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tranco", required=True)
    ap.add_argument("--start", type=int, default=1)
    ap.add_argument("--limit", type=int, default=10000)
    ap.add_argument("--selectors", default=str(Path(__file__).with_name("selectors.txt")))
    ap.add_argument("--ns", default=None, help="resolver IP, e.g. 127.0.0.1 (unbound)")
    ap.add_argument("--timeout", type=float, default=6.0)
    ap.add_argument("--concurrency", type=int, default=100, help="domains in flight")
    ap.add_argument("--inflight", type=int, default=1500, help="DNS queries in flight per process")
    ap.add_argument("--no-shortcut", action="store_true", help="query selectors even if _domainkey is NXDOMAIN")
    ap.add_argument("--out", required=True)
    asyncio.run(main_async(ap.parse_args()))


if __name__ == "__main__":
    main()

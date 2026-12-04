# /// script
# requires-python = ">=3.11"
# dependencies = ["gmpy2>=2.2"]
# ///
"""Batch GCD (Bernstein product/remainder tree) over the unique RSA moduli of a scan.

For each modulus N_i computes gcd(N_i, prod_{j!=i} N_j). A result > 1 means N_i shares
a prime with another modulus in the set. Prints only counts and key fingerprints
(sha256 prefix, domain, selector), never factors: this is a measurement, not a toolkit.

Known-answer control: --selftest plants two moduli sharing a prime and checks they are found.
"""

import argparse
import hashlib
import json
import random
import sys
import time

import gmpy2
from gmpy2 import mpz


def product_tree(xs: list) -> list[list]:
    tree = [xs]
    while len(tree[-1]) > 1:
        lvl = tree[-1]
        tree.append([lvl[i] * lvl[i + 1] if i + 1 < len(lvl) else lvl[i] for i in range(0, len(lvl), 2)])
    return tree


def batch_gcd(ns: list) -> list:
    tree = product_tree(ns)
    rems = tree.pop()
    while tree:
        lvl = tree.pop()
        rems = [rems[i // 2] % (lvl[i] * lvl[i]) for i in range(len(lvl))]
    return [gmpy2.gcd(r // n, n) for r, n in zip(rems, ns)]


def selftest() -> None:
    rs = gmpy2.random_state(7)

    def prime(bits: int):
        return gmpy2.next_prime(gmpy2.mpz_urandomb(rs, bits) | (mpz(1) << (bits - 1)))

    shared = prime(256)
    ns = [prime(256) * prime(256) for _ in range(200)]
    i, j = 17, 150
    ns[i] = shared * prime(256)
    ns[j] = shared * prime(256)
    g = batch_gcd(ns)
    hits = [k for k, x in enumerate(g) if x != 1]
    assert hits == [i, j], hits
    assert g[i] == shared
    print("selftest ok: planted pair found, no false hits among 200")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("scan", nargs="*", help="scan jsonl files")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    if a.selftest:
        selftest()
        return
    where: dict[int, list] = {}
    for path in a.scan:
        for line in open(path):
            r = json.loads(line)
            for k in r["keys"]:
                if k.get("n"):
                    where.setdefault(int(k["n"], 16), []).append((r["d"], k["sel"], k.get("bits")))
    ns = [mpz(n) for n in where]
    random.Random(1).shuffle(ns)
    print(f"{len(ns)} unique moduli", file=sys.stderr)
    t0 = time.time()
    g = batch_gcd(ns)
    print(f"batch gcd {time.time() - t0:.0f}s", file=sys.stderr)
    hits = []
    for n, x in zip(ns, g):
        if x != 1:
            fp = hashlib.sha256(int(n).to_bytes((int(n).bit_length() + 7) // 8, "big")).hexdigest()[:16]
            hits.append({"fp": fp, "full_modulus": x == n, "uses": where[int(n)]})
    print(json.dumps({"unique_moduli": len(ns), "hits": len(hits)}))
    if a.out:
        with open(a.out, "w") as f:
            json.dump(hits, f, indent=1)


if __name__ == "__main__":
    main()

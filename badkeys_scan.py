# /// script
# requires-python = ">=3.11"
# dependencies = ["badkeys==0.0.22", "gmpy2"]
# ///
"""Run badkeys over every distinct RSA modulus in scan output (second known-weak check next to batchgcd.py).

usage: uv run badkeys_scan.py --selftest
       uv run badkeys_scan.py scan1.jsonl [scan2.jsonl ...] > badkeys.json
Prints counts per check and sha256 fingerprints of flagged keys only, never factors.
Needs the blocklist once: uv run --with badkeys==0.0.22 badkeys --update-bl
"""

import hashlib
import json
import sys
from collections import Counter

import badkeys
import gmpy2


def flagged(n: int, e: int) -> list[str]:
    # checkrsa returns {check_name: details}; details may hold factors, which we drop here
    return sorted(badkeys.checkrsa(n, e).keys())


def selftest() -> None:
    rs = gmpy2.random_state(7)
    p = gmpy2.next_prime(gmpy2.mpz_urandomb(rs, 512) | (1 << 511))
    q = gmpy2.next_prime(p + 2**20)  # close primes -> Fermat
    assert "fermat" in flagged(int(p * q), 65537), "fermat not flagged"
    r = gmpy2.next_prime(gmpy2.mpz_urandomb(rs, 1020) | (1 << 1019))
    assert "smallfactors" in flagged(int(3 * r), 65537), "small factor not flagged"
    p2 = gmpy2.next_prime(gmpy2.mpz_urandomb(rs, 512) | (1 << 511))
    q2 = gmpy2.next_prime(gmpy2.mpz_urandomb(rs, 512) | (1 << 511))
    assert flagged(int(p2 * q2), 65537) == [], "clean key flagged"
    print("selftest ok: fermat and smallfactors planted keys flagged, a clean key passes", file=sys.stderr)


def main(paths: list[str]) -> None:
    moduli: dict[tuple[int, int], set[str]] = {}
    for path in paths:
        for line in open(path):
            r = json.loads(line)
            for k in r.get("keys", []):
                if k.get("alg") == "rsa" and k.get("n"):
                    moduli.setdefault((int(k["n"], 16), int(k.get("e") or 65537)), set()).add(r["d"])
    counts: Counter = Counter()
    hits = []
    for (n, e), doms in moduli.items():
        f = flagged(n, e)
        for c in f:
            counts[c] += 1
        if f:
            fp = hashlib.sha256(n.to_bytes((n.bit_length() + 7) // 8, "big")).hexdigest()[:16]
            hits.append({"sha256_16": fp, "bits": n.bit_length(), "checks": f, "domains": len(doms)})
    json.dump({"distinct_moduli": len(moduli), "flagged_moduli": len(hits), "by_check": counts,
               "flagged": sorted(hits, key=lambda h: -h["domains"])}, sys.stdout, indent=1)


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    else:
        main(sys.argv[1:])

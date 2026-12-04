"""Robustness checks the reviewer asked for, from the final 1M scan. Prints JSON for numbers.json["robustness"].

usage: python3 robust1m.py data/1m/final.jsonl > /tmp/robust.json
Checks:
  generic_only    weakest key computed only over generic selectors (not a large provider's fixed name),
                  with the three shared provider keys removed: does the rank gradient survive?
  no_shared3      all selectors, the three shared provider keys removed
  wildcard        how *._domainkey wildcard answers enter the counts
  sub1024 detail  weakest == 768 vs any 768-bit key; weakest <= 512
"""

import collections
import json
import sys

from analyze import live_keys
from numbers1m import BUCKETS, pct

# fixed selector names of large senders (Google, Microsoft 365, Mailchimp/Mandrill, SendGrid, Zendesk, HubSpot,
# Everlytic, Mailjet, Campaign Monitor, Postmark, Fastmail, Proton, iCloud, Amazon SES, ...)
PROVIDER_SEL = {"google", "google2048", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2", "mandrill", "zendesk1",
                "zendesk2", "hs1", "hs2", "everlytickey1", "everlytickey2", "mxvault", "mailjet", "cm", "pm", "fm1",
                "fm2", "fm3", "protonmail", "protonmail2", "protonmail3", "krs", "mailo", "sm", "ml", "sig1",
                "amazonses", "20161025", "20210112", "20230601"}
SHARED3_SEL = {"mandrill", "k1", "mail"}  # selectors of the three largest shared 1024-bit keys (Table 2)


def main(path: str) -> None:
    with open(path) as f:
        recs = [json.loads(line) for line in f]
    # the three shared moduli: the most-published 1024-bit modulus under each of mandrill, k1, mail
    per_sel = collections.defaultdict(collections.Counter)
    for r in recs:
        for k in live_keys(r):
            if k.get("bits") == 1024 and k["sel"] in SHARED3_SEL:
                per_sel[k["sel"]][k["n"]] += 1
    shared3 = {c.most_common(1)[0][0] for c in per_sel.values()}

    def table(keep) -> dict:
        rows = collections.defaultdict(collections.Counter)
        for r in recs:
            rsa = [k for k in live_keys(r) if k.get("alg") == "rsa" and k.get("bits") and keep(k)]
            if not rsa:
                continue
            b = next(f"{lo}-{hi}" for lo, hi in BUCKETS if lo <= r["rank"] <= hi)
            for key in (b, "all"):
                rows[key]["dkim"] += 1
                rows[key]["weakest_le1024"] += min(k["bits"] for k in rsa) <= 1024
        return {b: {"dkim": c["dkim"], "pct_weakest_le1024": pct(c["weakest_le1024"], c["dkim"])} for b, c in rows.items()}

    wild = collections.Counter()
    wild_records = 0
    w768_weakest = w768_any = le512 = 0
    for r in recs:
        ks = r["keys"]
        if r.get("wild"):
            live = live_keys(r)
            if not live and ks and all(k.get("revoked") for k in ks):
                wild["revoked_echo"] += 1
            elif live and len({k.get("n") for k in live}) == 1 and len(live) >= 40:
                wild["live_echo_one_key"] += 1
                wild_records += len(live)
            else:
                wild["other"] += 1
        rsa = [k for k in live_keys(r) if k.get("alg") == "rsa" and k.get("bits")]
        if rsa:
            lo = min(k["bits"] for k in rsa)
            w768_weakest += lo == 768
            w768_any += any(k["bits"] == 768 for k in rsa)
            le512 += lo <= 512
    out = {
        "generic_only_no_shared3": table(lambda k: k["sel"] not in PROVIDER_SEL and k["n"] not in shared3),
        "no_shared3": table(lambda k: k["n"] not in shared3),
        "wildcard_domains": dict(wild),
        "wildcard_live_echo_records": wild_records,
        "weakest_eq768": w768_weakest,
        "any_768": w768_any,
        "weakest_le512": le512,
    }
    json.dump(out, sys.stdout, indent=1)


if __name__ == "__main__":
    main(sys.argv[1])

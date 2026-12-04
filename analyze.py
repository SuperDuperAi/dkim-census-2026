"""Summaries of a DKIM scan (jsonl from scan.py). Prints JSON; no third-party deps.

Unit conventions (match the 2021-22 papers where possible):
- key: one (domain, selector) record with a parseable public key, revoked (p=) counted apart
- domain key size: the SHORTEST live RSA key the domain publishes (Wang et al., USENIX Sec 22)
"""

import argparse
import collections
import json
import sys

BUCKETS = [(1, 1000), (1001, 10000), (10001, 100000), (100001, 1000000)]


def bucket(rank: int) -> str:
    for lo, hi in BUCKETS:
        if lo <= rank <= hi:
            return f"{lo}-{hi}"
    return "other"


def size_class(bits: int | None, alg: str | None) -> str:
    if alg == "ed25519":
        return "ed25519"
    if bits is None:
        return "unparsed"
    if bits < 1024:
        return "<1024"
    if bits == 1024:
        return "1024"
    if bits < 2048:
        return "1025-2047"
    if bits == 2048:
        return "2048"
    return ">2048"


# selector names fixed by one provider; used only when the record is not a CNAME
SEL_PROVIDER = {
    "google": "Google Workspace", "google2048": "Google Workspace",
    "selector1": "Microsoft 365", "selector2": "Microsoft 365",
    "k1": "Mailchimp", "mandrill": "Mailchimp", "k2": "Mailchimp", "k3": "Mailchimp",
    "s1": "SendGrid", "s2": "SendGrid", "zendesk1": "Zendesk", "zendesk2": "Zendesk",
    "hs1": "HubSpot", "hs2": "HubSpot", "mailjet": "Mailjet", "cm": "Campaign Monitor",
    "fm1": "Fastmail", "fm2": "Fastmail", "fm3": "Fastmail",
    "protonmail": "Proton", "protonmail2": "Proton", "protonmail3": "Proton",
    "everlytickey1": "Everlytic", "everlytickey2": "Everlytic", "mxvault": "MXVault",
    "krs": "Mailgun", "mailo": "Mailgun", "pm": "Postmark", "amazonses": "Amazon SES",
}


CNAME_PROVIDER = {
    "sendgrid.net": "SendGrid", "onmicrosoft.com": "Microsoft 365", "mcsv.net": "Mailchimp",
    "hubspotemail.net": "HubSpot", "salesforce.com": "Salesforce", "mailgun.org": "Mailgun",
    "amazonses.com": "Amazon SES", "sendinblue.com": "Brevo", "brevo.com": "Brevo", "zendesk.com": "Zendesk", "mandrillapp.com": "Mailchimp",
}


# a provider's shared key copied as TXT (no CNAME): attributed by the record's key hash (scan.py `sha256`).
# Brevo: same modulus as mail._domainkey.sendinblue.com and a Brevo customer's key (checked 2026-12-04).
KEY_PROVIDER = {"16739e6be2a52f69": "Brevo"}


def provider(k: dict) -> str:
    if k.get("sha256") in KEY_PROVIDER:
        return KEY_PROVIDER[k["sha256"]]
    if k.get("cname"):
        suf = ".".join(k["cname"].split(".")[-2:])
        return CNAME_PROVIDER.get(suf, "cname:" + suf)
    return SEL_PROVIDER.get(k["sel"], "self/other:" + k["sel"] if k["sel"] in ("default", "mail", "dkim") else "self/other")


def load(paths: list[str]):
    """First file is the main scan; later files (extra selectors) add keys to known domains."""
    recs: dict[str, dict] = {}
    for i, p in enumerate(paths):
        with open(p) as f:
            for line in f:
                r = json.loads(line)
                if r["d"] not in recs:
                    if i == 0:
                        recs[r["d"]] = r
                    continue
                if i > 0:
                    have = {k["sel"] for k in recs[r["d"]]["keys"]}
                    recs[r["d"]]["keys"].extend(k for k in r["keys"] if k["sel"] not in have)
    yield from recs.values()


def live_keys(r: dict) -> list[dict]:
    """Keys that are published and parseable; drops revoked ones and wildcard echoes."""
    out = []
    for k in r["keys"]:
        if k.get("revoked") or k.get("err"):
            continue
        out.append(k)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("scan", nargs="+")
    a = ap.parse_args()

    n_dom = 0
    by_bucket = collections.defaultdict(collections.Counter)  # bucket -> class of domain min key
    key_classes = collections.Counter()  # per (domain, selector) key
    unique_mod = {}  # modulus -> set(domains)
    mod_bits = {}  # modulus -> bits
    mod_cname = collections.defaultdict(collections.Counter)  # modulus -> cname suffix counts
    mod_sel = collections.defaultdict(collections.Counter)  # modulus -> selector counts
    selectors = collections.Counter()
    sel_by_class = collections.defaultdict(collections.Counter)
    revoked = 0
    errors = collections.Counter()
    ent = collections.Counter()
    ent_nx_with_keys = 0
    dmarc_by_class = collections.defaultdict(collections.Counter)
    wild = 0
    exps = collections.Counter()
    sub1024 = []
    domains_with_dkim = 0
    domains_any_1024 = 0
    domains_only_1024 = 0
    timeouts = 0
    by_prov = collections.defaultdict(collections.Counter)  # provider -> key classes
    by_tld = collections.defaultdict(collections.Counter)  # tld -> domains / dkim / class of min key

    for r in load(a.scan):
        n_dom += 1
        b = bucket(r["rank"])
        ent[r["ent"]] += 1
        if r.get("sel_errs"):
            timeouts += 1
        if r.get("wild"):
            wild += 1
        for k in r["keys"]:
            if k.get("revoked"):
                revoked += 1
            elif k.get("err"):
                errors[k["err"]] += 1
        ks = live_keys(r)
        if r["ent"] == "nx" and ks:
            ent_nx_with_keys += 1
        rsa = [k for k in ks if k.get("alg") == "rsa"]
        for k in ks:
            c = size_class(k.get("bits"), k.get("alg"))
            key_classes[c] += 1
            selectors[k["sel"]] += 1
            sel_by_class[k["sel"]][c] += 1
            by_prov[provider(k)][c] += 1
            if k.get("e"):
                exps[k["e"]] += 1
            if k.get("n"):
                unique_mod.setdefault(k["n"], set()).add(r["d"])
                mod_bits[k["n"]] = k["bits"]
                mod_sel[k["n"]][k["sel"]] += 1
                if k.get("cname"):
                    mod_cname[k["n"]][".".join(k["cname"].split(".")[-2:])] += 1
            if k.get("alg") == "rsa" and k.get("bits", 4096) < 1024:
                sub1024.append({"rank": r["rank"], "d": r["d"], "sel": k["sel"], "bits": k["bits"]})
        tld = r["d"].rsplit(".", 1)[-1]
        by_tld[tld]["domains"] += 1
        if not ks:
            by_bucket[b]["no-dkim-found"] += 1
            continue
        by_tld[tld]["dkim"] += 1
        domains_with_dkim += 1
        if rsa:
            mn = min(k["bits"] for k in rsa)
            cls = size_class(mn, "rsa")
            if any(k["bits"] == 1024 for k in rsa):
                domains_any_1024 += 1
            if all(k["bits"] <= 1024 for k in rsa):
                domains_only_1024 += 1
        else:
            cls = "ed25519"
        by_bucket[b][cls] += 1
        by_tld[tld][cls] += 1
        pol = (r.get("dmarc") or {}).get("p") or "none-or-missing"
        if pol not in ("reject", "quarantine"):
            pol = "none-or-missing"
        dmarc_by_class[cls][pol] += 1

    shared = {n: ds for n, ds in unique_mod.items() if len(ds) > 1}
    # the batch-NFS population: distinct moduli per size, and how many are single-domain keys
    pop = collections.defaultdict(collections.Counter)
    for n, ds in unique_mod.items():
        b = mod_bits[n]
        kind = "single-domain" if len(ds) == 1 else ("shared-2-9" if len(ds) < 10 else "shared-10+")
        pop[b][kind] += 1
        pop[b]["all"] += 1
    groups = []
    for n, ds in sorted(shared.items(), key=lambda x: -len(x[1]))[:15]:
        groups.append({"domains": len(ds), "bits": mod_bits[n], "cname": mod_cname[n].most_common(2), "sel": mod_sel[n].most_common(2), "example": sorted(ds)[:3]})
    biggest = sorted(shared.values(), key=len, reverse=True)[:10]
    out = {
        "domains": n_dom,
        "domains_with_live_dkim": domains_with_dkim,
        "domains_any_1024": domains_any_1024,
        "domains_only_le_1024": domains_only_1024,
        "ent": dict(ent),
        "ent_nx_but_keys": ent_nx_with_keys,
        "domains_with_selector_timeouts": timeouts,
        "wildcard_domainkey": wild,
        "keys_by_class": dict(key_classes),
        "revoked_records": revoked,
        "unparsed": dict(errors),
        "exponents": dict(exps.most_common(5)),
        "domain_minkey_by_rank_bucket": {k: dict(v) for k, v in sorted(by_bucket.items())},
        "dmarc_by_domain_minkey": {k: dict(v) for k, v in dmarc_by_class.items()},
        "top_selectors": selectors.most_common(25),
        "selector_classes_top": {s: dict(sel_by_class[s]) for s, _ in selectors.most_common(12)},
        "unique_moduli": len(unique_mod),
        "moduli_shared_across_domains": len(shared),
        "domains_on_shared_moduli": sum(len(v) for v in shared.values()),
        "largest_shared_groups": [len(g) for g in biggest],
        "shared_groups_detail": groups,
        "distinct_moduli_by_bits": {str(b): dict(c) for b, c in sorted(pop.items())},
        "sub1024_count": len(sub1024),
        "sub1024_examples_top_ranked": sorted(sub1024, key=lambda x: x["rank"])[:10],
    }
    tld_rows = []
    for tld, c in by_tld.items():
        if c["dkim"] < 50:
            continue
        weak = c["1024"] + c["<1024"]
        tld_rows.append({"tld": tld, "domains": c["domains"], "dkim": c["dkim"],
                         "dkim_rate": round(c["dkim"] / c["domains"], 3),
                         "min_key_le_1024": round(weak / c["dkim"], 3),
                         "sub1024": c["<1024"], "ed25519": c["ed25519"]})
    tot1024 = sum(c["1024"] for c in by_prov.values()) or 1
    prov_rows = [{"provider": p, "keys": sum(c.values()), "k1024": c["1024"], "k2048": c["2048"],
                  "sub1024": c["<1024"], "share_of_all_1024": round(c["1024"] / tot1024, 3)}
                 for p, c in by_prov.items()]
    out["by_provider"] = sorted(prov_rows, key=lambda x: -x["k1024"])[:30]
    out["by_tld"] = sorted(tld_rows, key=lambda x: -x["dkim"])[:40]
    json.dump(out, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()

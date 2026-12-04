"""Aggregate for fig_shared: how many domains the k most-shared 1024-bit keys cover (no domain names).

usage: python3 shared_curve.py data/1m/final.jsonl > press/shared_curve.json
"""

import collections
import json
import sys

from analyze import live_keys

mod_dom: dict[str, set[str]] = collections.defaultdict(set)
dom1024: set[str] = set()
with open(sys.argv[1]) as f:
    for line in f:
        r = json.loads(line)
        for k in live_keys(r):
            if k.get("alg") == "rsa" and k.get("bits") == 1024 and k.get("n"):
                mod_dom[k["n"]].add(r["d"])
                dom1024.add(r["d"])
sizes = sorted((len(s) for s in mod_dom.values()), reverse=True)
covered: set[str] = set()
curve = []
for i, (_, s) in enumerate(sorted(mod_dom.items(), key=lambda x: -len(x[1])), 1):
    covered |= s
    if i in (1, 2, 3, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 20000, 50000, 100000) or i == len(mod_dom):
        curve.append([i, len(covered)])
print(json.dumps({"domains_with_1024": len(dom1024), "distinct_1024": len(sizes), "top_sizes": sizes[:10],
                  "single_domain_keys": sum(1 for x in sizes if x == 1), "cumulative_domains_by_top_k": curve}, indent=1))

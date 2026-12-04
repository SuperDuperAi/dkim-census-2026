# /// script
# requires-python = ">=3.11"
# dependencies = ["matplotlib>=3.8"]
# ///
"""Paper figures from analysis.json (analyze.py output).

fig_rank.pdf      shortest published key per domain, by Tranco rank bucket (100% stacked)
fig_provider.pdf  1024-bit keys by provider (top 10)
Colours: sequential blue ramp (weak -> strong = light -> dark), single series for bars.
"""

import json
import sys
from pathlib import Path

import matplotlib as mpl

mpl.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

TEXT, TEXT2 = "#191919", "#666666"
SEQ = {"<1024": "#84b9f3", "1024": "#257de0", ">=2048": "#0f4a96"}
mpl.rcParams.update({
    "font.size": 9, "axes.edgecolor": TEXT2, "axes.labelcolor": TEXT, "xtick.color": TEXT2,
    "ytick.color": TEXT2, "text.color": TEXT, "axes.spines.top": False, "axes.spines.right": False,
    "pdf.fonttype": 42,
})


def fig_rank(a: dict, out: Path) -> None:
    rows = []
    # by rank; the axis is inverted below, so 1-1,000 is drawn on top
    items = sorted(a["domain_minkey_by_rank_bucket"].items(), key=lambda kv: int(kv[0].split("-")[0]))
    for bucket, c in items:
        lo, hi = bucket.split("-")
        weak = c.get("<1024", 0)
        k1024 = c.get("1024", 0)
        strong = c.get("2048", 0) + c.get(">2048", 0) + c.get("1025-2047", 0) + c.get("ed25519", 0)
        n = weak + k1024 + strong
        if n:
            label = f"{int(lo):,}–{int(hi):,}\n(n={n:,})"
            rows.append((label, weak / n, k1024 / n, strong / n))
    fig, ax = plt.subplots(figsize=(5.2, 2.2))
    y = range(len(rows))
    left = [0.0] * len(rows)
    for i, (name, col) in enumerate(SEQ.items()):
        vals = [r[1 + i] for r in rows]
        ax.barh(list(y), vals, left=left, color=col, edgecolor="white", linewidth=1.2, height=0.6, label=name.replace(">=", "≥") + " bits")
        for j, v in enumerate(vals):
            if name == "1024" and v > 0.08:
                ax.text(left[j] + v / 2, j, f"{v:.0%}", ha="center", va="center", color="white", fontsize=8)
        left = [l + v for l, v in zip(left, vals)]
    ax.set_yticks(list(y), [r[0] for r in rows])
    ax.invert_yaxis()
    ax.set_xlim(0, 1)
    ax.xaxis.set_major_formatter(mpl.ticker.PercentFormatter(1.0, decimals=0))
    ax.set_xlabel("share of domains with DKIM, by shortest published key")
    ax.set_ylabel("Tranco rank")
    ax.legend(ncol=3, frameon=False, loc="lower center", bbox_to_anchor=(0.5, 1.0), fontsize=8)
    fig.tight_layout()
    fig.savefig(out)


def fig_provider(a: dict, out: Path) -> None:
    rows = [r for r in a["by_provider"] if r["k1024"] > 0][:10]
    fig, ax = plt.subplots(figsize=(5.2, 2.6))
    names = [r["provider"].replace("self/other:", "self-run, selector ").replace("self/other", "self-run, other") for r in rows]
    vals = [r["share_of_all_1024"] for r in rows]
    ax.barh(range(len(rows)), vals, color="#257de0", height=0.6)
    for j, (r, v) in enumerate(zip(rows, vals)):
        ax.text(v + 0.003, j, f"{v:.0%}  ({r['k1024']:,} keys)", va="center", fontsize=8, color=TEXT2)
    ax.set_yticks(range(len(rows)), names)
    ax.invert_yaxis()
    ax.set_xlim(0, max(vals) * 1.45)
    ax.xaxis.set_major_formatter(mpl.ticker.PercentFormatter(1.0, decimals=0))
    ax.set_xlabel("share of all 1024-bit DKIM keys observed")
    fig.tight_layout()
    fig.savefig(out)


if __name__ == "__main__":
    a = json.load(open(sys.argv[1]))
    outdir = Path(sys.argv[2])
    fig_rank(a, outdir / "fig_rank.pdf")
    fig_provider(a, outdir / "fig_provider.pdf")
    print("ok")

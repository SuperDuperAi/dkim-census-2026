# /// script
# requires-python = ">=3.13"
# dependencies = ["matplotlib"]
# ///
"""How big a fleet factors one 1024-bit RSA key in N days. Inputs: params.json.
Sieving runs on the listed device; linear algebra (needs NVLink) always on H100 servers.
Usage: uv run fleet/fleet.py [--days 30] [--out fleet/fleet.png]"""
import argparse
import json
import pathlib

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

SIEVE, LINALG, MUTED, INK = "#2f6fdb", "#e07b39", "#6b7280", "#1f2937"


def plan(p: dict, days: float) -> list[dict]:
    h, yrs = p["hours_per_year"], days / 365
    w, d = p["work_h100_years"], p["devices"]
    la = d[p["linalg_on"]]
    la_gpus = w["linalg"] / yrs
    la_rent = w["linalg"] * h * la["rent_per_gpu_h"]
    la_buy = la_gpus / la["gpus_per_unit"] * la["buy_per_unit"]
    rows = []
    for name, v in d.items():
        same = False
        if "cpu_xeon_core_equiv" in v:
            units = p["cpu_sieving_core_years"] / v["cpu_xeon_core_equiv"] / yrs
            sieve_rent, sieve_buy = None, units * v["buy_per_unit"]
            gpus = None
        else:
            # NVLink-class servers (H100/H200/B200) also run the matrix step: it is part of their own work,
            # scaled by the same speed ratio. Cheap cards sieve only and borrow H100 servers for the matrix.
            same = name == p["linalg_on"] or name.startswith(("H200", "B200"))
            work = w["sieving"] + (w["linalg"] if same else 0)
            gpus = work / v["rel_speed"] / yrs
            units = gpus / v["gpus_per_unit"]
            sieve_rent = work / v["rel_speed"] * h * v["rent_per_gpu_h"]
            sieve_buy = units * v["buy_per_unit"]
        rows.append(dict(name=name, units=units, gpus=gpus, measured=v["measured"],
                         sieve_rent=sieve_rent, sieve_buy=sieve_buy,
                         la_rent=0 if same else la_rent, la_buy=0 if same else la_buy,
                         la_gpus=0 if same else la_gpus))
    return rows


def draw(rows: list[dict], days: float, out: str, note: str) -> None:
    fig, (a, b) = plt.subplots(1, 2, figsize=(13, 1.6 + 0.67 * len(rows)), gridspec_kw={"width_ratios": [1, 1.15]})
    fig.patch.set_facecolor("white")
    ys = range(len(rows))[::-1]
    names = [r["name"] for r in rows]
    for ax in (a, b):
        ax.set_yticks(list(ys))
        ax.spines[["top", "right", "left"]].set_visible(False)
        ax.tick_params(length=0, colors=MUTED)
    a.set_yticklabels(names, color=INK, fontsize=11)
    b.set_yticklabels([])
    for y, r in zip(ys, rows):
        a.barh(y, r["units"], color=SIEVE, height=0.55)
        unit = "Mac minis" if r["gpus"] is None else ("servers" if "server" in r["name"] else "cards")
        a.text(r["units"] * 1.15, y, f"{r['units']:,.0f} {unit}" + ("" if r["measured"] else "*"), va="center", color=INK, fontsize=10)
        if r["la_gpus"]:
            a.text(r["units"] * 1.15, y - 0.3, f"+ {r['la_gpus'] / 8:,.0f} H100 servers for linear algebra", va="center", color=MUTED, fontsize=8)
        rent = (r["sieve_rent"] or 0) + r["la_rent"]
        buy = (r["sieve_buy"] or 0) + r["la_buy"]
        if r["sieve_rent"] is None:
            b.barh(y, r["la_rent"] / 1e6, color=LINALG, height=0.55, edgecolor="white", linewidth=2)
            b.text(r["la_rent"] / 1e6 + 0.8, y, f"own hardware; rent ${r['la_rent'] / 1e6:,.0f}M only for linear algebra", va="center", color=INK, fontsize=10)
        else:
            b.barh(y, r["sieve_rent"] / 1e6, color=SIEVE, height=0.55, edgecolor="white", linewidth=2)
            b.barh(y, r["la_rent"] / 1e6, left=r["sieve_rent"] / 1e6, color=LINALG, height=0.55, edgecolor="white", linewidth=2)
            b.text(rent / 1e6 + 0.8, y, f"rent ${rent / 1e6:,.0f}M", va="center", color=INK, fontsize=10)
        b.text(rent / 1e6 + 0.8, y - 0.3, f"buy the fleet ${buy / 1e6:,.0f}M", va="center", color=MUTED, fontsize=8)
    a.set_xscale("log")
    a.set_xlim(min(r["units"] for r in rows) / 3, max(r["units"] for r in rows) * 60)
    a.set_title(f"How many, to factor one 1024-bit key in {days:g} days", loc="left", fontsize=12, color=INK)
    b.set_xlim(0, 60)
    b.set_title("What it costs (renting for the run)", loc="left", fontsize=12, color=INK)
    b.set_xlabel("$ million", color=MUTED)
    from matplotlib.patches import Patch
    b.legend(handles=[Patch(color=SIEVE, label="sieving (+ matrix step on NVLink servers)"), Patch(color=LINALG, label="matrix step on a separate H100 cluster")],
             frameon=False, loc="upper right", fontsize=9)
    for ax in (a, b):
        ax.set_ylim(-0.7, len(rows) - 0.3)
    import textwrap
    fig.text(0.01, 0.01, textwrap.fill(note, 170), fontsize=8, color=MUTED)
    fig.tight_layout(rect=(0, 0.13 if len(rows) < 4 else 0.07, 1, 1))
    fig.savefig(out, dpi=170)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=float)
    ap.add_argument("--params", default=str(pathlib.Path(__file__).with_name("params.json")))
    ap.add_argument("--out", default=str(pathlib.Path(__file__).with_name("fleet.png")))
    ap.add_argument("--measured-only", action="store_true", help="paper figure: only devices whose speed was measured")
    a = ap.parse_args()
    p = json.load(open(a.params))
    days = a.days or p["days"]
    rows = plan(p, days)
    if a.measured_only:
        rows = [r for r in rows if r["measured"]]
        note = ("ESTIMATE. Sieving speeds measured: GPU lattice siever, seconds per special-q at RSA-896 parameters, one GPU of each kind. "
                "Basis: 900 H100 GPU-years (RSA-896 run scaled by L[1/3,1.923]). Rent at public on-demand prices, Dec 2026.")
    else:
        note = ("ESTIMATE. * not measured: GPU speeds scaled from memory bandwidth; Mac mini = 20 server cores of CPU sieving each (assumed). Cards and Macs only sieve; the matrix step is rented on H100 servers. "
                "Basis: 900 H100 GPU-years (RSA-896 run scaled by L[1/3,1.923]).")
    for r in rows:
        print(f"{r['name']:18} units={r['units']:>10,.0f} rent=${((r['sieve_rent'] or 0) + r['la_rent']) / 1e6:6.1f}M buy=${(r['sieve_buy'] + r['la_buy']) / 1e6:7.1f}M measured={r['measured']}")
    draw(rows, days, a.out, note)

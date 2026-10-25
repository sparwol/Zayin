"""Zayin CLI.

  python -m zayin.cli feeds    --out feeds/
  python -m zayin.cli exposure --data sample_data/ --feeds feeds/ --out out/
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from . import exposure, export, feeds

HERE = Path(__file__).parent


def _policy(path):
    return json.loads(Path(path or HERE / "policy.json").read_text())


def _as_of(v):
    return datetime.fromisoformat(v) if v else datetime.now().replace(microsecond=0)


def cmd_feeds(a):
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    k = feeds.fetch_kev(out / "kev.json")
    print("KEV ->", k)
    if a.epss:
        try:
            print("EPSS ->", feeds.fetch_epss(out / "epss.csv"))
        except Exception as e:  # noqa: BLE001
            print(f"EPSS download failed ({e}). Download it yourself from FIRST and pass --epss.")


def cmd_exposure(a):
    pol, as_of = _policy(a.policy), _as_of(a.as_of)
    d, f, out = Path(a.data), Path(a.feeds), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    epss = Path(a.epss) if a.epss else (f / "epss.csv")
    items, meta = exposure.rank(d / "assets.csv", d / "findings.csv", f / "kev.json", f / "cve_cache",
                                epss if epss.exists() else None, pol, as_of)
    plan = exposure.patch_plan(items, pol, as_of)
    edge = exposure.edge_integrity(d / "edge_devices.csv", d / "edge_outbound.csv", items, pol, as_of)
    exposure.write_tickets(plan, out / "patch_tickets.csv")
    report = {"generated": datetime.now().isoformat(timespec="seconds"), "as_of": as_of.isoformat(),
              "meta": meta, "policy": pol["exposure"], "findings": items, "plan": plan, "edge": edge}
    (out / "exposure_report.json").write_text(json.dumps(report, indent=1, default=str))
    export.exposure(json.loads(json.dumps(report, default=str)), out / "dashboard")
    tiers = Counter(i["tier"] for i in items)
    print(f"Findings: {len(items)}  tiers: {dict(sorted(tiers.items()))}")
    print(f"Change items: {len(plan)}  overdue: {sum(p['already_overdue'] for p in plan)}  "
          f"window conflicts: {sum(p['window_misses_deadline'] for p in plan)}")
    print("Edge:", dict(Counter(e['status'] for e in edge)))
    if meta["cve_records_missing"]:
        print("CVE records not retrievable (scored without CVSS):", ", ".join(meta["cve_records_missing"]))
    print("->", out / "exposure_report.json", "and", out / "patch_tickets.csv")



def main():
    ap = argparse.ArgumentParser(prog="zayin")
    sub = ap.add_subparsers(required=True)
    p = sub.add_parser("feeds"); p.add_argument("--out", default="feeds"); p.add_argument("--epss", action="store_true")
    p.set_defaults(fn=cmd_feeds)
    for name, fn in (("exposure", cmd_exposure),):
        p = sub.add_parser(name)
        p.add_argument("--data", required=True); p.add_argument("--out", default="out")
        p.add_argument("--policy"); p.add_argument("--as-of", dest="as_of")
        if name == "exposure":
            p.add_argument("--feeds", default="feeds"); p.add_argument("--epss")
        p.set_defaults(fn=fn)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()

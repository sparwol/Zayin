"""Flatten reports into row files the dashboards read (one JSON array of rows per dataset)."""
from __future__ import annotations

import json
from pathlib import Path

SEV = {"critical": 3, "high": 2, "medium": 1}


def _dump(path: Path, rows):
    path.write_text(json.dumps(rows, indent=0, default=str))


def exposure(report: dict, out: Path):
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for i, f in enumerate(report["findings"], 1):
        rows.append({
            "finding_id": f"F-{i:04d}", "tier": f["tier"], "cve": f["cve"], "hostname": f["hostname"],
            "asset_type": f["asset_type"], "business_unit": f["business_unit"], "product": f["product"],
            "cvss": f["cvss"], "epss": f["epss"], "kev": "yes" if f["kev"] else "no",
            "kev_ransomware": f["kev_ransomware"] or "", "kev_forensic_triage": f["kev_forensic_triage"] or "",
            "kev_due_date": f["kev_due_date"] or "", "internet_exposed": "yes" if f["internet_exposed"] else "no",
            "criticality": f["asset_criticality"], "first_seen": f["first_seen"], "days_open": f["days_open"],
            "sla_deadline": f["sla_deadline"][:10], "sla_breached": "yes" if f["sla_breached"] else "no",
            "reasons": "; ".join(f["reasons"]), "sort_key": f["sort_key"],
        })
    _dump(out / "ex_findings.json", rows)

    plan = []
    for p in report["plan"]:
        status = "Overdue" if p["already_overdue"] else ("Window misses deadline" if p["window_misses_deadline"] else "On track")
        plan.append({
            "change_id": p["change_id"], "tier": p["tier"], "tier_label": p["tier_label"], "product": p["product"],
            "fix": p["fix"], "patch_group": p["patch_group"] or "", "asset_count": p["asset_count"],
            "cve_count": len(p["cves"]), "cves": ", ".join(p["cves"]), "assets": ", ".join(p["assets"]),
            "owners": ", ".join(p["owners"]), "kev": "yes" if p["kev"] else "no",
            "scheduled": p["scheduled"], "schedule_mode": p["schedule_mode"], "deadline": p["deadline"] or "",
            "status": status, "pre_steps": " | ".join(p["pre_steps"]),
        })
    _dump(out / "ex_plan.json", plan)

    edge = []
    for d in report["edge"]:
        c = d["checks"]
        edge.append({
            "asset_id": d["asset_id"], "hostname": d["hostname"], "vendor": d["vendor"], "model": d["model"],
            "role": d["role"], "status": d["status"], "kev_count": d["kev_count"],
            "critical": sum(x["severity"] == "critical" for x in c), "high": sum(x["severity"] == "high" for x in c),
            "medium": sum(x["severity"] == "medium" for x in c), "checks": c,
        })
    _dump(out / "ex_edge.json", edge)

    pol = report["policy"]
    _dump(out / "ex_meta.json", [{
        "as_of": report["as_of"], "kev_catalog_version": report["meta"]["kev_catalog_version"],
        "kev_date_released": report["meta"]["kev_date_released"], "epss_loaded": "yes" if report["meta"]["epss_loaded"] else "no",
        "cvss_critical": pol["cvss_critical"], "cvss_high": pol["cvss_high"], "epss_threshold": pol["epss_urgent_threshold"],
        "tiers": [{"tier": k, **v} for k, v in pol["tiers"].items()],
        "edge_rules": pol["edge"],
    }])

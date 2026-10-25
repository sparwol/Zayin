"""Zayin: exploitability-ranked patching + edge device integrity.

Every priority comes with the list of reasons that produced it, so an analyst can
see exactly why something ranked where it did and challenge it.
"""
from __future__ import annotations

import csv
from collections import defaultdict
from datetime import datetime, timedelta, date
from pathlib import Path

from . import feeds

DAYS = {"Mon": 0, "Tue": 1, "Wed": 2, "Thu": 3, "Fri": 4, "Sat": 5, "Sun": 6}


def _read(path) -> list[dict]:
    with open(path, newline="") as f:
        return [{k.strip(): (v or "").strip() for k, v in r.items()} for r in csv.DictReader(f)]


def _yes(v: str) -> bool:
    return str(v).strip().lower() in {"yes", "y", "true", "1"}


def _d(v: str) -> date | None:
    try:
        return datetime.fromisoformat(v[:10]).date() if v else None
    except ValueError:
        return None


def _dt(v: str) -> datetime | None:
    try:
        return datetime.fromisoformat(v.replace("Z", "")) if v else None
    except ValueError:
        return None


# ====================================================================== ranking
def classify(f: dict, asset: dict, kev: dict | None, cvss: dict | None, epss: dict | None, pol: dict):
    """Return (tier, reasons[]). Rules are deliberately simple and readable."""
    p = pol["exposure"]
    reasons = []
    internet = _yes(asset.get("internet_exposed", ""))
    is_edge = asset.get("asset_type") == "edge"
    crit = int(asset.get("criticality") or 3)
    score = cvss["score"] if cvss else None
    e = epss["epss"] if epss else None

    if kev:
        reasons.append(f"Listed in CISA KEV (added {kev['dateAdded']})")
        if kev.get("knownRansomwareCampaignUse") == "Known":
            reasons.append("KEV: known use in ransomware campaigns")
    if internet:
        reasons.append("Asset is internet-facing")
    if is_edge:
        reasons.append("Edge / perimeter device")
    if score is not None:
        reasons.append(f"CVSS {cvss['version']} {score} ({cvss['source']})")
    else:
        reasons.append("No CVSS score published in CVE record")
    if e is not None:
        reasons.append(f"EPSS {e:.3f}")
    reasons.append(f"Asset criticality {crit}/5")

    if kev and (internet or is_edge):
        return "P1", reasons
    if kev and kev.get("knownRansomwareCampaignUse") == "Known" and crit >= 4:
        return "P1", reasons
    if kev:
        return "P2", reasons
    if internet and ((e is not None and e >= p["epss_urgent_threshold"]) or (score is not None and score >= p["cvss_critical"])):
        return "P2", reasons
    if (score is not None and score >= p["cvss_high"]) or (e is not None and e >= p["epss_urgent_threshold"]):
        return "P3", reasons
    if score is None and not kev:
        reasons.append("Unscored: held at P3 for manual review rather than deprioritized")
        return "P3", reasons
    return "P4", reasons


def sort_key(item: dict) -> float:
    """Tie-break inside a tier. Higher = earlier. Documented in README."""
    k = int(item["asset_criticality"]) * 10
    k += 20 if item["internet_exposed"] else 0
    k += (item["cvss"] or 0) * 2
    k += (item["epss"] or 0) * 20
    k += 10 if item["kev_due_passed"] else 0
    k += min(item["days_open"], 180) / 18
    return round(k, 2)


def next_window(spec: str, after: datetime) -> tuple[datetime, datetime] | None:
    """spec like 'Sun 02:00-06:00'. Returns the next (start, end) at or after `after`."""
    try:
        day, span = spec.split()
        s, e = span.split("-")
        sh, sm = map(int, s.split(":"))
        eh, em = map(int, e.split(":"))
    except ValueError:
        return None
    for add in range(0, 8):
        d = (after + timedelta(days=add)).date()
        if d.weekday() != DAYS[day]:
            continue
        start = datetime(d.year, d.month, d.day, sh, sm)
        end = datetime(d.year, d.month, d.day, eh, em)
        if end <= start:
            end += timedelta(days=1)
        if end > after:
            return max(start, after), end
    return None


def rank(assets_csv, findings_csv, kev_path, cve_cache: Path, epss_path, pol: dict, as_of: datetime):
    assets = {a["asset_id"]: a for a in _read(assets_csv)}
    kev = feeds.load_kev(kev_path)
    epss = feeds.load_epss(epss_path)
    items = []
    missing_records = set()
    for f in _read(findings_csv):
        a = assets.get(f["asset_id"])
        if not a:
            continue
        cve = f["cve_id"]
        rec = feeds.fetch_cve_record(cve, cve_cache)
        if rec is None:
            missing_records.add(cve)
        cvss = feeds.cvss_from_record(rec)
        summ = feeds.record_summary(rec)
        k = kev["by_cve"].get(cve)
        ep = epss.get(cve)
        tier, reasons = classify(f, a, k, cvss, ep, pol)
        first_seen = _d(f.get("first_seen")) or as_of.date()
        due = _d(k["dueDate"]) if k else None
        item = {
            "asset_id": a["asset_id"], "hostname": a["hostname"], "asset_type": a["asset_type"],
            "business_unit": a["business_unit"], "owner": a["owner"],
            "asset_criticality": int(a.get("criticality") or 3),
            "internet_exposed": _yes(a.get("internet_exposed", "")),
            "patch_group": a.get("patch_group"), "maintenance_window": a.get("maintenance_window"),
            "cve": cve, "product": f.get("product") or summ.get("product"),
            "installed_version": f.get("installed_version"), "fixed_version": f.get("fixed_version"),
            "first_seen": first_seen.isoformat(), "days_open": (as_of.date() - first_seen).days,
            "cvss": cvss["score"] if cvss else None, "cvss_version": cvss["version"] if cvss else None,
            "cvss_severity": cvss["severity"] if cvss else None,
            "epss": ep["epss"] if ep else None,
            "kev": bool(k), "kev_date_added": k["dateAdded"] if k else None,
            "kev_due_date": k["dueDate"] if k else None,
            "kev_due_passed": bool(due and due < as_of.date()),
            "kev_ransomware": k["knownRansomwareCampaignUse"] if k else None,
            "kev_forensic_triage": k.get("forensicTriage") if k else None,
            "kev_required_action": k["requiredAction"] if k else None,
            "kev_name": k["vulnerabilityName"] if k else None,
            "description": (k["shortDescription"] if k else summ.get("description")),
            "tier": tier, "reasons": reasons,
        }
        sla_h = pol["exposure"]["tiers"][tier]["sla_hours"]
        item["sla_deadline"] = (datetime.combine(first_seen, datetime.min.time()) + timedelta(hours=sla_h)).isoformat()
        item["sla_breached"] = datetime.fromisoformat(item["sla_deadline"]) < as_of
        item["sort_key"] = sort_key(item)
        items.append(item)
    items.sort(key=lambda x: (x["tier"], -x["sort_key"]))
    meta = {
        "kev_catalog_version": kev["catalog_version"], "kev_date_released": kev["date_released"],
        "epss_loaded": bool(epss), "cve_records_missing": sorted(missing_records),
    }
    return items, meta


def patch_plan(items: list[dict], pol: dict, as_of: datetime) -> list[dict]:
    """Group findings into change items (one fix, many assets) and schedule them."""
    groups: dict[tuple, dict] = {}
    for it in items:
        key = (it["tier"], it["product"], it["fixed_version"] or "vendor guidance", it["patch_group"])
        g = groups.setdefault(key, {
            "tier": it["tier"], "product": it["product"], "fix": it["fixed_version"] or "See vendor guidance",
            "patch_group": it["patch_group"], "maintenance_window": it["maintenance_window"],
            "cves": set(), "assets": set(), "kev": False, "forensic_triage": False, "deadline": None,
            "owners": set(),
        })
        g["cves"].add(it["cve"]); g["assets"].add(it["hostname"]); g["owners"].add(it["owner"])
        g["kev"] |= it["kev"]; g["forensic_triage"] |= it["kev_forensic_triage"] == "Yes"
        dl = datetime.fromisoformat(it["sla_deadline"])
        g["deadline"] = dl if g["deadline"] is None else min(g["deadline"], dl)

    plan = []
    for g in groups.values():
        tcfg = pol["exposure"]["tiers"][g["tier"]]
        bypass = tcfg["bypass_maintenance_window"]
        win = next_window(g["maintenance_window"] or "", as_of)
        if bypass:
            sched, mode = as_of, "Emergency change (outside maintenance window)"
        elif win:
            sched, mode = win[0], f"Next window: {g['maintenance_window']}"
        else:
            sched, mode = as_of, "No maintenance window on record"
        deadline = g["deadline"]
        overdue = deadline is not None and deadline < as_of
        # A conflict means the next window would land AFTER a deadline that hasn't passed yet.
        conflict = (not bypass) and (not overdue) and deadline is not None and sched > deadline
        if overdue and not bypass:
            mode += " (already past SLA: expedite or file an exception)"
        steps = []
        if g["forensic_triage"]:
            steps.append("KEV marks forensicTriage=Yes for at least one CVE: review the CISA guidance linked in the KEV notes before patching")
        if g["kev"]:
            steps.append("Follow KEV requiredAction for each CVE")
        plan.append({
            "tier": g["tier"], "tier_label": tcfg["label"], "product": g["product"], "fix": g["fix"],
            "patch_group": g["patch_group"], "cves": sorted(g["cves"]), "assets": sorted(g["assets"]),
            "asset_count": len(g["assets"]), "owners": sorted(g["owners"]), "kev": g["kev"],
            "scheduled": sched.isoformat(timespec="minutes"), "schedule_mode": mode,
            "deadline": deadline.isoformat(timespec="minutes") if deadline else None,
            "already_overdue": overdue,
            "window_misses_deadline": conflict,
            "pre_steps": steps,
        })
    plan.sort(key=lambda p: (p["tier"], not p["already_overdue"], p["scheduled"], -p["asset_count"]))
    for i, p in enumerate(plan, 1):
        p["change_id"] = f"CHG-{i:04d}"
    return plan


def write_tickets(plan: list[dict], path: Path):
    cols = ["change_id", "tier", "tier_label", "product", "fix", "patch_group", "asset_count", "assets",
            "cves", "owners", "scheduled", "schedule_mode", "deadline", "already_overdue",
            "window_misses_deadline", "pre_steps"]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for p in plan:
            row = {c: p[c] for c in cols}
            for c in ("assets", "cves", "owners", "pre_steps"):
                row[c] = "; ".join(row[c])
            w.writerow(row)


# ====================================================================== edge integrity
def edge_integrity(edge_csv, outbound_csv, ranked: list[dict], pol: dict, as_of: datetime) -> list[dict]:
    cfg = pol["exposure"]["edge"]
    out_by = defaultdict(list)
    if outbound_csv and Path(outbound_csv).exists():
        for r in _read(outbound_csv):
            out_by[r["asset_id"]].append(r)
    vulns_by = defaultdict(list)
    for it in ranked:
        vulns_by[it["asset_id"]].append(it)

    devices = []
    for d in _read(edge_csv):
        checks = []

        def add(sev, check, detail):
            checks.append({"severity": sev, "check": check, "detail": detail})

        kevs = [v for v in vulns_by[d["asset_id"]] if v["kev"]]
        for v in kevs:
            extra = " KEV marks forensicTriage=Yes: check for compromise, not just patch." if v["kev_forensic_triage"] == "Yes" else ""
            add("critical", "Actively exploited vulnerability", f"{v['cve']} ({v['kev_name']}).{extra}")

        base_admins = set(filter(None, d.get("baseline_admin_accounts", "").split(";")))
        admins = set(filter(None, d.get("admin_accounts", "").split(";")))
        if admins - base_admins:
            add("critical", "Unexpected admin account", "Not in approved baseline: " + ", ".join(sorted(admins - base_admins)))

        ic = d.get("integrity_check_status", "not_run").lower()
        ic_date = _d(d.get("integrity_check_date"))
        if ic == "fail":
            add("critical", "Integrity check failed", f"Vendor integrity check reported mismatched files on {d.get('integrity_check_date')}")
        elif ic == "not_run" or not ic_date:
            add("medium", "Integrity check never run", "No vendor integrity/file-hash check on record")
        elif (as_of.date() - ic_date).days > cfg["integrity_check_max_age_days"]:
            add("medium", "Integrity check stale", f"Last run {ic_date} ({(as_of.date() - ic_date).days} days ago)")

        if d.get("config_hash") and d.get("baseline_config_hash") and d["config_hash"] != d["baseline_config_hash"]:
            add("high", "Configuration drift", "Running config hash differs from approved baseline")

        if _yes(d.get("mgmt_interface_internet_exposed", "")):
            add("high", "Management interface exposed", "Admin/management interface reachable from the internet")

        last_log = _dt(d.get("last_log_received"))
        if not last_log or (as_of - last_log).total_seconds() / 3600 > cfg["log_silence_hours"]:
            ago = f"{(as_of - last_log).total_seconds() / 3600:.0f}h ago" if last_log else "never"
            add("high", "Log silence", f"Last log received at SIEM: {ago}")

        eos = _d(d.get("end_of_support"))
        if eos and eos < as_of.date():
            add("high", "Past end of support", f"Vendor support ended {eos}; no further security fixes expected")

        fw = _d(d.get("last_firmware_update"))
        if fw and (as_of.date() - fw).days > cfg["firmware_stale_days"]:
            add("medium", "Firmware stale", f"Last firmware update {fw} ({(as_of.date() - fw).days} days ago)")

        for o in out_by[d["asset_id"]]:
            if not _yes(o.get("allowlisted", "")):
                add("high", "Unexpected outbound connection",
                    f"To {o['dest']}:{o['dest_port']} ({int(o['bytes_out']):,} bytes out), not on allowlist")

        sev_rank = {"critical": 3, "high": 2, "medium": 1}
        # Strong on their own: a failed vendor integrity check or an admin nobody approved.
        # Unexpected outbound traffic counts only alongside an exploited CVE or another signal.
        strong = {"Unexpected admin account", "Integrity check failed"}
        hits = {c["check"] for c in checks}
        weak_combo = "Unexpected outbound connection" in hits and (kevs or "Log silence" in hits)
        if hits & strong or weak_combo:
            status = "Possible compromise"
        elif any(c["severity"] in ("critical", "high") for c in checks):
            status = "At risk"
        elif checks:
            status = "Needs attention"
        else:
            status = "Healthy"
        checks.sort(key=lambda c: -sev_rank[c["severity"]])
        devices.append({
            "asset_id": d["asset_id"], "hostname": d.get("hostname"), "vendor": d["vendor"], "model": d["model"],
            "firmware_version": d["firmware_version"], "role": d.get("role"), "status": status,
            "checks": checks, "kev_count": len(kevs),
        })
    order = {"Possible compromise": 0, "At risk": 1, "Needs attention": 2, "Healthy": 3}
    devices.sort(key=lambda x: (order[x["status"]], -len(x["checks"])))
    return devices

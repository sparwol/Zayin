"""Build the pool of REAL CVEs used by the sample dataset.

KEV CVEs are chosen by ID from the live KEV catalog. Non-KEV CVEs are taken from
the CVE List delta log (recently published records) and kept only if their record
carries a CVSS score and a named vendor/product. Nothing about a CVE is invented.
"""
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from zayin import feeds  # noqa: E402

KEV_PICKS = {
    # edge / perimeter
    "edge": ["CVE-2025-68686", "CVE-2026-0322", "CVE-2026-0257", "CVE-2026-104935", "CVE-2026-88779",
             "CVE-2026-88772", "CVE-2026-20349", "CVE-2026-15409", "CVE-2026-94127", "CVE-2026-50751",
             "CVE-2025-21590"],
    # servers / apps
    "server": ["CVE-2026-96951", "CVE-2026-81963", "CVE-2026-65660", "CVE-2019-1068", "CVE-2025-22225",
               "CVE-2024-37085", "CVE-2024-38812", "CVE-2023-22527", "CVE-2026-34486", "CVE-2025-24813",
               "CVE-2026-34197", "CVE-2025-61884", "CVE-2023-40044", "CVE-2024-6670"],
}


def main():
    feeds_dir = ROOT / "feeds"
    cache = feeds_dir / "cve_cache"
    kev = feeds.load_kev(feeds_dir / "kev.json")["by_cve"]
    pool = []
    for role, ids in KEV_PICKS.items():
        for c in ids:
            k = kev[c]
            rec = feeds.fetch_cve_record(c, cache)
            pool.append({"cve": c, "role": role, "kev": True, "vendor": k["vendorProject"].strip(),
                         "product": k["product"].strip(), "cvss": (feeds.cvss_from_record(rec) or {}).get("score")})

    log = json.loads(urllib.request.urlopen(
        "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json", timeout=60).read())
    seen, candidates = set(), []
    for batch in log:
        for e in batch.get("new", []):
            if e["cveId"] not in seen and e["cveId"] not in kev:
                seen.add(e["cveId"]); candidates.append(e["cveId"])
    picked = 0
    for c in candidates:
        if picked >= 45:
            break
        rec = feeds.fetch_cve_record(c, cache)
        cv = feeds.cvss_from_record(rec)
        s = feeds.record_summary(rec)
        if not cv or not s.get("vendor") or not s.get("product") or s["vendor"].lower() in ("n/a", "unknown"):
            continue
        pool.append({"cve": c, "role": "general", "kev": False, "vendor": s["vendor"], "product": s["product"],
                     "cvss": cv["score"]})
        picked += 1
    (ROOT / "sample" / "cve_pool.json").write_text(json.dumps(pool, indent=1))
    print(f"pool: {len(pool)} CVEs ({sum(p['kev'] for p in pool)} KEV)")
    for p in pool:
        print(f"  {p['cve']:<18} kev={p['kev']!s:<5} cvss={p['cvss']}  {p['vendor']} / {p['product']}")


if __name__ == "__main__":
    main()

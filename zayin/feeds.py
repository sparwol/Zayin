"""Threat-intel feeds: CISA KEV, CVE List records (for CVSS), optional EPSS.

Nothing here invents data. If a feed or field is missing, the value stays None
and downstream scoring treats it as "unknown", never as zero or a guess.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import os
import urllib.request
from pathlib import Path

KEV_URLS = [
    # CISA's official feed, then CISA's own GitHub mirror of it.
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
]
CVE_RECORD_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{cve}.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def _get(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "secops-toolkit/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


# ---------------------------------------------------------------- KEV
def fetch_kev(dest: Path) -> Path:
    errors = []
    for url in KEV_URLS:
        try:
            data = _get(url)
            json.loads(data)  # validate
            dest.write_bytes(data)
            return dest
        except Exception as e:  # noqa: BLE001
            errors.append(f"{url}: {e}")
    raise RuntimeError("Could not download KEV:\n  " + "\n  ".join(errors))


def load_kev(path: Path) -> dict:
    d = json.loads(Path(path).read_text())
    return {
        "catalog_version": d.get("catalogVersion"),
        "date_released": d.get("dateReleased"),
        "by_cve": {v["cveID"]: v for v in d["vulnerabilities"]},
    }


# ---------------------------------------------------------------- CVE records
def _cve_path(cve: str) -> tuple[str, str]:
    _, year, num = cve.split("-")
    bucket = f"{int(num) // 1000}xxx"
    return year, bucket


def fetch_cve_record(cve: str, cache_dir: Path) -> dict | None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    f = cache_dir / f"{cve}.json"
    if f.exists():
        return json.loads(f.read_text())
    year, bucket = _cve_path(cve)
    try:
        data = _get(CVE_RECORD_URL.format(year=year, bucket=bucket, cve=cve), timeout=30)
    except Exception:  # noqa: BLE001
        return None
    f.write_bytes(data)
    return json.loads(data)


def cvss_from_record(rec: dict | None) -> dict | None:
    """Return the highest-version CVSS block found in the CNA or ADP containers."""
    if not rec:
        return None
    containers = [rec.get("containers", {}).get("cna", {})] + rec.get("containers", {}).get("adp", [])
    best = None
    rank = {"cvssV4_0": 4, "cvssV3_1": 3, "cvssV3_0": 2, "cvssV2_0": 1}
    for c in containers:
        for m in c.get("metrics", []) or []:
            for k, r in rank.items():
                if k in m and m[k].get("baseScore") is not None:
                    src = "CNA" if c is containers[0] else "ADP"
                    cand = {
                        "version": k.replace("cvssV", "").replace("_", "."),
                        "score": float(m[k]["baseScore"]),
                        "severity": m[k].get("baseSeverity"),
                        "vector": m[k].get("vectorString"),
                        "attack_vector": m[k].get("attackVector"),
                        "source": src,
                        "_rank": r,
                    }
                    if best is None or cand["_rank"] > best["_rank"]:
                        best = cand
    if best:
        best.pop("_rank")
    return best


def record_summary(rec: dict | None) -> dict:
    if not rec:
        return {}
    cna = rec.get("containers", {}).get("cna", {})
    desc = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), None)
    aff = cna.get("affected") or [{}]
    return {
        "vendor": aff[0].get("vendor"),
        "product": aff[0].get("product"),
        "description": desc,
        "published": rec.get("cveMetadata", {}).get("datePublished"),
    }


# ---------------------------------------------------------------- EPSS
def fetch_epss(dest: Path) -> Path:
    dest.write_bytes(gzip.decompress(_get(EPSS_URL, timeout=120)))
    return dest


def load_epss(path: Path | None) -> dict:
    """FIRST EPSS CSV: optional '#model_version...' comment line, then cve,epss,percentile."""
    if not path or not Path(path).exists():
        return {}
    text = Path(path).read_text()
    lines = [ln for ln in text.splitlines() if not ln.startswith("#")]
    out = {}
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        try:
            out[row["cve"].strip()] = {"epss": float(row["epss"]), "percentile": float(row["percentile"])}
        except (KeyError, ValueError):
            continue
    return out

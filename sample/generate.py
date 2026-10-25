"""Generate a realistic SAMPLE dataset for a fictional company, "Halvorsen Freight".

What is real:     every CVE ID, its KEV status, and its CVSS (from cve_pool.json).
What is invented: the company, hostnames, users, vendors (fictional names),
                  network logs, and IPs (RFC 5737 documentation ranges only).
"""
import csv
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "sample_data"
AS_OF = datetime(2026, 10, 25, 9, 0)
R = random.Random(20261025)
POOL = {p["cve"]: p for p in json.loads((ROOT / "sample" / "cve_pool.json").read_text())}
CACHE = ROOT / "feeds" / "cve_cache"


def published(cve):
    try:
        d = json.loads((CACHE / f"{cve}.json").read_text())["cveMetadata"]["datePublished"]
        return datetime.fromisoformat(d[:10])
    except Exception:  # noqa: BLE001
        return AS_OF - timedelta(days=30)


def first_seen(cve, max_age=120):
    lo = max(published(cve), AS_OF - timedelta(days=max_age))
    span = max((AS_OF - lo).days, 0)
    return (lo + timedelta(days=R.randint(0, span))).date().isoformat()


def write(name, rows, cols=None):
    OUT.mkdir(exist_ok=True)
    cols = cols or list(rows[0].keys())
    with open(OUT / name, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    print(f"{name:<24} {len(rows):>6} rows")


PATCH_GROUPS = {
    "PG-EDGE": "Sat 23:00-03:00", "PG-DMZ": "Thu 22:00-02:00", "PG-DC-PROD": "Sun 02:00-06:00",
    "PG-DC-DEV": "Wed 20:00-23:00", "PG-WKS": "Tue 19:00-23:00", "PG-CLOUD": "Fri 21:00-23:00",
    "PG-LEGACY": "",
}
BUS = ["Operations", "Finance", "HR", "Engineering", "Sales", "Support", "Legal", "Marketing", "Security", "IT"]
OWNERS = {"edge": "netops@halvorsen.example", "server": "infra@halvorsen.example",
          "workstation": "eus@halvorsen.example", "cloud": "cloudops@halvorsen.example"}

assets, findings = [], []


def asset(aid, host, typ, os_, bu, crit, inet, env, pg, ip):
    a = dict(asset_id=aid, hostname=host, ip=ip, asset_type=typ, os=os_, business_unit=bu, owner=OWNERS[typ],
             criticality=crit, internet_exposed="yes" if inet else "no", environment=env, patch_group=pg,
             maintenance_window=PATCH_GROUPS[pg])
    assets.append(a)
    return a


def find(a, cve, scanner="Tenable"):
    p = POOL[cve]
    findings.append(dict(asset_id=a["asset_id"], cve_id=cve, product=f"{p['vendor']} {p['product']}",
                         installed_version="", fixed_version="", first_seen=first_seen(cve), scanner=scanner))


# ------------------------------------------------------------------ edge devices (story-driven)
EDGE = [
    # id, host, vendor, model, role, cves, story
    ("vpn-ivt-01", "Ivanti", "Connect Secure", "Remote access VPN", ["CVE-2026-104935"], "compromised"),
    ("sma-remote-01", "SonicWall", "SMA1000", "Partner remote access", ["CVE-2026-15409"], "silent"),
    ("ns-gw-01", "Citrix", "NetScaler ADC/Gateway", "App delivery / SSO gateway", ["CVE-2026-88772", "CVE-2026-88779"], "drift"),
    ("ns-gw-02", "Citrix", "NetScaler ADC/Gateway", "App delivery (DR)", ["CVE-2026-88772"], "plain"),
    ("fw-hq-01", "Palo Alto Networks", "PA-Series (PAN-OS)", "HQ perimeter firewall", ["CVE-2026-0322", "CVE-2026-0257"], "mgmt"),
    ("fw-hq-02", "Palo Alto Networks", "PA-Series (PAN-OS)", "HQ perimeter firewall (HA)", ["CVE-2026-0322"], "plain"),
    ("fw-br-01", "Fortinet", "FortiGate (FortiOS)", "Branch firewall, Oslo", ["CVE-2025-68686"], "stale"),
    ("fw-br-02", "Fortinet", "FortiGate (FortiOS)", "Branch firewall, Gdansk", ["CVE-2025-68686"], "eos"),
    ("fw-br-03", "Fortinet", "FortiGate (FortiOS)", "Branch firewall, Rotterdam", [], "healthy"),
    ("asa-dc-01", "Cisco", "Secure Firewall ASA", "Datacenter edge", ["CVE-2026-20349"], "plain"),
    ("f5-apm-01", "F5", "BIG-IP APM", "Customer portal access", ["CVE-2026-94127"], "plain"),
    ("cp-gw-01", "Check Point", "Quantum Security Gateway", "Warehouse network edge", ["CVE-2026-50751"], "nointeg"),
    ("junos-wan-01", "Juniper", "MX (Junos OS)", "WAN router", ["CVE-2025-21590"], "plain"),
    ("junos-wan-02", "Juniper", "MX (Junos OS)", "WAN router (backup)", [], "healthy"),
]
edge_rows, outbound = [], []
BASE_ADMINS = "netadmin;svc_siem;breakglass"
for i, (host, vendor, model, role, cves, story) in enumerate(EDGE, 1):
    aid = f"EDGE-{i:02d}"
    a = asset(aid, host, "edge", model, "IT", 5 if "VPN" in role or "HQ" in role else 4, True, "prod", "PG-EDGE",
              f"198.51.100.{10 + i}")
    for c in cves:
        find(a, c)
    cfg = f"sha256:{R.getrandbits(64):016x}"
    row = dict(asset_id=aid, hostname=host, vendor=vendor, model=model, role=role,
               firmware_version="sample-build", mgmt_interface_internet_exposed="no",
               config_hash=cfg, baseline_config_hash=cfg, admin_accounts=BASE_ADMINS,
               baseline_admin_accounts=BASE_ADMINS, integrity_check_status="pass",
               integrity_check_date=(AS_OF - timedelta(days=R.randint(1, 20))).date().isoformat(),
               last_log_received=(AS_OF - timedelta(minutes=R.randint(1, 30))).isoformat(),
               end_of_support="2029-12-31", last_firmware_update=(AS_OF - timedelta(days=R.randint(20, 90))).date().isoformat())
    outbound.append(dict(asset_id=aid, dest="siem.halvorsen.example", dest_port=6514, bytes_out=R.randint(10**7, 10**8), allowlisted="yes"))
    outbound.append(dict(asset_id=aid, dest=f"updates.{vendor.split()[0].lower()}.example", dest_port=443, bytes_out=R.randint(10**5, 10**6), allowlisted="yes"))
    if story == "compromised":
        row.update(integrity_check_status="fail", integrity_check_date=(AS_OF - timedelta(days=1)).date().isoformat(),
                   admin_accounts=BASE_ADMINS + ";svc_backup2", config_hash=f"sha256:{R.getrandbits(64):016x}")
        outbound.append(dict(asset_id=aid, dest="203.0.113.77", dest_port=8443, bytes_out=1_840_000_000, allowlisted="no"))
    elif story == "silent":
        row.update(last_log_received=(AS_OF - timedelta(hours=52)).isoformat(), mgmt_interface_internet_exposed="yes")
        outbound.append(dict(asset_id=aid, dest="203.0.113.140", dest_port=443, bytes_out=96_500_000, allowlisted="no"))
    elif story == "drift":
        row.update(config_hash=f"sha256:{R.getrandbits(64):016x}")
    elif story == "mgmt":
        row.update(mgmt_interface_internet_exposed="yes")
    elif story == "stale":
        row.update(last_firmware_update="2025-11-02", integrity_check_date="2026-07-30")
    elif story == "eos":
        row.update(end_of_support="2026-03-31", last_firmware_update="2025-09-14")
    elif story == "nointeg":
        row.update(integrity_check_status="not_run", integrity_check_date="")
    edge_rows.append(row)

# ------------------------------------------------------------------ servers
SERVER_ROLES = [
    # prefix, count, os, product CVEs (with probability), inet, crit, pg, bu
    ("esx", 18, "VMware ESXi", [("CVE-2025-22225", .6), ("CVE-2024-37085", .5)], False, 5, "PG-DC-PROD", "IT"),
    ("vcsa", 2, "VMware vCenter", [("CVE-2024-38812", 1.0)], False, 5, "PG-DC-PROD", "IT"),
    ("sp", 4, "Windows Server 2022", [("CVE-2026-65660", 1.0), ("CVE-2026-96951", .5)], False, 4, "PG-DC-PROD", "Operations"),
    ("sql", 8, "Windows Server 2019", [("CVE-2019-1068", .4), ("CVE-2026-81963", .6)], False, 5, "PG-DC-PROD", "Finance"),
    ("wiki", 2, "Ubuntu 22.04", [("CVE-2023-22527", 1.0)], False, 3, "PG-LEGACY", "Engineering"),
    ("web", 10, "RHEL 9", [("CVE-2025-24813", .5), ("CVE-2026-34486", .6)], True, 4, "PG-DMZ", "Sales"),
    ("mq", 4, "RHEL 8", [("CVE-2026-34197", .75)], False, 4, "PG-DC-PROD", "Operations"),
    ("ebs", 3, "Oracle Linux 8", [("CVE-2025-61884", 1.0)], False, 5, "PG-DC-PROD", "Finance"),
    ("sftp", 2, "Windows Server 2019", [("CVE-2023-40044", 1.0)], True, 4, "PG-DMZ", "Operations"),
    ("nms", 1, "Windows Server 2019", [("CVE-2024-6670", 1.0)], False, 4, "PG-DC-PROD", "IT"),
    ("app", 14, "Ubuntu 24.04", [("CVE-2026-116163", .5), ("CVE-2026-116165", .5), ("CVE-2026-116161", .4),
                                  ("CVE-2026-116164", .3), ("CVE-2026-116162", .3)], False, 3, "PG-DC-DEV", "Engineering"),
    ("img", 6, "Ubuntu 24.04", [(c, .35) for c in POOL if POOL[c]["product"] == "ImageMagick"], True, 3, "PG-DMZ", "Marketing"),
    ("gpu", 6, "Ubuntu 24.04", [(c, .6) for c in POOL if POOL[c]["vendor"] == "vllm-project"], False, 4, "PG-DC-DEV", "Engineering"),
    ("media", 1, "Debian 12", [("CVE-2026-116139", 1.0)], False, 2, "PG-LEGACY", "Marketing"),
    ("files", 1, "Debian 12", [("CVE-2026-116056", 1.0)], False, 2, "PG-LEGACY", "Operations"),
    ("kpi", 1, "Ubuntu 22.04", [("CVE-2026-116055", 1.0)], False, 2, "PG-DC-DEV", "Operations"),
    ("dc", 6, "Windows Server 2022", [("CVE-2026-96951", .5), ("CVE-2026-81963", .5)], False, 5, "PG-DC-PROD", "IT"),
    ("util", 40, "Windows Server 2019", [("CVE-2026-96951", .2), ("CVE-2026-81963", .2)], False, 2, "PG-DC-PROD", "IT"),
    ("lnx", 40, "RHEL 9", [("CVE-2026-116053", .1)], False, 2, "PG-DC-DEV", "Engineering"),
]
n = 0
for prefix, count, os_, cves, inet, crit, pg, bu in SERVER_ROLES:
    for k in range(1, count + 1):
        n += 1
        a = asset(f"SRV-{n:04d}", f"{prefix}-{k:02d}.dc1", "server", os_, bu, crit, inet,
                  "dev" if pg == "PG-DC-DEV" else "prod", pg, f"10.20.{n // 250}.{n % 250 + 1}")
        for c, prob in cves:
            if R.random() < prob:
                find(a, c)

# ------------------------------------------------------------------ workstations + cloud
for k in range(1, 261):
    bu = R.choice(BUS)
    a = asset(f"WKS-{k:04d}", f"lt-{bu[:3].lower()}-{k:04d}", "workstation", "Windows 11", bu, 2 if bu not in ("Finance", "IT") else 3,
              False, "prod", "PG-WKS", f"10.40.{k // 250}.{k % 250 + 1}")
    if R.random() < .09:
        find(a, "CVE-2026-96951", "Defender")
    if R.random() < .07:
        find(a, "CVE-2026-81963", "Defender")
    if bu == "Engineering" and R.random() < .3:
        find(a, R.choice(["CVE-2026-116166", "CVE-2026-116167", "CVE-2026-116171", "CVE-2026-116053"]), "Defender")
    if bu == "Marketing" and R.random() < .4:
        find(a, R.choice([c for c in POOL if POOL[c]["product"] == "ImageMagick"]), "Defender")
for k in range(1, 41):
    a = asset(f"CLD-{k:04d}", f"i-{R.getrandbits(40):010x}", "cloud", "Amazon Linux 2023", R.choice(["Engineering", "Sales", "Operations"]),
              R.choice([2, 3, 4]), k <= 8, "prod", "PG-CLOUD", f"172.31.{k}.{R.randint(2, 250)}")
    if k <= 8 and R.random() < .5:
        find(a, R.choice(["CVE-2026-116163", "CVE-2026-116165", "CVE-2025-24813"]), "Wiz")
    elif R.random() < .3:
        find(a, R.choice([c for c in POOL if POOL[c]["vendor"] == "vllm-project"]), "Wiz")

write("assets.csv", assets)
write("findings.csv", findings)
write("edge_devices.csv", edge_rows)
write("edge_outbound.csv", outbound)

print("as_of:", AS_OF.isoformat())

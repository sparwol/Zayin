# Zayin

*Zayin is the seventh letter of the Hebrew alphabet, with the numeric value 7, and the word means "weapon". This one tells you which weapons attackers are using against you right now.*

Exploitability-ranked patch planning plus edge device integrity checks, for an enterprise security team. Standard-library Python only (3.10+).

It answers three questions: what is exposed and actively exploited, what to patch first, and which perimeter devices may already be compromised.

## Quick start

```bash
python -m zayin.cli feeds --out feeds        # downloads CISA KEV (add --epss to try EPSS)
python -m zayin.cli exposure --data sample_data --feeds feeds --out out
python tests/test_exposure.py
```

Rebuild the sample: `python sample/curate_cves.py && python sample/generate.py`.

Outputs in `out/`:
- `exposure_report.json`: every finding with its priority and reasons, the change plan, edge device results
- `patch_tickets.csv`: one row per change, ready to import into Jira or ServiceNow
- `dashboard/*.json`: row files for the dashboard in `dashboard/index.html`

## Data sources

| Source | Used for |
|---|---|
| CISA Known Exploited Vulnerabilities catalog (cisa.gov feed, falling back to CISA's GitHub mirror cisagov/kev-data) | "Actively exploited" status, due dates, ransomware use, forensic triage flag |
| CVE List (CVEProject/cvelistV5), cached in `feeds/cve_cache/` | CVSS score and vector (CNA first, then ADP) |
| EPSS (FIRST), optional | Exploit probability. Pass a FIRST EPSS CSV with `--epss`; scores are never invented |

A missing value (no CVSS, no EPSS) is reported as unknown, never treated as zero.

## Input files (CSV)

- `assets.csv`: asset_id, hostname, ip, asset_type (server, workstation, edge, cloud), os, business_unit, owner, criticality (1-5), internet_exposed (yes/no), environment, patch_group, maintenance_window (e.g. `Sun 02:00-06:00`; may cross midnight)
- `findings.csv`: asset_id, cve_id, product, installed_version, fixed_version, first_seen, scanner. Normalize your scanner export (Tenable, Qualys, Defender, Wiz) to these columns.
- `edge_devices.csv`: asset_id, hostname, vendor, model, role, firmware_version, mgmt_interface_internet_exposed, config_hash, baseline_config_hash, admin_accounts, baseline_admin_accounts (semicolon lists), integrity_check_status (pass, fail, not_run), integrity_check_date, last_log_received, end_of_support, last_firmware_update
- `edge_outbound.csv`: asset_id, dest, dest_port, bytes_out, allowlisted (yes/no), from NetFlow or firewall logs

## How priorities are set

First match wins:
1. **P1**: in KEV and internet-facing or an edge device; or in KEV with known ransomware use on an asset of criticality 4-5.
2. **P2**: any other KEV CVE; or internet-facing with CVSS >= 9.0 or EPSS >= 0.10.
3. **P3**: CVSS >= 7.0 or EPSS >= 0.10. A CVE with no published CVSS also lands here for review.
4. **P4**: everything else.

Within a priority, findings sort by criticality, exposure, CVSS, EPSS, a passed KEV due date and days open. Every finding carries the reasons behind its priority.

Findings group into one change per product, fix and patch group. P1 goes out as an emergency change; the rest go into the group's next maintenance window, flagged when that window lands after the SLA deadline. When KEV marks a CVE `forensicTriage=Yes`, the change carries a reminder to read the CISA guidance linked in that KEV entry's notes before patching. The field is reported as published, not interpreted.

## Edge device checks

Exploited CVE present; admin account not in baseline; vendor integrity check failed, stale or never run; config drift; management interface on the internet; log silence (default 24h); past end of support; firmware stale (default 180 days); outbound traffic to a non-allowlisted destination.

"Possible compromise" means a failed integrity check or an unapproved admin, or unexpected outbound traffic together with an exploited CVE or log silence. It is a reason to investigate, not a verdict.

## Policy

Thresholds and SLAs live in `zayin/policy.json`. They are policy choices, not industry standards.

## Limits

- Plans patches and writes tickets; it does not install anything.
- Edge checks rely on data you collect (vendor integrity tools, config backups, SIEM timestamps, flow logs). It does not log into devices.
- Sample data: the company, hosts and logs are invented (IPs use RFC 5737 documentation ranges). CVE IDs, KEV status and CVSS scores are real, pulled 2026-10-25 (KEV catalog 2026.10.23).

## License

Zayin is source-available under the [PolyForm Noncommercial License 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0/): free to use, modify, and share for **noncommercial** purposes. **Commercial use requires a separate paid license** — contact sean@sparwol.com. See [LICENSE](LICENSE).

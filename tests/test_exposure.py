"""Run with:  python -m pytest -q   (or  python tests/test_toolkit.py)"""
import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from zayin import exposure  # noqa: E402

POL = json.loads((ROOT / "zayin" / "policy.json").read_text())


def _asset(**kw):
    a = dict(internet_exposed="no", asset_type="server", criticality="3")
    a.update(kw)
    return a


def test_kev_internet_is_p1():
    t, _ = exposure.classify({}, _asset(internet_exposed="yes"), {"dateAdded": "2026-01-01", "knownRansomwareCampaignUse": "Unknown"}, None, None, POL)
    assert t == "P1"


def test_kev_ransomware_on_critical_internal_is_p1():
    t, _ = exposure.classify({}, _asset(criticality="5"), {"dateAdded": "2026-01-01", "knownRansomwareCampaignUse": "Known"}, None, None, POL)
    assert t == "P1"


def test_kev_internal_is_p2():
    t, _ = exposure.classify({}, _asset(), {"dateAdded": "2026-01-01", "knownRansomwareCampaignUse": "Unknown"}, None, None, POL)
    assert t == "P2"


def test_unscored_not_deprioritized():
    t, reasons = exposure.classify({}, _asset(), None, None, None, POL)
    assert t == "P3" and any("manual review" in r for r in reasons)


def test_low_cvss_is_p4():
    t, _ = exposure.classify({}, _asset(), None, {"score": 4.0, "version": "3.1", "source": "CNA"}, None, POL)
    assert t == "P4"


def test_epss_promotes_internet_asset():
    t, _ = exposure.classify({}, _asset(internet_exposed="yes"), None, {"score": 5.0, "version": "3.1", "source": "CNA"}, {"epss": 0.5}, POL)
    assert t == "P2"


def test_next_window_wraps_midnight():
    start, end = exposure.next_window("Sat 23:00-03:00", datetime(2026, 10, 25, 9, 0))  # a Sunday
    assert start.weekday() == 5 and end > start and (end - start).seconds == 4 * 3600



if __name__ == "__main__":
    fails = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            try:
                fn(); print("pass", name)
            except AssertionError:
                fails += 1; print("FAIL", name)
    sys.exit(fails)

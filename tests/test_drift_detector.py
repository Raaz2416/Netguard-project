"""Unit tests for DriftDetector."""

import copy

from src.collector.base import CollectedConfig
from src.drift.detector import DriftDetector
from src.models.drift import DriftSeverity


def _make_config() -> CollectedConfig:
    return CollectedConfig(
        raw_config="hostname core-router-01\n",
        hostname="core-router-01",
        version="15.2(4)M",
        collection_timestamp="2026-01-01T00:00:00+00:00",
        interfaces={
            "GigabitEthernet0/0": {
                "status": "up",
                "line_protocol": "up",
                "ip_address": "10.0.0.1",
                "mask": "255.255.255.0",
                "prefix_len": 24,
                "description": "WAN Uplink Primary",
                "mtu": 1500,
            }
        },
        routes=[
            {
                "network": "0.0.0.0",
                "prefix_len": 0,
                "next_hop": "10.0.0.254",
                "protocol": "static",
                "metric": 0,
            }
        ],
        vlans={
            "1": {"name": "default", "status": "active", "interfaces": []},
            "100": {"name": "management", "status": "active", "interfaces": []},
        },
        acls={
            "MANAGEMENT-ACCESS": {
                "type": "extended",
                "entries": [
                    {
                        "sequence": 10,
                        "action": "permit",
                        "protocol": "tcp",
                        "src": "10.100.0.0/24",
                        "dst": "any",
                        "extra": "eq 22",
                    }
                ],
            }
        },
    )


def test_no_drift_identical_configs() -> None:
    detector = DriftDetector()
    baseline = _make_config()
    current = copy.deepcopy(baseline)
    diff = detector.compare_configs(baseline, current)
    assert diff == {}


def test_interface_ip_changed_detected() -> None:
    detector = DriftDetector()
    baseline = _make_config()
    current = copy.deepcopy(baseline)
    current.interfaces["GigabitEthernet0/0"]["ip_address"] = "10.0.0.99"

    diff = detector.compare_configs(baseline, current)
    assert "interfaces" in diff


def test_interface_down_detected() -> None:
    detector = DriftDetector()
    baseline = _make_config()
    current = copy.deepcopy(baseline)
    current.interfaces["GigabitEthernet0/0"]["status"] = "down"

    diff = detector.compare_configs(baseline, current)
    assert "interfaces" in diff
    assert detector.calculate_severity(diff) == DriftSeverity.high


def test_route_removed_detected() -> None:
    detector = DriftDetector()
    baseline = _make_config()
    current = copy.deepcopy(baseline)
    current.routes = []

    diff = detector.compare_configs(baseline, current)
    assert "routes" in diff


def test_route_added_detected() -> None:
    detector = DriftDetector()
    baseline = _make_config()
    current = copy.deepcopy(baseline)
    current.routes.append(
        {
            "network": "172.16.0.0",
            "prefix_len": 16,
            "next_hop": "10.0.0.2",
            "protocol": "static",
            "metric": 10,
        }
    )

    diff = detector.compare_configs(baseline, current)
    assert "routes" in diff


def test_acl_entry_added_detected() -> None:
    detector = DriftDetector()
    baseline = _make_config()
    current = copy.deepcopy(baseline)
    current.acls["MANAGEMENT-ACCESS"]["entries"].append(
        {
            "sequence": 20,
            "action": "permit",
            "protocol": "ip",
            "src": "any",
            "dst": "any",
            "extra": "",
        }
    )

    diff = detector.compare_configs(baseline, current)
    assert "acls" in diff


def test_acl_entry_removed_detected() -> None:
    detector = DriftDetector()
    baseline = _make_config()
    current = copy.deepcopy(baseline)
    current.acls["MANAGEMENT-ACCESS"]["entries"] = []

    diff = detector.compare_configs(baseline, current)
    assert "acls" in diff


def test_vlan_removed_detected() -> None:
    detector = DriftDetector()
    baseline = _make_config()
    current = copy.deepcopy(baseline)
    del current.vlans["100"]

    diff = detector.compare_configs(baseline, current)
    assert "vlans" in diff


def test_severity_critical_for_default_route_removal() -> None:
    detector = DriftDetector()
    baseline = _make_config()
    current = copy.deepcopy(baseline)
    current.routes = []

    diff = detector.compare_configs(baseline, current)
    severity = detector.calculate_severity(diff)
    assert severity == DriftSeverity.critical


def test_severity_high_for_acl_change() -> None:
    detector = DriftDetector()
    baseline = _make_config()
    current = copy.deepcopy(baseline)
    current.acls["MANAGEMENT-ACCESS"]["entries"].append(
        {
            "sequence": 30,
            "action": "deny",
            "protocol": "ip",
            "src": "any",
            "dst": "any",
            "extra": "",
        }
    )

    diff = detector.compare_configs(baseline, current)
    severity = detector.calculate_severity(diff)
    assert severity == DriftSeverity.high


def test_severity_low_for_description_change() -> None:
    detector = DriftDetector()
    baseline = _make_config()
    current = copy.deepcopy(baseline)
    current.interfaces["GigabitEthernet0/0"]["description"] = "Updated description"

    diff = detector.compare_configs(baseline, current)
    severity = detector.calculate_severity(diff)
    assert severity == DriftSeverity.low


def test_drift_report_generation() -> None:
    detector = DriftDetector()
    baseline = _make_config()
    current = copy.deepcopy(baseline)
    current.vlans.pop("100")

    diff = detector.compare_configs(baseline, current)
    severity = detector.calculate_severity(diff)
    report = detector.generate_drift_report(
        device_id=1,
        baseline_id=10,
        current_id=11,
        diff=diff,
        severity=severity,
        baseline_config=baseline,
        current_config=current,
    )

    assert report["device_id"] == 1
    assert report["baseline_snapshot_id"] == 10
    assert report["current_snapshot_id"] == 11
    assert report["severity"] == DriftSeverity.medium
    assert "vlans" in report["sections_changed"]
    assert "core-router-01" in report["drift_summary"]

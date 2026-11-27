"""Unit tests for ConfigValidator."""

from src.drift.validators import ConfigValidator


def test_valid_interface_config() -> None:
    validator = ConfigValidator()
    findings = validator.validate_interfaces(
        {
            "GigabitEthernet0/0": {
                "ip_address": "10.0.0.1",
                "mask": "255.255.255.0",
                "prefix_len": 24,
            }
        }
    )
    assert findings == []


def test_invalid_ip_address_flagged() -> None:
    validator = ConfigValidator()
    findings = validator.validate_interfaces(
        {
            "GigabitEthernet0/0": {
                "ip_address": "999.999.999.999",
                "mask": "255.255.255.0",
                "prefix_len": 24,
            }
        }
    )
    assert len(findings) == 1
    assert findings[0].severity == "error"


def test_invalid_mask_flagged() -> None:
    validator = ConfigValidator()
    findings = validator.validate_interfaces(
        {
            "GigabitEthernet0/0": {
                "ip_address": "10.0.0.1",
                "mask": "not-a-mask",
                "prefix_len": 24,
            }
        }
    )
    assert len(findings) == 1
    assert findings[0].severity == "error"


def test_valid_vlan_id() -> None:
    validator = ConfigValidator()
    findings = validator.validate_vlans(
        {
            "100": {"name": "management", "status": "active"},
            "200": {"name": "servers", "status": "active"},
        }
    )
    assert findings == []


def test_vlan_id_zero_invalid() -> None:
    validator = ConfigValidator()
    findings = validator.validate_vlans(
        {"0": {"name": "reserved", "status": "active"}}
    )
    assert len(findings) == 1
    assert findings[0].severity == "error"


def test_vlan_id_4095_invalid() -> None:
    validator = ConfigValidator()
    findings = validator.validate_vlans(
        {"4095": {"name": "reserved-high", "status": "active"}}
    )
    assert len(findings) == 1
    assert findings[0].severity == "error"


def test_no_permit_any_any_valid() -> None:
    validator = ConfigValidator()
    findings = validator.validate_acls(
        {
            "MANAGEMENT-ACCESS": {
                "type": "extended",
                "entries": [
                    {
                        "sequence": 10,
                        "action": "permit",
                        "protocol": "tcp",
                        "src": "10.100.0.0/24",
                        "dst": "any",
                    },
                    {
                        "sequence": 20,
                        "action": "deny",
                        "protocol": "ip",
                        "src": "any",
                        "dst": "any",
                    },
                ],
            }
        }
    )
    assert findings == []


def test_permit_any_any_flagged_critical() -> None:
    validator = ConfigValidator()
    findings = validator.validate_acls(
        {
            "OPEN-ACL": {
                "type": "extended",
                "entries": [
                    {
                        "sequence": 10,
                        "action": "permit",
                        "protocol": "ip",
                        "src": "any",
                        "dst": "any",
                    }
                ],
            }
        }
    )
    assert len(findings) == 1
    assert findings[0].severity == "critical"


def test_default_route_present_valid() -> None:
    validator = ConfigValidator()
    findings = validator.validate_routes(
        [
            {
                "network": "0.0.0.0",
                "prefix_len": 0,
                "next_hop": "10.0.0.254",
                "protocol": "static",
            }
        ]
    )
    assert findings == []


def test_default_route_missing_flagged() -> None:
    validator = ConfigValidator()
    findings = validator.validate_routes(
        [
            {
                "network": "10.0.0.0",
                "prefix_len": 8,
                "next_hop": "10.0.0.254",
                "protocol": "static",
            }
        ]
    )
    assert len(findings) == 1
    assert findings[0].severity == "error"
    assert "default route" in findings[0].message.lower()

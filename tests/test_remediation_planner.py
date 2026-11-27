"""Unit tests for RemediationPlanner."""

from src.collector.base import CollectedConfig
from src.remediation.planner import RemediationPlanner


def _baseline_config() -> CollectedConfig:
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
                "description": "WAN Uplink",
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


def test_generates_interface_fix_command() -> None:
    planner = RemediationPlanner()
    plan = planner.generate_plan({"interfaces": {"values_changed": {}}}, _baseline_config())
    cmds = [c["command"] for c in plan["commands"]]
    assert "interface GigabitEthernet0/0" in cmds
    sub_cmds = [sc for c in plan["commands"] for sc in c.get("sub_commands", [])]
    assert "ip address 10.0.0.1 255.255.255.0" in sub_cmds


def test_generates_route_add_command() -> None:
    planner = RemediationPlanner()
    plan = planner.generate_plan({"routes": {"iterable_item_removed": {}}}, _baseline_config())
    cmds = [c["command"] for c in plan["commands"]]
    assert "ip route 0.0.0.0 0.0.0.0 10.0.0.254" in cmds


def test_generates_route_remove_command() -> None:
    planner = RemediationPlanner()
    plan = planner.generate_plan({"routes": {"iterable_item_added": {}}}, _baseline_config())
    rollback_cmds = [c["command"] for c in plan["rollback_commands"]]
    assert "no ip route 0.0.0.0 0.0.0.0 10.0.0.254" in rollback_cmds


def test_generates_acl_fix_command() -> None:
    planner = RemediationPlanner()
    plan = planner.generate_plan({"acls": {"values_changed": {}}}, _baseline_config())
    cmds = [c["command"] for c in plan["commands"]]
    assert "ip access-list extended MANAGEMENT-ACCESS" in cmds


def test_generates_vlan_add_command() -> None:
    planner = RemediationPlanner()
    plan = planner.generate_plan({"vlans": {"dictionary_item_removed": {}}}, _baseline_config())
    cmds = [c["command"] for c in plan["commands"]]
    assert "vlan 100" in cmds
    sub_cmds = [sc for c in plan["commands"] for sc in c.get("sub_commands", [])]
    assert "name management" in sub_cmds


def test_generates_rollback_commands() -> None:
    planner = RemediationPlanner()
    plan = planner.generate_plan(
        {"routes": {"removed": {}}, "vlans": {"removed": {}}},
        _baseline_config(),
    )
    assert len(plan["rollback_commands"]) > 0
    assert any(c["command"].startswith("no ") for c in plan["rollback_commands"])


def test_command_priority_ordering() -> None:
    planner = RemediationPlanner()
    plan = planner.generate_plan(
        {
            "interfaces": {"changed": {}},
            "vlans": {"changed": {}},
            "acls": {"changed": {}},
            "routes": {"changed": {}},
        },
        _baseline_config(),
    )
    priorities = [c["priority"] for c in plan["commands"]]
    assert priorities == sorted(priorities)
    assert priorities[0] < priorities[-1]


def test_empty_drift_generates_empty_plan() -> None:
    planner = RemediationPlanner()
    plan = planner.generate_plan({}, _baseline_config())
    assert plan["commands"] == []
    assert plan["rollback_commands"] == []
    assert plan["total_commands"] == 0

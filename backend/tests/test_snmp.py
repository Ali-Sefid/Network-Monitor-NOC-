"""Tests for SNMP polling using the mock device (no hardware/network needed)."""
import pytest

from app import snmp


def _target(transport="mock"):
    return {"name": "core-sw1", "type": "snmp", "address": "mock-test-sw", "transport": transport}


def test_mock_poll_returns_normalized_metrics():
    client = snmp.MockSNMPClient("mock-test-sw", "core-sw1")
    data = client.poll()
    assert data["sys_name"] == "core-sw1"
    assert data["uptime_seconds"] > 0
    assert 0 <= data["cpu_percent"] <= 100
    assert len(data["interfaces"]) == 3
    assert data["interfaces"][0]["name"] == "GigabitEthernet0/1"


def test_counters_increment_between_polls():
    client = snmp.MockSNMPClient("mock-test-sw", "core-sw1")
    first = client.poll()["interfaces"][0]["in_octets"]
    client._last_poll -= 5  # simulate 5 seconds passing
    second = client.poll()["interfaces"][0]["in_octets"]
    assert second > first


def test_down_interface_does_not_count():
    client = snmp.MockSNMPClient("mock-test-sw", "core-sw1")
    client.poll()
    down = next(i for i in client.poll()["interfaces"] if i["oper_status"] == "down")
    assert down["in_octets"] == 0


def test_poll_snmp_builds_sample_with_extra():
    sample = snmp.poll_snmp(_target())
    assert sample["up"] is True
    assert sample["cpu"] is not None
    assert sample["extra"]["sys_name"] == "core-sw1"
    assert "interfaces" in sample["extra"]


def test_poll_snmp_reports_why_it_failed(monkeypatch):
    def boom(target):
        raise RuntimeError("device unreachable")
    monkeypatch.setattr(snmp, "get_client", boom)
    sample = snmp.poll_snmp(_target())
    assert sample["up"] is False
    assert sample["extra"]["error_kind"] == "client"
    assert "device unreachable" in sample["extra"]["error"]
    assert sample["extra"]["hint"]


def test_poll_snmp_carries_a_typed_snmp_error(monkeypatch):
    def boom(target):
        raise snmp.SNMPError("no-response", "No SNMP response from the agent.", "Check the community.")
    monkeypatch.setattr(snmp, "get_client", boom)
    extra = snmp.poll_snmp(_target())["extra"]
    assert extra == {"error": "No SNMP response from the agent.",
                     "error_kind": "no-response", "hint": "Check the community."}


def test_factory_selects_mock():
    assert isinstance(snmp.get_client(_target("mock")), snmp.MockSNMPClient)


def test_factory_rejects_unknown_transport():
    with pytest.raises(ValueError):
        snmp.get_client(_target("carrier-pigeon"))
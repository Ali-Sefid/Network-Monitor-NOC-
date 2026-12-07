"""Read-only iLO SNMP (HPE MIB) tests: parsing is pure, the network is always fake."""
import asyncio
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import api
from app import database as db
from app import ilo_snmp
from app.config import settings
from app.ilo import ILOError
from app.main import app
from app.targets import validate_target


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "ilo_snmp.db"))
    db.init_db()
    api._deleted_targets.clear()
    api._deleted_history.clear()
    yield
    api._deleted_targets.clear()
    api._deleted_history.clear()


def _reads():
    return {
        "mib_condition": 3,  # degraded
        "cpu_condition": 2,
        "thermal_condition": 2,
        "mem_kb": 192 * 1048576,
        "mem_mb": 0,
        "power_meter": 120,
        "host_name": "VMware ESXi",
        "host_version": "7.0.3",
        "host_mem_size": 0,
        "host_mem_free": 0,
        "cpu": {
            f"{ilo_snmp.OID_CPU_TABLE}.3.1": "Intel Xeon Gold",
            f"{ilo_snmp.OID_CPU_TABLE}.15.1": 8,
            f"{ilo_snmp.OID_CPU_TABLE}.21.1": 2400,
            f"{ilo_snmp.OID_CPU_TABLE}.6.1": 2,
            f"{ilo_snmp.OID_CPU_TABLE}.24.1": 2,
            f"{ilo_snmp.OID_CPU_TABLE}.25.1": 2,
        },
        "temp": {
            f"{ilo_snmp.OID_TEMP_TABLE}.3.1": 11,  # ambient
            f"{ilo_snmp.OID_TEMP_TABLE}.4.1": 22,
            f"{ilo_snmp.OID_TEMP_TABLE}.6.1": 2,
            f"{ilo_snmp.OID_TEMP_TABLE}.8.1": "Inlet",
        },
        "fan": {
            f"{ilo_snmp.OID_FAN_TABLE}.4.1": 3,  # present
            f"{ilo_snmp.OID_FAN_TABLE}.9.1": 2,
            f"{ilo_snmp.OID_FAN_TABLE}.11.1": "Fan 1",
            f"{ilo_snmp.OID_FAN_TABLE}.12.1": 3000,
        },
        "psu": {
            f"{ilo_snmp.OID_PSU_TABLE}.3.1": 3,  # present
            f"{ilo_snmp.OID_PSU_TABLE}.4.1": 2,
            f"{ilo_snmp.OID_PSU_TABLE}.7.1": 120,
            f"{ilo_snmp.OID_PSU_TABLE}.8.1": 800,
        },
        "host_cpu": {},
    }


def test_parse_builds_hardware_facts_without_faking_utilization():
    out = ilo_snmp._parse(_reads(), "ILOMXQ.banino.local",
                          "Integrated Lights-Out 4 2.79", 1234.0)
    x = out["extra"]
    assert x["mode"] == "snmp" and x["kind"] == "ilo"
    assert x["ilo_model"] == "iLO 4" and x["ilo_firmware"] == "2.79"
    assert x["hostname"] == "ILOMXQ.banino.local"
    assert x["cpu_count"] == 1 and x["cpu_model"] == "Intel Xeon Gold"
    assert x["cpu_core_count"] == 8 and x["cpu_thread_count"] == 16
    assert x["cpu_max_speed_mhz"] == 2400
    assert x["memory_total_gib"] == 192.0
    assert x["max_temperature_c"] == 22 and x["inlet_temperature_c"] == 22
    assert x["fan_count"] == 1 and x["healthy_fan_count"] == 1
    assert x["power_capacity_watts"] == 800 and x["power_watts"] == 120
    assert x["host_os"] == "VMware ESXi" and x["host_os_version"] == "7.0.3"
    assert x["health"] == "warning" and x["health_rollup"] == "warning"
    # The host MIB fed no utilization, so the sample must leave these as None.
    assert out["cpu"] is None and out["mem"] is None
    assert any("utilization" in w for w in x["warnings"])


def test_parse_empty_agent_reports_warnings_not_numbers():
    out = ilo_snmp._parse({}, "", "", 0.0)
    assert out["cpu"] is None and out["mem"] is None
    x = out["extra"]
    assert "cpu_count" not in x and "memory_total_gib" not in x
    assert x["warnings"]


def test_parse_best_effort_utilization_when_host_mib_answers():
    reads = _reads()
    reads["host_cpu"] = {f"{ilo_snmp.OID_HOST_CPU_UTIL}.2.1": 40,
                         f"{ilo_snmp.OID_HOST_CPU_UTIL}.2.2": 60}
    reads["host_mem_size"] = 1000
    reads["host_mem_free"] = 250
    out = ilo_snmp._parse(reads, "n", "", 0.0)
    assert out["cpu"] == 50.0 and out["mem"] == 75.0


@pytest.mark.parametrize(("meter", "second_supply", "watts", "source"), [
    (0, 50, 142, "power_supplies"),
    (165, 50, 165, None),
    (0, 0, 92, "power_supplies"),
    (0, -1, None, None),
])
def test_power_uses_complete_supply_readings_when_meter_zero_disagrees(meter, second_supply, watts, source):
    reads = _reads()
    reads["power_meter"] = meter
    prefix = ilo_snmp.OID_PSU_TABLE
    reads["psu"] = {
        f"{prefix}.3.1": 3, f"{prefix}.7.1": 92,
        f"{prefix}.3.2": 3, f"{prefix}.7.2": second_supply,
    }
    extra = ilo_snmp._parse(reads, "iLO", "", 0)["extra"]
    assert extra.get("power_watts") == watts
    assert extra.get("power_source") == source


@pytest.mark.parametrize("identity_replies", [True, False])
def test_deadline_preserves_completed_hw_readings_and_requires_identity(monkeypatch, identity_replies):
    from pysnmp.hlapi.v3arch import asyncio as hlapi

    async def transport(*args, **kwargs):
        return object()

    async def get(*args):
        if not identity_replies:
            await asyncio.Event().wait()
        oid = args[-1]
        value = "mock-ilo" if oid in {ilo_snmp.OID_SYS_NAME, ilo_snmp.OID_SYS_DESCR} else 0
        return None, None, 0, [(oid, value)]

    async def walk(*args, **kwargs):
        oid = args[-1]
        if oid == ilo_snmp.OID_FAN_TABLE:
            await asyncio.Event().wait()
        table = {
            ilo_snmp.OID_TEMP_TABLE: [(f"{oid}.4.1", 59)],
            ilo_snmp.OID_PSU_TABLE: [(f"{oid}.3.1", 3), (f"{oid}.7.1", 142)],
        }
        yield None, None, 0, table.get(oid, [])

    monkeypatch.setattr(ilo_snmp, "asyncio", SimpleNamespace(timeout=lambda _: asyncio.timeout(0.02)))
    monkeypatch.setattr(hlapi, "SnmpEngine", lambda: SimpleNamespace(close_dispatcher=lambda: None))
    monkeypatch.setattr(hlapi, "UdpTransportTarget", SimpleNamespace(create=transport))
    monkeypatch.setattr(hlapi, "ObjectIdentity", lambda oid: oid)
    monkeypatch.setattr(hlapi, "ObjectType", lambda identity: identity)
    monkeypatch.setattr(hlapi, "get_cmd", get)
    monkeypatch.setattr(hlapi, "walk_cmd", walk)
    sample = asyncio.run(ilo_snmp.collect({"address": "127.0.0.1", "community": "mock"}))
    assert sample["up"] is identity_replies
    extra = sample["extra"]
    if identity_replies:
        assert extra["partial"] and extra["max_temperature_c"] == 59 and extra["power_watts"] == 142
    else:
        assert extra["error_kind"] == "timeout"


def test_collect_wraps_ilo_error(monkeypatch):
    async def boom(target):
        raise ILOError("no-response", "No SNMP response from 10.0.0.8:161.", "hint")

    monkeypatch.setattr(ilo_snmp, "_read", boom)
    out = asyncio.run(ilo_snmp.collect({"address": "10.0.0.8", "transport": "snmp"}))
    assert out["up"] is False and out["cpu"] is None
    assert out["extra"]["error_kind"] == "no-response"
    assert out["extra"]["mode"] == "snmp"


def test_snmp_ilo_target_defaults_and_port_validation():
    t = validate_target({"name": "iLO", "type": "ilo", "address": "10.0.0.8",
                         "transport": "snmp", "community": "public"})
    assert t["transport"] == "snmp" and t["port"] == 161 and t["protocol"] == "v2c"
    assert t["community"] == "public"
    with pytest.raises(ValueError):
        validate_target({"name": "iLO", "type": "ilo", "address": "10.0.0.8",
                         "transport": "snmp", "port": 0})


def test_probe_endpoint_mock_and_gates():
    with TestClient(app) as client:
        ok = client.post("/api/discovery/ilo",
                         json={"device": "10.0.0.8", "approach": "snmp", "mock": True})
        assert ok.status_code == 200
        body = ok.json()
        assert body["up"] is True and body["mock"] is True and body["approach"] == "snmp"

        public = client.post("/api/discovery/ilo",
                             json={"device": "8.8.8.8", "approach": "snmp", "mock": True})
        assert public.status_code == 422

        rng = client.post("/api/discovery/ilo",
                          json={"device": "10.0.0.1-10.0.0.5", "approach": "snmp", "mock": True})
        assert rng.status_code == 422

        bad = client.post("/api/discovery/ilo",
                          json={"device": "10.0.0.8", "approach": "soap", "mock": True})
        assert bad.status_code == 422

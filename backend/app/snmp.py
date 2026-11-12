"""SNMP polling — ask network devices for their health over SNMP.

Learning notes
--------------
SNMP lets a manager query an agent (switch/router/server) for values identified by
OIDs (Object Identifiers). The common ones used here come from two standard MIBs:

  MIB-II (1.3.6.1.2.1.*)
    sysDescr   1.3.6.1.2.1.1.1.0   text description of the device
    sysUpTime  1.3.6.1.2.1.1.3.0   time since boot, in timeticks (1/100 second)
    sysName    1.3.6.1.2.1.1.5.0   device hostname
    ifTable    1.3.6.1.2.1.2.2     one row per network interface:
        ifDescr       .2.2.1.2     interface name (e.g. GigabitEthernet0/1)
        ifOperStatus  .2.2.1.8     1=up, 2=down
        ifInOctets    .2.2.1.10    total bytes received (a counter)
        ifOutOctets   .2.2.1.16    total bytes sent (a counter)

  HOST-RESOURCES-MIB (1.3.6.1.2.1.25.*)
    hrProcessorLoad  .25.3.3.1.2   per-core CPU load (%)

Interface octets are *counters*: to get bandwidth you sample twice and compute
(delta bytes / delta seconds). We store the counters now; the rate graph is a later feature.

Two clients implement the same `poll()` interface:
  * MockSNMPClient  — a simulated device, no hardware/network needed (default for learning)
  * PysnmpClient    — real SNMP over UDP via the optional `pysnmp` library
"""
import asyncio
import random
import time

from .config import settings

# --- OID reference (see module docstring) ---
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
OID_IF_IN_OCTETS = "1.3.6.1.2.1.2.2.1.10"
OID_IF_OUT_OCTETS = "1.3.6.1.2.1.2.2.1.16"
OID_HR_CPU_LOAD = "1.3.6.1.2.1.25.3.3.1.2"


class SNMPClient:
    """Interface: poll() returns a normalized metrics dict (see MockSNMPClient)."""
    def poll(self) -> dict:
        raise NotImplementedError


class MockSNMPClient(SNMPClient):
    """A simulated switch whose counters increase on every poll, like a real device."""

    def __init__(self, address: str, name: str):
        self.address = address
        self.name = name
        self._started = time.time()
        self._last_poll = self._started
        self._interfaces = [
            {"index": 1, "name": "GigabitEthernet0/1", "oper_status": "up",
             "in_octets": 1_000_000, "out_octets": 500_000},
            {"index": 2, "name": "GigabitEthernet0/2", "oper_status": "up",
             "in_octets": 8_000_000, "out_octets": 2_000_000},
            {"index": 3, "name": "GigabitEthernet0/3", "oper_status": "down",
             "in_octets": 0, "out_octets": 0},
        ]

    def poll(self) -> dict:
        now = time.time()
        elapsed = max(now - self._last_poll, 0.001)
        self._last_poll = now
        # Advance counters roughly like a live link (bytes/sec * elapsed).
        for iface in self._interfaces:
            if iface["oper_status"] == "up":
                iface["in_octets"] += int(random.uniform(50_000, 500_000) * elapsed)
                iface["out_octets"] += int(random.uniform(20_000, 200_000) * elapsed)
        return {
            "sys_name": self.name,
            "sys_descr": "Simulated Cisco IOS switch (mock SNMP agent)",
            "uptime_seconds": now - self._started + 3600,  # pretend it booted an hour ago
            "cpu_percent": round(random.uniform(5, 45), 1),
            "mem_percent": round(random.uniform(30, 70), 1),
            "interfaces": [dict(i) for i in self._interfaces],
        }


# One persistent mock instance per address so counters keep increasing across polls.
_mock_devices: dict[str, MockSNMPClient] = {}


def _get_mock(address: str, name: str) -> MockSNMPClient:
    if address not in _mock_devices:
        _mock_devices[address] = MockSNMPClient(address, name)
    return _mock_devices[address]


class PysnmpClient(SNMPClient):
    """Real SNMP over UDP. Requires: pip install pysnmp  (validated against pysnmp >= 6).

    NOTE: this path talks to real hardware, so validate it against your own device.
    The mock client is the fully-tested learning path.
    """

    def __init__(self, target: dict):
        self.address = target["address"]
        self.name = target["name"]
        self.community = target.get("community") or settings.snmp_community
        self.port = int(target.get("port", settings.snmp_port))

    def poll(self) -> dict:
        return asyncio.run(self._poll_async())

    async def _poll_async(self) -> dict:
        from pysnmp.hlapi.v3arch.asyncio import (
            CommunityData, ContextData, ObjectIdentity, ObjectType, SnmpEngine,
            UdpTransportTarget, get_cmd, walk_cmd,
        )

        engine = SnmpEngine()
        transport = await UdpTransportTarget.create((self.address, self.port))
        auth = CommunityData(self.community, mpModel=1)  # SNMPv2c
        context = ContextData()

        async def get(oid: str):
            error_indication, error_status, _, var_binds = await get_cmd(
                engine, auth, transport, context, ObjectType(ObjectIdentity(oid)),
            )
            if error_indication or error_status:
                raise RuntimeError(f"SNMP error for {oid}: {error_indication or error_status}")
            return var_binds[0][1]

        async def walk(oid: str) -> dict[str, object]:
            result: dict[str, object] = {}
            async for error_indication, error_status, _, var_binds in walk_cmd(
                engine, auth, transport, context, ObjectType(ObjectIdentity(oid)),
            ):
                if error_indication or error_status:
                    break
                for var in var_binds:
                    result[str(var[0])] = var[1]
            return result

        sys_name = str(await get(OID_SYS_NAME))
        sys_descr = str(await get(OID_SYS_DESCR))
        uptime_ticks = int(await get(OID_SYS_UPTIME))
        descr = await walk(OID_IF_DESCR)
        status = await walk(OID_IF_OPER_STATUS)
        in_oct = await walk(OID_IF_IN_OCTETS)
        out_oct = await walk(OID_IF_OUT_OCTETS)
        cpu = await walk(OID_HR_CPU_LOAD)

        interfaces = []
        for oid, if_name in descr.items():
            idx = oid.rsplit(".", 1)[-1]
            interfaces.append({
                "index": int(idx),
                "name": str(if_name),
                "oper_status": "up" if int(status.get(f"{OID_IF_OPER_STATUS}.{idx}", 2)) == 1 else "down",
                "in_octets": int(in_oct.get(f"{OID_IF_IN_OCTETS}.{idx}", 0)),
                "out_octets": int(out_oct.get(f"{OID_IF_OUT_OCTETS}.{idx}", 0)),
            })
        cpu_values = [int(v) for v in cpu.values()]
        engine.close_dispatcher()
        return {
            "sys_name": sys_name,
            "sys_descr": sys_descr,
            "uptime_seconds": uptime_ticks / 100.0,
            "cpu_percent": round(sum(cpu_values) / len(cpu_values), 1) if cpu_values else None,
            "mem_percent": None,
            "interfaces": interfaces,
        }


def get_client(target: dict) -> SNMPClient:
    kind = target.get("transport", "pysnmp")
    if kind == "mock":
        return _get_mock(target["address"], target["name"])
    if kind == "pysnmp":
        return PysnmpClient(target)
    raise ValueError(f"Unknown SNMP transport '{kind}'. Use 'mock' or 'pysnmp'.")


def poll_snmp(target: dict) -> dict:
    """Poll a target and return normalized sample fields (up/cpu/mem/extra)."""
    try:
        data = get_client(target).poll()
    except Exception:
        return {"up": False, "cpu": None, "mem": None, "extra": None}
    extra = {
        "sys_name": data.get("sys_name"),
        "sys_descr": data.get("sys_descr"),
        "uptime_seconds": data.get("uptime_seconds"),
        "interfaces": data.get("interfaces", []),
    }
    return {"up": True, "cpu": data.get("cpu_percent"), "mem": data.get("mem_percent"), "extra": extra}
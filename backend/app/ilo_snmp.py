"""Read-only HPE iLO monitoring over SNMP (CPQSTDEQ / CPQHLTH / CPQHOST MIBs).

An iLO is a management controller, not a host OS: it does not implement
HOST-RESOURCES-MIB, so `hrProcessorLoad` and `hrStorageTable` are always empty
there. The hardware facts live in the HPE enterprise MIBs under 1.3.6.1.4.1.232.

GET / GETNEXT only — this module never issues SET. Walks are bounded per table and
the whole read shares one deadline: an iLO 4 agent can wedge under broad subtree
walks, so only the specific tables below are ever requested.

Utilization is best-effort. The host-MIB CPU/memory objects are fed by in-OS
Insight/AMS agents; when the iLO does not forward them they read -1/empty and the
sample leaves `cpu`/`mem` as None rather than inventing a number.
"""
import asyncio
import re
import time

from .ilo import ILOError, clean_timeout, normalize_host
from .snmp import (
    OID_SYS_DESCR,
    OID_SYS_NAME,
    OID_SYS_UPTIME,
    POLL_RETRIES,
    POLL_TIMEOUT,
    SNMPError,
    _auth_data,
    _classify,
    _int,
    _missing,
)

BASE = "1.3.6.1.4.1.232"

OID_MIB_CONDITION = f"{BASE}.6.1.3.0"
OID_CPU_TABLE = f"{BASE}.1.2.2.1.1"
OID_CPU_CONDITION = f"{BASE}.1.2.2.4.0"
OID_MEM_TOTAL_KB = f"{BASE}.1.2.3.2.0"
OID_MEM_TOTAL_MB = f"{BASE}.1.2.3.3.0"
OID_THERMAL_CONDITION = f"{BASE}.6.2.6.1.0"
OID_TEMP_TABLE = f"{BASE}.6.2.6.8.1"
OID_FAN_TABLE = f"{BASE}.6.2.6.7.1"
OID_PSU_TABLE = f"{BASE}.6.2.9.3.1"
OID_POWER_METER = f"{BASE}.6.2.15.3.0"
OID_HOST_NAME = f"{BASE}.11.2.2.1.0"
OID_HOST_VERSION = f"{BASE}.11.2.2.2.0"
OID_HOST_CPU_UTIL = f"{BASE}.11.2.3.1.1"
OID_HOST_MEM_SIZE = f"{BASE}.11.2.13.1.0"
OID_HOST_MEM_FREE = f"{BASE}.11.2.13.2.0"

# A single table may never flood the agent or the sample.
MAX_TABLE_ROWS = 128

_CONDITION = {1: "", 2: "ok", 3: "warning", 4: "critical"}
_CPU_STATUS = {1: "unknown", 2: "ok", 3: "degraded", 4: "failed", 5: "disabled"}
_LOCALE = {
    3: "system", 4: "systemBoard", 5: "ioBoard", 6: "cpu", 7: "memory",
    8: "storage", 10: "powerSupply", 11: "ambient", 12: "chassis",
    14: "managementBoard", 18: "virtual",
}
_ABSENT = -99  # cpqHeTemperatureCelsius sentinel for "no reading"


def _condition(value) -> str:
    return _CONDITION.get(_int(value) or 0, "")


def _worst(values) -> str:
    rank = {"": 0, "ok": 1, "warning": 2, "critical": 3}
    return max((_condition(v) for v in values), key=lambda v: rank[v], default="")


def _table(prefix: str, values: dict) -> dict[str, dict[int, object]]:
    """Group a walked table by row index: {index: {column: value}}."""
    rows: dict[str, dict[int, object]] = {}
    head = prefix + "."
    for oid, value in values.items():
        if not oid.startswith(head):
            continue
        rest = oid[len(head):].split(".")
        if len(rest) < 2 or not rest[0].isdigit():
            continue
        rows.setdefault(".".join(rest[1:]), {})[int(rest[0])] = value
    return rows


def _num(value, absent=(_ABSENT, -1)):
    number = _int(value)
    if number is None or number in absent:
        return None
    return number


def _ilo_identity(sys_descr: str) -> tuple[str, str]:
    match = re.search(r"Lights-Out\s+(\d+)\s+([0-9.]+)", sys_descr or "")
    if not match:
        return "", ""
    return f"iLO {match.group(1)}", match.group(2)


def _parse(reads: dict, sys_name: str, sys_descr: str, uptime_seconds: float) -> dict:
    warnings: list[str] = []
    extra: dict = {"kind": "ilo", "mode": "snmp", "hostname": sys_name}

    ilo_model, ilo_firmware = _ilo_identity(sys_descr)
    if ilo_model:
        extra["ilo_model"] = ilo_model
    if ilo_firmware:
        extra["ilo_firmware"] = ilo_firmware
    extra["sys_descr"] = sys_descr
    extra["uptime_seconds"] = uptime_seconds

    health = _condition(reads.get("mib_condition"))
    if health:
        extra["health"] = health
    else:
        warnings.append("health: the agent did not report cpqHeMibCondition")

    # --- CPU inventory (cpqSeCpuTable) ---
    cpus = _table(OID_CPU_TABLE, reads.get("cpu") or {})
    if cpus:
        names = [str(r.get(3) or "").strip() for r in cpus.values()]
        names = [n for n in names if n]
        cores = sum(_num(r.get(15), absent=(-1,)) or 0 for r in cpus.values())
        threads_per_core = max((_num(r.get(25), absent=(-1,)) or 0) for r in cpus.values())
        multi = any(_int(r.get(24)) == 2 for r in cpus.values())
        speeds = [_num(r.get(21), absent=(0, -1)) or _num(r.get(4), absent=(0, -1))
                  for r in cpus.values()]
        speeds = [s for s in speeds if s]
        extra["cpu_count"] = len(cpus)
        if names:
            extra["cpu_model"] = names[0]
        if cores:
            extra["cpu_core_count"] = cores
            extra["cpu_thread_count"] = cores * threads_per_core if multi and threads_per_core else cores
        if speeds:
            extra["cpu_max_speed_mhz"] = max(speeds)
        statuses = [_CPU_STATUS.get(_int(r.get(6)) or 0, "unknown") for r in cpus.values()]
        extra["cpu_status"] = statuses
    else:
        warnings.append("cpu: cpqSeCpuTable is empty on this agent")

    # --- Memory capacity (cpqSeTotalMem) ---
    total_kb = _num(reads.get("mem_kb"), absent=(0, -1))
    total_mb = _num(reads.get("mem_mb"), absent=(0, -1))
    if total_kb:
        extra["memory_total_gib"] = round(total_kb / 1048576.0, 1)
    elif total_mb:
        extra["memory_total_gib"] = round(total_mb / 1024.0, 1)
    else:
        warnings.append("memory: cpqSeTotalMem is empty on this agent")

    # --- Temperatures (cpqHeTemperatureTable) ---
    temps = []
    for row in _table(OID_TEMP_TABLE, reads.get("temp") or {}).values():
        celsius = _num(row.get(4))
        if celsius is None:
            continue
        temps.append({
            "locale": _LOCALE.get(_int(row.get(3)) or 0, "other"),
            "location": str(row.get(8) or "").strip(),
            "celsius": celsius,
            "condition": _condition(row.get(6)),
        })
    if temps:
        extra["temperatures"] = temps
        extra["max_temperature_c"] = max(t["celsius"] for t in temps)
        ambient = [t["celsius"] for t in temps if t["locale"] == "ambient"]
        if ambient:
            extra["inlet_temperature_c"] = min(ambient)
    else:
        warnings.append("thermal: cpqHeTemperatureTable is empty on this agent")

    # --- Fans (cpqHeFltTolFanTable) ---
    fans = []
    for row in _table(OID_FAN_TABLE, reads.get("fan") or {}).values():
        if _int(row.get(4)) != 3:  # present
            continue
        fans.append({
            "location": str(row.get(11) or "").strip(),
            "condition": _condition(row.get(9)),
            "rpm": _num(row.get(12), absent=(0, -1)),
        })
    if fans:
        extra["fan_count"] = len(fans)
        extra["healthy_fan_count"] = sum(1 for f in fans if f["condition"] == "ok")
        extra["fans"] = fans
    else:
        warnings.append("fans: cpqHeFltTolFanTable is empty on this agent")

    # --- Power supplies + whole-server draw ---
    psus = []
    for row in _table(OID_PSU_TABLE, reads.get("psu") or {}).values():
        if _int(row.get(3)) != 3:  # present
            continue
        psus.append({
            "condition": _condition(row.get(4)),
            "capacity_watts": _num(row.get(8), absent=(0, -1)),
            "used_watts": _num(row.get(7), absent=(-1,)),
        })
    if psus:
        extra["power_supplies"] = psus
        capacities = [p["capacity_watts"] for p in psus if p["capacity_watts"]]
        if capacities:
            extra["power_capacity_watts"] = sum(capacities)
    meter = _num(reads.get("power_meter"), absent=(-1,))
    used = [supply["used_watts"] for supply in psus]
    has_draw = any(watts is not None and watts > 0 for watts in used)
    if meter == 0 and has_draw:
        meter = None  # The zero aggregate disagrees with measured supply output.
    if meter is not None and meter >= 0:
        extra["power_watts"] = meter
    elif used and all(watts is not None and watts >= 0 for watts in used):
        extra["power_watts"] = sum(used)
        extra["power_source"] = "power_supplies"
    if "power_watts" not in extra:
        warnings.append("power: neither cpqHePowerMeter nor supply readings are available")

    # --- Host OS + best-effort utilization (CPQHOST-MIB, fed by in-OS agents) ---
    host_name = str(reads.get("host_name") or "").strip()
    host_version = str(reads.get("host_version") or "").strip()
    if host_name:
        extra["host_os"] = host_name
    if host_version:
        extra["host_os_version"] = host_version
    util = [_num(r.get(2), absent=(-1,)) for r in _table(OID_HOST_CPU_UTIL, reads.get("host_cpu") or {}).values()]
    util = [u for u in util if u is not None]
    cpu_percent = round(sum(util) / len(util), 1) if util else None
    size = _num(reads.get("host_mem_size"), absent=(0, -1))
    free = _num(reads.get("host_mem_free"), absent=(0, -1))
    mem_percent = round((size - free) * 100.0 / size, 1) if size and free is not None and free <= size else None
    if cpu_percent is None:
        warnings.append("cpu utilization: the host MIB exposes no reading (in-OS agents absent); "
                        "use the vSphere panel for ESXi CPU load")
    if mem_percent is None:
        warnings.append("memory utilization: the host MIB exposes no reading (in-OS agents absent)")

    rollup = _worst([
        reads.get("mib_condition"), reads.get("cpu_condition"), reads.get("thermal_condition"),
        *[r.get(6) for r in _table(OID_TEMP_TABLE, reads.get("temp") or {}).values()],
        *[r.get(9) for r in _table(OID_FAN_TABLE, reads.get("fan") or {}).values()],
        *[r.get(4) for r in _table(OID_PSU_TABLE, reads.get("psu") or {}).values()],
    ])
    if rollup:
        extra["health_rollup"] = rollup
    if warnings:
        extra["warnings"] = warnings
    return {"cpu": cpu_percent, "mem": mem_percent, "extra": extra}


async def _read(target: dict) -> dict:
    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData, ObjectIdentity, ObjectType, SnmpEngine, UdpTransportTarget,
        get_cmd, walk_cmd,
    )

    host, port = normalize_host(target.get("address"), target.get("port") or 161)
    timeout = clean_timeout(target.get("timeout", 5))
    engine = SnmpEngine()

    async def get(oid: str):
        error_indication, error_status, _, var_binds = await get_cmd(
            engine, auth, transport, context, ObjectType(ObjectIdentity(oid)))
        if error_indication or error_status:
            problem = _classify(error_indication, error_status, oid)
            if problem.kind == "no-such-oid":
                return None
            raise problem
        value = var_binds[0][1]
        missing = _missing(value, oid)
        if missing:
            return None
        return value

    async def walk(oid: str) -> dict:
        out: dict = {}
        async for error_indication, error_status, _, var_binds in walk_cmd(
            engine, auth, transport, context, ObjectType(ObjectIdentity(oid)),
            lexicographicMode=False,
        ):
            if error_indication or error_status:
                problem = _classify(error_indication, error_status, oid)
                if problem.kind == "no-such-oid":
                    break
                raise problem
            for var in var_binds:
                out[str(var[0])] = var[1]
                if len(out) >= MAX_TABLE_ROWS:
                    return out
        return out

    reads: dict = {}
    sys_name, sys_descr, uptime = "", "", 0
    incomplete: list[str] = []
    try:
        async with asyncio.timeout(timeout):
            transport = await UdpTransportTarget.create(
                (host, port), timeout=min(POLL_TIMEOUT, timeout), retries=POLL_RETRIES)
            auth, context = _auth_data(target), ContextData()
            sys_name = str(await get(OID_SYS_NAME) or "")
            sys_descr = str(await get(OID_SYS_DESCR) or "")
            if not sys_name and not sys_descr:
                raise ILOError("no-response", f"No SNMP response from {host}:{port}.",
                               "Confirm the iLO SNMP agent is enabled and the community is read-only.")
            uptime = _int(await get(OID_SYS_UPTIME)) or 0
            # Read thermal and power data before the larger inventory tables.
            for key, oid, read in (
                ("mib_condition", OID_MIB_CONDITION, get),
                ("thermal_condition", OID_THERMAL_CONDITION, get),
                ("temp", OID_TEMP_TABLE, walk),
                ("power_meter", OID_POWER_METER, get), ("psu", OID_PSU_TABLE, walk),
                ("fan", OID_FAN_TABLE, walk), ("cpu_condition", OID_CPU_CONDITION, get),
                ("mem_kb", OID_MEM_TOTAL_KB, get), ("mem_mb", OID_MEM_TOTAL_MB, get),
                ("host_name", OID_HOST_NAME, get), ("host_version", OID_HOST_VERSION, get),
                ("host_mem_size", OID_HOST_MEM_SIZE, get), ("host_mem_free", OID_HOST_MEM_FREE, get),
                ("cpu", OID_CPU_TABLE, walk), ("host_cpu", OID_HOST_CPU_UTIL, walk),
            ):
                try:
                    reads[key] = await read(oid)
                except SNMPError as exc:
                    incomplete.append(exc.message)
    except TimeoutError as exc:
        if not (sys_name or sys_descr):
            raise ILOError("timeout", "iLO did not return its SNMP identity within the polling timeout.",
                           "Check the management endpoint, SNMP credentials and network path.") from exc
        incomplete.append("SNMP polling reached its time limit. Some hardware readings are unavailable for this sample.")
    except SNMPError as exc:
        if not (sys_name or sys_descr):
            raise
        incomplete.append(exc.message)
    finally:
        engine.close_dispatcher()
    parsed = _parse(reads, sys_name, sys_descr, uptime / 100.0)
    if incomplete:
        extra = parsed["extra"]
        extra["partial"] = True
        extra["warnings"] = [*incomplete, *extra.get("warnings", [])]
    return parsed


async def collect(target: dict) -> dict:
    out = {"up": False, "latency_ms": None, "status_code": None,
           "cpu": None, "mem": None, "extra": None}
    start = time.perf_counter()
    base_extra = {"kind": "ilo", "mode": "snmp"}
    try:
        parsed = await _read(target)
        out.update(up=True, cpu=parsed["cpu"], mem=parsed["mem"], extra=parsed["extra"])
    except (ILOError, SNMPError) as exc:
        out["extra"] = {**base_extra, **exc.as_dict()}
    except Exception as exc:  # pysnmp/transport failures must not kill the collector
        out["extra"] = {**base_extra, **ILOError(
            "snmp", f"iLO SNMP read failed — {exc}.",
            "Check the management address, SNMP community and network path.").as_dict()}
    if out["up"]:
        out["latency_ms"] = round((time.perf_counter() - start) * 1000, 1)
    return out


def poll_target(target: dict) -> dict:
    return asyncio.run(collect(target))

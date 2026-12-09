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
        ifInOctets    .2.2.1.10    total bytes received (a 32-bit counter)
        ifOutOctets   .2.2.1.16    total bytes sent (a 32-bit counter)

  ifXTable (1.3.6.1.2.1.31.1.1.*) — the high-capacity counters of the same rows
    ifHCInOctets   .31.1.1.1.6    bytes received in a 64-bit counter
    ifHCOutOctets  .31.1.1.1.10   bytes sent in a 64-bit counter
                  Read when the agent has them, because a 32-bit counter rolls over
                  every 4.29 GB — about 34 seconds of a gigabit link, so one normal
                  polling interval can hide several rollovers and report a fraction
                  of the real bandwidth.

  HOST-RESOURCES-MIB (1.3.6.1.2.1.25.*)
    hrProcessorLoad  .25.3.3.1.2   per-core CPU load (%)
    hrStorageTable   .25.2.3.1     RAM/disk rows; the RAM row gives memory usage

Interface octets are *counters*: to get bandwidth you sample twice and compute
(delta bytes / delta seconds).

CPU and memory come from those standard HOST-RESOURCES OIDs unless the operator
explicitly turns on custom monitoring OIDs for the target — the ones they found
with the read-only OID explorer. Off (the default) always means the standard MIB.

Three protocol versions, one client:
  v1   community string, 32-bit counters only, no Counter64
  v2c  community string, 64-bit counters, richer error codes (the usual choice)
  v3   USM user with optional authentication (MD5/SHA/SHA-2) and privacy
       (DES/AES). Credentials never leave the server.

Two clients implement the same `poll()` interface:
  * MockSNMPClient  — a simulated device, no hardware/network needed (default for learning)
  * PysnmpClient    — real SNMP over UDP via the optional `pysnmp` library

Everything here is read-only: GET and GETNEXT only. This module never issues SET.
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
OID_IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
OID_IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
OID_IF_IN_OCTETS = "1.3.6.1.2.1.2.2.1.10"
OID_IF_OUT_OCTETS = "1.3.6.1.2.1.2.2.1.16"
OID_IF_HC_IN_OCTETS = "1.3.6.1.2.1.31.1.1.1.6"
OID_IF_HC_OUT_OCTETS = "1.3.6.1.2.1.31.1.1.1.10"
OID_HR_CPU_LOAD = "1.3.6.1.2.1.25.3.3.1.2"
OID_HR_STORAGE = "1.3.6.1.2.1.25.2.3.1"
OID_HR_STORAGE_RAM = "1.3.6.1.2.1.25.2.1.2"

SNMP_PROTOCOLS = ("v1", "v2c", "v3")
AUTH_PROTOCOLS = ("none", "md5", "sha", "sha224", "sha256", "sha384", "sha512")
PRIV_PROTOCOLS = ("none", "des", "aes128", "aes192", "aes256")

# How long a single poll may take before we call the agent unreachable.
POLL_TIMEOUT = 3
POLL_RETRIES = 1

# Explorer limits: a walk must never be able to flood a device or hang a request.
QUERY_MAX_ROWS = 500
QUERY_DEFAULT_ROWS = 200
QUERY_BUDGET_SECONDS = 12.0


class SNMPError(Exception):
    """A poll or query failed, with a reason an operator can act on."""

    def __init__(self, kind: str, message: str, hint: str = ""):
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.hint = hint

    def as_dict(self) -> dict:
        return {"error": self.message, "error_kind": self.kind, "hint": self.hint}


def _classify(error_indication, error_status, oid: str = "") -> SNMPError:
    """Turn pysnmp's error pair into a diagnosis, not just 'down'.

    The distinction that matters in the field: a timeout means nothing answered
    (agent off, wrong community, or a firewall drop), while an agent error means
    the device answered and refused — those need completely different fixes.
    """
    if error_indication:
        text = str(error_indication)
        low = text.lower()
        if "no snmp response" in low or "timed out" in low or "timeout" in low:
            return SNMPError(
                "no-response",
                f"No SNMP response from the agent{' for ' + oid if oid else ''}.",
                "The agent is off, the community/credentials are wrong, or UDP is blocked. "
                "A wrong community is silent — it does not produce an error reply.",
            )
        if "unknown security name" in low or "unsupported security level" in low:
            return SNMPError("auth", text, "Check the SNMPv3 username and its security level on the device.")
        if "digest" in low or "not authentic" in low or ("wrong" in low and "key" in low):
            return SNMPError("auth", text, "The SNMPv3 authentication key or protocol does not match the device.")
        if "decryption" in low or "decrypt" in low:
            return SNMPError("auth", text, "The SNMPv3 privacy key or protocol does not match the device.")
        if "engine" in low:
            return SNMPError("auth", text, "SNMPv3 engine discovery failed — confirm the agent supports v3.")
        if "unreachable" in low or "connection" in low or "resolve" in low or "address" in low:
            return SNMPError("network", text, "The address could not be reached — check the IP and routing.")
        return SNMPError("transport", text)
    if error_status:
        text = error_status.prettyPrint() if hasattr(error_status, "prettyPrint") else str(error_status)
        low = text.lower()
        if "nosuchname" in low or "nosuchobject" in low or "nosuchinstance" in low:
            return SNMPError(
                "no-such-oid",
                f"The agent has no value at {oid or 'that OID'}.",
                "The OID is not implemented, or the instance index does not exist. "
                "Walk the parent subtree to see what the agent actually exposes.",
            )
        if "authorization" in low or "noaccess" in low or "notwritable" in low:
            return SNMPError("authorization", f"The agent refused the request: {text}.",
                             "The community/user is not allowed to read this OID.")
        if "toobig" in low:
            return SNMPError("too-big", f"Response too large: {text}.", "Query a narrower subtree.")
        return SNMPError("agent", f"The agent returned an error: {text}.")
    return SNMPError("unknown", "The SNMP request failed for an unknown reason.")


def _auth_data(target: dict):
    """Build the pysnmp credentials for the target's protocol version."""
    from pysnmp.hlapi.v3arch.asyncio import CommunityData, UsmUserData
    from pysnmp.hlapi.v3arch.asyncio import (
        usmHMACMD5AuthProtocol, usmHMACSHAAuthProtocol, usmHMAC128SHA224AuthProtocol,
        usmHMAC192SHA256AuthProtocol, usmHMAC256SHA384AuthProtocol, usmHMAC384SHA512AuthProtocol,
        usmDESPrivProtocol, usmAesCfb128Protocol, usmAesCfb192Protocol, usmAesCfb256Protocol,
        usmNoAuthProtocol, usmNoPrivProtocol,
    )

    protocol = target.get("protocol") or "v2c"
    if protocol in ("v1", "v2c"):
        community = target.get("community") or settings.snmp_community
        return CommunityData(community, mpModel=0 if protocol == "v1" else 1)

    auth_map = {
        "none": usmNoAuthProtocol, "md5": usmHMACMD5AuthProtocol, "sha": usmHMACSHAAuthProtocol,
        "sha224": usmHMAC128SHA224AuthProtocol, "sha256": usmHMAC192SHA256AuthProtocol,
        "sha384": usmHMAC256SHA384AuthProtocol, "sha512": usmHMAC384SHA512AuthProtocol,
    }
    priv_map = {
        "none": usmNoPrivProtocol, "des": usmDESPrivProtocol, "aes128": usmAesCfb128Protocol,
        "aes192": usmAesCfb192Protocol, "aes256": usmAesCfb256Protocol,
    }
    auth_proto = target.get("v3_auth_protocol") or "none"
    priv_proto = target.get("v3_priv_protocol") or "none"
    return UsmUserData(
        target.get("v3_user") or "",
        authKey=target.get("v3_auth_key") or None,
        privKey=target.get("v3_priv_key") or None,
        authProtocol=auth_map.get(auth_proto, usmNoAuthProtocol),
        privProtocol=priv_map.get(priv_proto, usmNoPrivProtocol),
    )


def normalize_oid(raw: str) -> str:
    """Accept the forms operators actually paste: numeric, leading dot, or iso.

    net-snmp prints the leading `1` as `iso`, so `iso.3.6.1.2.1.1.1.0` and
    `1.3.6.1.2.1.1.1.0` are the same OID. Symbolic MIB names are rejected here
    because subtree containment needs a numeric prefix to compare against.
    """
    text = (raw or "").strip()
    if not text:
        raise ValueError("Enter an OID, e.g. 1.3.6.1.2.1.1.1.0")
    text = text.lstrip(".")
    if text.lower() == "iso":
        text = "1"
    elif text.lower().startswith("iso."):
        text = "1." + text[4:]
    if "::" in text or ".." in text or not text.replace(".", "").isdigit():
        raise ValueError(
            f"'{raw.strip()}' is not a numeric OID. Use the dotted numeric form, "
            "e.g. 1.3.6.1.2.1.1.1.0 (or iso.3.6.1.2.1.1.1.0)."
        )
    parts = text.split(".")
    if any(not p for p in parts):
        raise ValueError(
            f"'{raw.strip()}' is not a numeric OID — it has an empty sub-identifier."
        )
    if any(int(p) > 4294967295 for p in parts):
        raise ValueError("An OID sub-identifier cannot exceed 4294967295.")
    return ".".join(parts)


TYPE_LABELS = {
    "OctetString": "STRING", "DisplayString": "STRING", "Utf8String": "STRING",
    "Integer": "INTEGER", "Integer32": "INTEGER", "Integer64": "INTEGER",
    "Counter32": "Counter32", "Counter64": "Counter64",
    "Gauge32": "Gauge32", "Unsigned32": "Gauge32",
    "TimeTicks": "Timeticks", "ObjectIdentifier": "OID", "ObjectIdentity": "OID",
    "IpAddress": "IpAddress", "Opaque": "Opaque", "Null": "NULL", "Bits": "BITS",
}

# SNMPv2c reports these as varbind *values* with errorStatus=0, so a naive client
# prints them as if they were data.
MISSING_VALUES = {"NoSuchObject", "NoSuchInstance", "EndOfMibView"}


def _missing(value, oid: str) -> SNMPError | None:
    if type(value).__name__ not in MISSING_VALUES:
        return None
    return SNMPError(
        "no-such-oid",
        f"The agent has no value at {oid}.",
        "The OID is not implemented, or the instance index does not exist. "
        "Walk the parent subtree to see what the agent actually exposes.",
    )


def _render(value) -> tuple[str, str]:
    """Return (type label, value) the way net-snmp prints `OID = TYPE: value`."""
    label = TYPE_LABELS.get(type(value).__name__, type(value).__name__)
    if label == "STRING":
        raw = bytes(value)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        if text is not None and all(ch.isprintable() or ch in "\t\n\r" for ch in text):
            return label, text
        return "Hex-STRING", " ".join(f"{b:02X}" for b in raw)
    if label == "Timeticks":
        ticks = int(value)
        secs = ticks / 100.0
        d, rem = divmod(int(secs), 86400)
        h, rem = divmod(rem, 3600)
        m, s = divmod(rem, 60)
        return label, f"({ticks}) {d}d {h:02d}:{m:02d}:{s:02d}"
    if label == "OID":
        return label, str(value)
    if label == "IpAddress":
        # IpAddress is an OctetString of 4 raw bytes; prettyPrint gives the dotted quad.
        return label, value.prettyPrint()
    try:
        return label, str(int(value))
    except (TypeError, ValueError):
        return label, value.prettyPrint() if hasattr(value, "prettyPrint") else str(value)


def _int(value: object) -> int | None:
    """A varbind that is missing or not a number must not fail the whole poll."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _memory_percent(storage: dict[str, object]) -> float | None:
    """Usage of the hrStorageTable RAM row. Size and used share the same allocation
    unit, so their ratio is a percentage without needing hrStorageAllocationUnits."""
    rows: dict[str, dict[str, object]] = {}
    prefix = f"{OID_HR_STORAGE}."
    for oid, value in storage.items():
        if not oid.startswith(prefix):
            continue
        col, _, idx = oid[len(prefix):].partition(".")
        rows.setdefault(idx, {})[col] = value
    ram = next((r for r in rows.values() if str(r.get("2", "")) == OID_HR_STORAGE_RAM), None)
    if ram is None:
        ram = next((r for r in rows.values() if "memory" in str(r.get("3", "")).lower()), None)
    if ram is None:
        return None
    try:
        size, used = int(ram["5"]), int(ram["6"])
    except (KeyError, TypeError, ValueError):
        return None
    return round(used / size * 100, 1) if size > 0 else None


def _percent(value: object) -> float | None:
    """A custom monitoring OID has to report a percentage; anything else is unusable."""
    try:
        n = float(value)
    except (TypeError, ValueError):
        return None
    return round(n, 1) if 0 <= n <= 100 else None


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
                iface["speed_bps"] = 1_000_000_000
                iface["in_octets"] += int(random.uniform(50_000, 500_000) * elapsed)
                iface["out_octets"] += int(random.uniform(20_000, 200_000) * elapsed)
            # A v2c agent reports the same traffic in the 64-bit ifXTable counters too.
            iface["in_octets_64"] = iface["in_octets"]
            iface["out_octets_64"] = iface["out_octets"]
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
    """Real SNMP over UDP, v1/v2c/v3. Requires: pip install pysnmp (>= 6)."""

    def __init__(self, target: dict):
        self.target = target
        self.address = target["address"]
        self.name = target["name"]
        self.protocol = target.get("protocol") or "v2c"
        self.port = int(target.get("port", settings.snmp_port))
        # Explorer OIDs only drive monitoring when the operator turned them on.
        self.custom_oids = bool(target.get("custom_oids"))
        self.cpu_oid = str(target.get("cpu_oid") or "").strip()
        self.mem_oid = str(target.get("mem_oid") or "").strip()

    def poll(self) -> dict:
        return asyncio.run(self._poll_async())

    async def _session(self, timeout: int = POLL_TIMEOUT, retries: int = POLL_RETRIES):
        from pysnmp.hlapi.v3arch.asyncio import ContextData, SnmpEngine, UdpTransportTarget
        engine = SnmpEngine()
        transport = await UdpTransportTarget.create((self.address, self.port), timeout=timeout, retries=retries)
        return engine, _auth_data(self.target), transport, ContextData()

    async def _poll_async(self) -> dict:
        from pysnmp.hlapi.v3arch.asyncio import ObjectIdentity, ObjectType, get_cmd, walk_cmd

        engine, auth, transport, context = await self._session()

        async def get(oid: str):
            error_indication, error_status, _, var_binds = await get_cmd(
                engine, auth, transport, context, ObjectType(ObjectIdentity(oid)),
            )
            if error_indication or error_status:
                raise _classify(error_indication, error_status, oid)
            value = var_binds[0][1]
            missing = _missing(value, oid)
            if missing:
                raise missing
            return value

        async def walk(oid: str) -> dict[str, object]:
            result: dict[str, object] = {}
            async for error_indication, error_status, _, var_binds in walk_cmd(
                engine, auth, transport, context, ObjectType(ObjectIdentity(oid)),
                lexicographicMode=False,
            ):
                if error_indication or error_status:
                    # A missing optional subtree (e.g. HOST-RESOURCES on a router)
                    # is not a failed poll — the mandatory system OIDs already passed.
                    break
                for var in var_binds:
                    result[str(var[0])] = var[1]
            return result

        try:
            sys_name = str(await get(OID_SYS_NAME))
            sys_descr = str(await get(OID_SYS_DESCR))
            uptime_ticks = int(await get(OID_SYS_UPTIME))
            descr = await walk(OID_IF_DESCR)
            status = await walk(OID_IF_OPER_STATUS)
            speeds = await walk(OID_IF_SPEED)
            up_indexes = [oid.rsplit(".", 1)[-1] for oid, value in status.items() if _int(value) == 1]
            needs_high_speed = any(
                not 0 < (_int(speeds.get(f"{OID_IF_SPEED}.{idx}")) or 0) < 2**32 - 1
                for idx in up_indexes
            )
            high_speeds = await walk(OID_IF_HIGH_SPEED) if needs_high_speed else {}
            in_oct = await walk(OID_IF_IN_OCTETS)
            out_oct = await walk(OID_IF_OUT_OCTETS)
            # ifXTable is optional: an agent without it answers nothing and the 32-bit
            # counters above are used, exactly as before.
            hc_in = await walk(OID_IF_HC_IN_OCTETS)
            hc_out = await walk(OID_IF_HC_OUT_OCTETS)
            cpu_percent, mem_percent, oid_error = await self._health(get, walk)
        finally:
            engine.close_dispatcher()

        interfaces = []
        for oid, if_name in descr.items():
            idx = oid.rsplit(".", 1)[-1]
            row = {
                "index": int(idx),
                "oper_code": _int(status.get(f"{OID_IF_OPER_STATUS}.{idx}")),
                "name": str(if_name),
                "oper_status": "up" if _int(status.get(f"{OID_IF_OPER_STATUS}.{idx}")) == 1 else "down",
                "in_octets": _int(in_oct.get(f"{OID_IF_IN_OCTETS}.{idx}")),
                "out_octets": _int(out_oct.get(f"{OID_IF_OUT_OCTETS}.{idx}")),
            }
            speed = _int(speeds.get(f"{OID_IF_SPEED}.{idx}"))
            high_speed = _int(high_speeds.get(f"{OID_IF_HIGH_SPEED}.{idx}"))
            if row["oper_status"] == "up":
                if speed and 0 < speed < 2**32 - 1:
                    row["speed_bps"] = speed
                elif high_speed and high_speed > 0:
                    row["speed_bps"] = high_speed * 1_000_000
            in64 = _int(hc_in.get(f"{OID_IF_HC_IN_OCTETS}.{idx}"))
            out64 = _int(hc_out.get(f"{OID_IF_HC_OUT_OCTETS}.{idx}"))
            if in64 is not None:
                row["in_octets_64"] = in64
            if out64 is not None:
                row["out_octets_64"] = out64
            interfaces.append(row)
        return {
            "sys_name": sys_name,
            "sys_descr": sys_descr,
            "uptime_seconds": uptime_ticks / 100.0,
            "cpu_percent": cpu_percent,
            "mem_percent": mem_percent,
            "custom_oid_error": oid_error,
            "interfaces": interfaces,
        }

    async def _read_percent(self, label: str, oid: str, get, walk) -> tuple[float | None, str | None]:
        """Read one operator-chosen OID as a percentage.

        The exact instance is tried first: an explorer row is usually a specific
        index (hrProcessorLoad.2), and walking that yields nothing because the next
        OID already leaves the subtree. Only when the agent has no value there is
        the OID treated as a subtree and averaged, which per-core CPU loads need.
        A bad OID must not fail the poll — the system OIDs already proved it alive.
        """
        try:
            base = normalize_oid(oid)
            try:
                value = _percent(await get(base))
            except SNMPError as exc:
                if exc.kind != "no-such-oid":
                    raise
                nums = [p for p in (_percent(v) for v in (await walk(base)).values()) if p is not None]
                value = round(sum(nums) / len(nums), 1) if nums else None
        except SNMPError as exc:
            return None, f"{label} OID {oid}: {exc.message}"
        except ValueError as exc:
            return None, f"{label} OID {oid}: {exc}"
        if value is None:
            return None, f"{label} OID {oid} did not return a percentage (0–100)."
        return value, None

    async def _health(self, get, walk) -> tuple[float | None, float | None, str | None]:
        """CPU/memory from the standard HOST-RESOURCES MIB by default, or from the
        operator's own OIDs when custom monitoring is explicitly enabled."""
        errors: list[str] = []
        if self.custom_oids and self.cpu_oid:
            cpu, err = await self._read_percent("CPU", self.cpu_oid, get, walk)
            if err:
                errors.append(err)
        else:
            values = []
            for v in (await walk(OID_HR_CPU_LOAD)).values():
                try:
                    values.append(int(v))
                except (TypeError, ValueError):
                    continue  # one unreadable core must not drop the whole poll
            cpu = round(sum(values) / len(values), 1) if values else None
        if self.custom_oids and self.mem_oid:
            mem, err = await self._read_percent("Memory", self.mem_oid, get, walk)
            if err:
                errors.append(err)
        else:
            mem = _memory_percent(await walk(OID_HR_STORAGE))
        return cpu, mem, "; ".join(errors) or None

    async def query(self, oid: str, mode: str = "get", max_rows: int = QUERY_DEFAULT_ROWS) -> dict:
        """Read-only GET or bounded subtree walk, returning typed rows."""
        from pysnmp.hlapi.v3arch.asyncio import ObjectIdentity, ObjectType, get_cmd, walk_cmd

        base = normalize_oid(oid)
        rows: list[dict] = []
        truncated = False
        started = time.time()
        engine, auth, transport, context = await self._session()
        try:
            if mode == "get":
                ei, es, _, var_binds = await get_cmd(
                    engine, auth, transport, context, ObjectType(ObjectIdentity(base)),
                )
                if ei or es:
                    raise _classify(ei, es, base)
                for var in var_binds:
                    missing = _missing(var[1], str(var[0]))
                    if missing:
                        raise missing
                    label, rendered = _render(var[1])
                    rows.append({"oid": str(var[0]), "type": label, "value": rendered})
            else:
                done = False
                async for ei, es, _, var_binds in walk_cmd(
                    engine, auth, transport, context, ObjectType(ObjectIdentity(base)),
                    lexicographicMode=False,
                ):
                    if ei or es:
                        # endOfMibView on an empty subtree is a normal stop, not a failure.
                        if rows:
                            truncated = "endofmibview" not in str(ei or es).lower()
                            break
                        raise _classify(ei, es, base)
                    for var in var_binds:
                        name = str(var[0])
                        if not (name == base or name.startswith(base + ".")):
                            done = True
                            break
                        if _missing(var[1], name):
                            done = True
                            break
                        label, rendered = _render(var[1])
                        rows.append({"oid": name, "type": label, "value": rendered})
                        if len(rows) >= max_rows:
                            truncated = done = True
                            break
                    if done or time.time() - started > QUERY_BUDGET_SECONDS:
                        truncated = truncated or not done
                        break
        finally:
            engine.close_dispatcher()
        return {
            "oid": base, "mode": mode, "rows": rows, "truncated": truncated,
            "elapsed_ms": round((time.time() - started) * 1000, 1),
        }


def get_client(target: dict) -> SNMPClient:
    kind = target.get("transport", "pysnmp")
    if kind == "mock":
        return _get_mock(target["address"], target["name"])
    if kind == "pysnmp":
        return PysnmpClient(target)
    raise ValueError(f"Unknown SNMP transport '{kind}'. Use 'mock' or 'pysnmp'.")


def poll_snmp(target: dict) -> dict:
    """Poll a target and return normalized sample fields (up/cpu/mem/extra).

    A failure carries its reason in `extra` so the dashboard can say *why* the
    device is down instead of showing a bare red badge.
    """
    try:
        data = get_client(target).poll()
    except SNMPError as exc:
        return {"up": False, "cpu": None, "mem": None, "extra": exc.as_dict()}
    except Exception as exc:
        reason = SNMPError("client", f"{type(exc).__name__}: {exc}",
                           "The SNMP client could not run — check the protocol and credentials.")
        return {"up": False, "cpu": None, "mem": None, "extra": reason.as_dict()}
    extra = {
        "sys_name": data.get("sys_name"),
        "sys_descr": data.get("sys_descr"),
        "uptime_seconds": data.get("uptime_seconds"),
        "interfaces": data.get("interfaces", []),
    }
    if data.get("custom_oid_error"):
        extra["custom_oid_error"] = data["custom_oid_error"]
    return {"up": True, "cpu": data.get("cpu_percent"), "mem": data.get("mem_percent"), "extra": extra}


async def query_target(target: dict, oid: str, mode: str = "get",
                       max_rows: int = QUERY_DEFAULT_ROWS) -> dict:
    """Explorer entry point. Only a real agent can answer OID queries."""
    if target.get("type") != "snmp":
        raise ValueError("OID queries are only available for SNMP targets.")
    if mode not in ("get", "walk"):
        raise ValueError("Query mode must be 'get' or 'walk'.")
    if target.get("transport", "pysnmp") == "mock":
        raise ValueError(
            "This target uses the mock transport, which simulates a device and has no real OID tree. "
            "Switch it to pysnmp to query a live agent."
        )
    rows = max(1, min(int(max_rows), QUERY_MAX_ROWS))
    client = PysnmpClient(target)
    result = await client.query(oid, mode, rows)
    return {
        "target": target["name"], "address": target["address"],
        "protocol": target.get("protocol") or "v2c", "port": client.port,
        **result,
    }

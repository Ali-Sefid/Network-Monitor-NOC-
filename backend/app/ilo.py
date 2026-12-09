"""Read-only HPE iLO Redfish polling and certificate inspection."""
import asyncio
import hashlib
import hmac
import ipaddress
import math
import re
import socket
import ssl
import time
from urllib.parse import unquote, urljoin, urlsplit

import httpx

DEFAULT_PORT = 443
MAX_TIMEOUT = 30
MAX_REDIRECTS = 3
REDIRECTS = {301, 302, 303, 307, 308}
ALLOWED_TRANSPORTS = ("redfish", "mock", "snmp")


class ILOError(Exception):
    def __init__(self, kind: str, message: str, hint: str = "", status_code: int | None = None):
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.hint = hint
        self.status_code = status_code

    def as_dict(self) -> dict:
        return {"error": self.message, "error_kind": self.kind, "hint": self.hint}


def clean_pin(raw) -> str:
    text = str(raw or "").strip().lower()
    if text.startswith("sha256:"):
        text = text[7:]
    pin = re.sub(r"[:\s]", "", text)
    if not pin:
        return ""
    if not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("A TLS pin must be a SHA-256 fingerprint (64 hex digits).")
    return pin


def validate_port(raw) -> int:
    if isinstance(raw, bool):
        raise ValueError("iLO port must be between 1 and 65535.")
    try:
        port = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("iLO port must be between 1 and 65535.") from exc
    if not 1 <= port <= 65535:
        raise ValueError("iLO port must be between 1 and 65535.")
    return port


def clean_timeout(raw) -> int:
    if isinstance(raw, bool):
        raise ValueError("iLO timeout must be between 1 and 30 seconds.")
    try:
        timeout = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("iLO timeout must be between 1 and 30 seconds.") from exc
    if not 1 <= timeout <= MAX_TIMEOUT:
        raise ValueError("iLO timeout must be between 1 and 30 seconds.")
    return timeout


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    return bool(re.fullmatch(
        r"(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*", host))


def normalize_host(raw, port=None) -> tuple[str, int]:
    text = str(raw or "").strip()
    if not text:
        raise ValueError("iLO management address is required.")
    candidate = text if "://" in text else f"https://{text}"
    try:
        parts = urlsplit(candidate)
        embedded_port = parts.port
    except ValueError as exc:
        raise ValueError("iLO management address or port is invalid.") from exc
    if parts.scheme.lower() != "https":
        raise ValueError("iLO Redfish requires an HTTPS management address.")
    if parts.username or parts.password:
        raise ValueError("Put credentials in the username/password fields, not the address.")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("Use only the iLO management host, without a URL path.")
    host = (parts.hostname or "").rstrip(".").lower()
    if not _is_address(host):
        raise ValueError("Enter a valid iLO hostname or IP address.")
    if port in (None, ""):
        selected = DEFAULT_PORT if embedded_port is None else embedded_port
    else:
        selected = validate_port(port)
        if embedded_port is not None and embedded_port != selected:
            raise ValueError("The port in the address does not match the iLO port field.")
    return host, validate_port(selected)


def fingerprint_der(der: bytes) -> dict:
    digest = hashlib.sha256(der).hexdigest()
    return {
        "sha256": digest,
        "display": ":".join(digest[i:i + 2] for i in range(0, 64, 2)),
        "algorithm": "SHA-256",
        "bytes": len(der),
        "pem": ssl.DER_cert_to_PEM_cert(der),
    }


def probe_certificate(host: str, port: int = DEFAULT_PORT, timeout: int = 5) -> dict:
    """Inspect a TLS peer without sending HTTP credentials."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with context.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                version = tls.version() or ""
    except ssl.SSLError as exc:
        raise ILOError("tls", f"TLS handshake with {host}:{port} failed — {exc}.",
                       "Confirm this is the iLO HTTPS management port.") from exc
    except OSError as exc:
        raise ILOError("unreachable", f"Could not reach {host}:{port} — {exc}.",
                       "Check the management address, routing, and that the iLO port is open.") from exc
    if not der:
        raise ILOError("tls", f"{host}:{port} did not present a TLS certificate.",
                       "The management port may not be iLO HTTPS.")
    info = fingerprint_der(der)
    info["tls_version"] = version
    return info


def pinned_context(pem: str) -> ssl.SSLContext:
    context = ssl.create_default_context(cadata=pem)
    # The exact certificate is the trust anchor, so a self-signed iLO certificate is
    # accepted even when its SAN does not contain the address the operator typed.
    context.check_hostname = False
    return context


def _number(value) -> float | int | None:
    if isinstance(value, bool) or value in (None, ""):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return int(number) if number.is_integer() else number


def _text(value) -> str:
    return str(value).strip() if value not in (None, "") else ""


def _first_link(value) -> str:
    if isinstance(value, dict):
        return _text(value.get("@odata.id"))
    if isinstance(value, list):
        for item in value:
            link = _first_link(item)
            if link:
                return link
    return ""


def _origin(host: str, port: int) -> str:
    name = f"[{host}]" if ":" in host else host
    return f"https://{name}:{port}"


def _safe_url(raw: str, current: str, origin: str) -> str:
    candidate = urljoin(current, raw)
    parts = urlsplit(candidate)
    base = urlsplit(origin)
    try:
        port = parts.port or 443
    except ValueError as exc:
        raise ILOError("unsafe-link", "Redfish returned an invalid port in a link.",
                       "No request was sent to that link.") from exc
    if (parts.scheme.lower() != "https" or parts.username or parts.password
            or parts.hostname != base.hostname or port != (base.port or 443)):
        raise ILOError("unsafe-link", "Redfish returned a link to a different origin.",
                       "Credentials are never sent across origins; check the iLO response.")
    decoded = parts.path
    for _ in range(5):
        expanded = unquote(decoded)
        if expanded == decoded:
            break
        decoded = expanded
    else:
        raise ILOError("unsafe-link", "Redfish returned an excessively encoded link.",
                       "No credentialed request was sent to that link.")
    if (not decoded.startswith("/") or "\\" in decoded or "\x00" in decoded
            or any(segment in (".", "..") for segment in decoded.split("/"))):
        raise ILOError("unsafe-link", "Redfish returned an unsafe encoded path.",
                       "No credentialed request was sent to that link.")
    if decoded != "/redfish/v1" and not decoded.startswith("/redfish/v1/"):
        raise ILOError("unsafe-link", "Redfish returned a link outside /redfish/v1/.",
                       "No request was sent outside the read-only API tree.")
    return candidate


def _remaining(deadline: float) -> float:
    remaining = deadline - time.perf_counter()
    if remaining <= 0:
        raise ILOError("timeout", "The iLO poll exceeded its configured timeout.",
                       "Increase the timeout or check the management endpoint's response time.")
    return remaining


async def _get_json(client: httpx.AsyncClient, url: str, origin: str,
                    deadline: float) -> tuple[dict, int]:
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        response = await client.get(current, timeout=_remaining(deadline))
        _remaining(deadline)
        if response.status_code in REDIRECTS:
            location = response.headers.get("location", "")
            if not location:
                raise ILOError("redirect", "Redfish redirect had no Location header.",
                               "Check the iLO HTTPS configuration.", response.status_code)
            current = _safe_url(location, current, origin)
            continue
        if response.status_code == 401:
            raise ILOError("auth", "iLO rejected the username or password.",
                           "Use an iLO account with read-only Redfish access.", 401)
        if response.status_code == 403:
            raise ILOError("permission", "The iLO account may not read this Redfish resource.",
                           "Grant the account read-only access to system health and inventory.", 403)
        if response.status_code == 404:
            raise ILOError("not-found", "The requested Redfish resource was not found.",
                           "Confirm this endpoint is HPE iLO with Redfish enabled.", 404)
        if response.status_code >= 500:
            raise ILOError("server", f"iLO returned HTTP {response.status_code}.",
                           "The management controller reported a server error.", response.status_code)
        if response.status_code >= 400:
            raise ILOError("http", f"iLO returned HTTP {response.status_code}.",
                           "Check the Redfish endpoint and account permissions.", response.status_code)
        try:
            document = response.json()
        except ValueError as exc:
            raise ILOError("protocol", "iLO returned invalid JSON.",
                           "Confirm the HTTPS port serves the Redfish API.", response.status_code) from exc
        if not isinstance(document, dict):
            raise ILOError("protocol", "iLO returned an unexpected Redfish document.",
                           "Confirm the HTTPS port serves the Redfish API.", response.status_code)
        return document, response.status_code
    raise ILOError("redirect", "Redfish redirected too many times.",
                   "Check the iLO HTTPS redirect configuration.")


def _mock_documents() -> dict[str, dict]:
    wobble = int(time.monotonic() * 2) % 4
    return {
        "/redfish/v1/Systems/1/LogServices": {"Members": [{"@odata.id": "/redfish/v1/Systems/1/LogServices/IML"}]},
        "/redfish/v1/Systems/1/LogServices/IML": {"Name": "Mock IML", "Entries": {"@odata.id": "/redfish/v1/Systems/1/LogServices/IML/Entries"}},
        "/redfish/v1/Systems/1/LogServices/IML/Entries": {"Members": [{"Message": "Power supply input lost", "Created": "2025-01-01T10:00:00Z"}]},
        "/redfish/v1/": {
            "RedfishVersion": "1.6.0",
            "Systems": {"@odata.id": "/redfish/v1/Systems/1"},
        },
        "/redfish/v1/Systems/1": {
            "LogServices": {"@odata.id": "/redfish/v1/Systems/1/LogServices"},
            "Id": "1", "Name": "Mock HPE ProLiant", "HostName": "noc-fake-ilo",
            "Model": "HPE ProLiant DL380 Gen11", "Manufacturer": "HPE",
            "SerialNumber": "MOCK-ILO-0001", "SKU": "MOCK-SKU-001",
            "PowerState": "On",
            "Status": {"Health": "OK", "HealthRollup": "OK", "State": "Enabled"},
            "ProcessorSummary": {
                "Count": 2, "CoreCount": 48, "ThreadCount": 96,
                "Model": "Mock Intel Xeon Silver",
            },
            "MemorySummary": {"TotalSystemMemoryGiB": 256},
            "Links": {
                "Chassis": [{"@odata.id": "/redfish/v1/Chassis/1"}],
                "ManagedBy": [{"@odata.id": "/redfish/v1/Managers/1"}],
            },
        },
        "/redfish/v1/Chassis/1": {
            "Id": "1", "Name": "Mock computer system chassis",
            "Status": {"Health": "OK", "State": "Enabled"},
            "Thermal": {"@odata.id": "/redfish/v1/Chassis/1/Thermal"},
            "Power": {"@odata.id": "/redfish/v1/Chassis/1/Power"},
        },
        "/redfish/v1/Chassis/1/Thermal": {
            "Temperatures": [
                {"Name": "CPU1 Temp", "ReadingCelsius": 61 + wobble,
                 "Status": {"Health": "OK", "State": "Enabled"}},
                {"Name": "Inlet Ambient", "ReadingCelsius": 22 + wobble,
                 "Status": {"Health": "OK", "State": "Enabled"}},
            ],
            "Fans": [
                {"Name": "Fan 1", "Reading": 32 + wobble, "ReadingUnits": "Percent",
                 "Status": {"Health": "OK", "State": "Enabled"}},
                {"Name": "Fan 2", "Reading": 35 + wobble, "ReadingUnits": "Percent",
                 "Status": {"Health": "OK", "State": "Enabled"}},
            ],
        },
        "/redfish/v1/Chassis/1/Power": {
            "PowerControl": [{
                "PowerConsumedWatts": 318 + wobble * 7,
                "PowerCapacityWatts": 800,
                "PowerMetrics": {"AverageConsumedWatts": 310 + wobble * 6},
            }],
        },
        "/redfish/v1/Managers/1": {
            "Id": "1", "Model": "iLO 5", "FirmwareVersion": "2.82",
            "Status": {"Health": "OK", "State": "Enabled"},
        },
    }


def _mock_handler(request: httpx.Request) -> httpx.Response:
    if request.method != "GET":
        return httpx.Response(405, json={"error": "read-only mock"})
    document = _mock_documents().get(urlsplit(str(request.url)).path)
    if document is None:
        return httpx.Response(404, json={"error": "not found"})
    return httpx.Response(200, json=document)


def _health(value) -> str:
    text = _text(value).lower()
    return text if text in {"ok", "warning", "critical"} else ""


def _worst_health(values) -> str:
    rank = {"": 0, "ok": 1, "warning": 2, "critical": 3}
    return max((_health(value) for value in values), key=lambda value: rank[value], default="")


def _object(value, label: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ILOError("protocol", f"iLO returned an invalid {label} object.",
                       "Confirm the HTTPS port serves a supported Redfish API.")
    return value


def _items(value, label: str) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ILOError("protocol", f"iLO returned an invalid {label} list.",
                       "Confirm the HTTPS port serves a supported Redfish API.")
    return value


def parse_documents(root: dict, system: dict, chassis: dict | None = None,
                    thermal: dict | None = None, power: dict | None = None,
                    manager: dict | None = None, *, mode: str = "redfish") -> dict:
    chassis = _object(chassis, "Chassis")
    thermal = _object(thermal, "Thermal")
    power = _object(power, "Power")
    manager = _object(manager, "Managers")
    system_status = _object(system.get("Status"), "System Status")
    chassis_status = _object(chassis.get("Status"), "Chassis Status")
    manager_status = _object(manager.get("Status"), "Manager Status")
    health = _worst_health([
        system_status.get("HealthRollup"), system_status.get("Health"),
        chassis_status.get("Health"), manager_status.get("Health"),
    ])

    temperatures = []
    for sensor in _items(thermal.get("Temperatures"), "Temperatures"):
        reading = _number(sensor.get("ReadingCelsius"))
        status = _object(sensor.get("Status"), "Temperature Status")
        if _text(status.get("State")).lower() in {"absent", "disabled", "unavailableoffline"}:
            continue
        condition = _health(status.get("Health"))
        if reading is not None:
            for threshold, level in (("UpperThresholdNonCritical", "warning"),
                                     ("UpperThresholdCritical", "critical"),
                                     ("UpperThresholdFatal", "critical")):
                limit = _number(sensor.get(threshold))
                if limit is not None:
                    condition = _worst_health([condition, level if reading >= limit else "ok"])
        if reading is not None or condition:
            temperatures.append({"location": _text(sensor.get("Name")), "celsius": reading,
                                 "condition": condition})
    readings = [sensor for sensor in temperatures if sensor["celsius"] is not None]
    inlet = next((sensor["celsius"] for sensor in readings
                  if any(word in sensor["location"].lower() for word in ("inlet", "intake", "ambient"))), None)

    fans = _items(thermal.get("Fans"), "Fans")
    fan_percentages = [float(fan["Reading"]) for fan in fans
                       if _number(fan.get("Reading")) is not None
                       and _text(fan.get("ReadingUnits")).lower().startswith("percent")]
    healthy_fans = 0
    fan_health = []
    for fan in fans:
        status = _object(fan.get("Status"), "Fan Status")
        if _text(status.get("State")).lower() != "absent":
            fan_health.append({"location": _text(fan.get("Name")), "condition": _health(status.get("Health"))})
        healthy_fans += (_health(status.get("Health")) in ("", "ok")
                         and _text(status.get("State")).lower() in ("", "enabled"))

    supplies = []
    for supply in _items(power.get("PowerSupplies"), "PowerSupplies"):
        status = _object(supply.get("Status"), "Power Supply Status")
        if _text(status.get("State")).lower() != "absent":
            supplies.append({"location": _text(supply.get("Name")), "condition": _health(status.get("Health"))})

    consumed = []
    capacity = []
    for control in _items(power.get("PowerControl"), "PowerControl"):
        metrics = _object(control.get("PowerMetrics"), "PowerMetrics")
        reading = _number(control.get("PowerConsumedWatts"))
        if reading is None:
            reading = _number(metrics.get("AverageConsumedWatts"))
        if reading is not None:
            consumed.append(float(reading))
        reading = _number(control.get("PowerCapacityWatts"))
        if reading is not None:
            capacity.append(float(reading))

    processors = _object(system.get("ProcessorSummary"), "ProcessorSummary")
    memory = _object(system.get("MemorySummary"), "MemorySummary")
    extra = {
        "kind": "ilo", "mode": mode, "health": health,
        "health_rollup": _health(system_status.get("HealthRollup")),
        "power_state": _text(system.get("PowerState")),
        "hostname": _text(system.get("HostName")),
        "system_model": _text(system.get("Model")),
        "serial_number": _text(system.get("SerialNumber")),
        "sku": _text(system.get("SKU")),
        "ilo_model": _text(manager.get("Model")),
        "ilo_firmware": _text(manager.get("FirmwareVersion")),
        "cpu_model": _text(processors.get("Model")),
        "cpu_count": _number(processors.get("Count")),
        "cpu_core_count": _number(processors.get("CoreCount")),
        "cpu_thread_count": _number(processors.get("ThreadCount")),
        "memory_total_gib": _number(memory.get("TotalSystemMemoryGiB")),
        "max_temperature_c": max((sensor["celsius"] for sensor in readings), default=None),
        "inlet_temperature_c": inlet,
        "temperatures": temperatures,
        "fans": fan_health,
        "power_supplies": supplies,
        "fan_count": len(fans),
        "healthy_fan_count": healthy_fans,
        "max_fan_percent": max(fan_percentages, default=None),
        "power_watts": max(consumed, default=None),
        "power_capacity_watts": max(capacity, default=None),
        "redfish_version": _text(root.get("RedfishVersion")),
    }
    return extra


async def _log_entries(client, origin, deadline, system):
    async def read(link):
        doc, _ = await _get_json(client, _safe_url(link, origin + "/redfish/v1/", origin), origin, deadline)
        return doc

    # Some controllers advertise a Systems collection, others a system directly.
    if system.get("Members"):
        system = await read(_first_link(system["Members"]))
    link = _first_link(system.get("LogServices"))
    if not link:
        raise ILOError("unsupported", "The system does not advertise Redfish LogServices. Import an exported log instead.")
    services = await read(link)
    events = []
    for item in services.get("Members", [])[:4]:
        service = await read(_first_link(item))
        entries = _first_link(service.get("Entries"))
        if not entries:
            continue
        page = await read(entries)
        for entry in page.get("Members", [])[:32]:
            if not entry.get("Message") and _first_link(entry):
                entry = await read(_first_link(entry))
            if entry.get("Message"):
                events.append({"time": _text(entry.get("Created")), "message": _text(entry["Message"])[:2000],
                               "source": _text(service.get("Name")) or "iLO"})
    return events


async def collect(target: dict, *, transport: httpx.AsyncBaseTransport | None = None, logs: bool = False) -> dict:
    out = {"up": False, "latency_ms": None, "status_code": None,
           "cpu": None, "mem": None, "extra": None}
    mode = str(target.get("transport") or "redfish")
    base_extra = {"kind": "ilo", "mode": mode}
    start = time.perf_counter()
    try:
        if mode not in ALLOWED_TRANSPORTS:
            raise ILOError("config", f"Unknown iLO transport '{mode}'.",
                           "Use the Redfish, SNMP or mock transport.")
        if mode == "snmp":
            # Local import: ilo_snmp imports this module's helpers.
            from . import ilo_snmp
            return await ilo_snmp.collect(target)
        host, port = normalize_host(target.get("address"), target.get("port"))
        timeout = clean_timeout(target.get("timeout", 5))
        deadline = start + timeout
        origin = _origin(host, port)
        if mode == "mock":
            verify = True
            transport = transport or httpx.MockTransport(_mock_handler)
        elif target.get("tls_pin"):
            pin = clean_pin(target["tls_pin"])
            certificate = await asyncio.to_thread(
                probe_certificate, host, port, _remaining(deadline))
            if not hmac.compare_digest(certificate["sha256"], pin):
                raise ILOError("tls-pin", "The certificate does not match the saved TLS pin.",
                               "Inspect the certificate again; do not approve a changed pin "
                               "unless you have verified the management endpoint.")
            verify = pinned_context(certificate["pem"])
        else:
            verify = ssl.create_default_context()

        username = _text(target.get("username")) or ("mock" if mode == "mock" else "")
        password = str(target.get("password") or "") or ("mock" if mode == "mock" else "")
        if mode == "redfish" and not username:
            raise ILOError("config", "An iLO username is required.",
                           "Use an account with read-only Redfish access.")
        auth = httpx.BasicAuth(username, password)
        async with httpx.AsyncClient(
            auth=auth, verify=verify, trust_env=False, follow_redirects=False,
            timeout=httpx.Timeout(timeout), transport=transport,
        ) as client:
            root_url = f"{origin}/redfish/v1/"
            root, out["status_code"] = await _get_json(client, root_url, origin, deadline)
            system_link = _first_link(root.get("Systems"))
            if not system_link:
                raise ILOError("protocol", "The Redfish service did not advertise a Systems resource.",
                               "Confirm this endpoint is HPE iLO.")
            system, out["status_code"] = await _get_json(
                client, _safe_url(system_link, root_url, origin), origin, deadline)

            if logs:
                return {"events": await _log_entries(client, origin, deadline, system)}
            documents = {}
            warnings = []
            system_links = _object(system.get("Links"), "Systems Links")
            links = (
                ("chassis", _first_link(system_links.get("Chassis"))),
                ("manager", _first_link(system_links.get("ManagedBy"))),
            )
            for key, link in links:
                if not link:
                    continue
                try:
                    documents[key], out["status_code"] = await _get_json(
                        client, _safe_url(link, root_url, origin), origin, deadline)
                except ILOError as exc:
                    warnings.append(f"{key}: {exc.message}")

            chassis = documents.get("chassis") or {}
            for key in ("Thermal", "Power"):
                link = _first_link(chassis.get(key))
                if not link:
                    continue
                try:
                    documents[key.lower()], out["status_code"] = await _get_json(
                        client, _safe_url(link, root_url, origin), origin, deadline)
                except ILOError as exc:
                    warnings.append(f"{key.lower()}: {exc.message}")

            _remaining(deadline)
            out["extra"] = parse_documents(
                root, system, documents.get("chassis"), documents.get("thermal"),
                documents.get("power"), documents.get("manager"), mode=mode)
            if warnings:
                out["extra"]["warnings"] = warnings
            out["up"] = True
    except ILOError as exc:
        out["extra"] = {**base_extra, **exc.as_dict()}
        if exc.status_code is not None:
            out["status_code"] = exc.status_code
    except (httpx.TimeoutException, httpx.HTTPError, ssl.SSLError, ValueError) as exc:
        kind = "timeout" if isinstance(exc, httpx.TimeoutException) else "tls" if isinstance(exc, ssl.SSLError) else "client"
        out["extra"] = {**base_extra, **ILOError(
            kind, f"iLO Redfish poll failed — {exc}.",
            "Check the management address, TLS pin, credentials, and network path.").as_dict()}
    if out["up"]:
        out["latency_ms"] = round((time.perf_counter() - start) * 1000, 1)
    return out


def poll_target(target: dict) -> dict:
    return asyncio.run(collect(target))

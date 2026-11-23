"""Deep-scan discovery with nmap — opt-in port / service / OS enrichment.

Learning notes
--------------
A ping sweep (see ``discovery.py``) only answers "is this IP alive?". nmap goes
further: it probes TCP ports to find *open services*, fingerprints service
versions (``-sV``), and can guess the operating system (``-O``). That turns a
list of live IPs into an inventory — "192.168.1.10 is a Linux box running SSH on
22 and HTTP on 80".

How the pieces fit:
  * ``-sT`` (TCP *connect* scan) completes the normal 3-way handshake, so it
    needs no raw sockets / admin rights and is gentle. ``-sS`` (SYN scan) is
    faster but privileged — we deliberately avoid it by default.
  * ``--top-ports N`` scans only the N most-common ports instead of all 65,535.
  * ``-T3`` is nmap's own "normal" timing. ``-T2`` looks politer but serialises
    probes: measured on a real LAN, one host with ``-sV`` took 97 s at T2 versus
    11 s at T3. T4/T5 stay forbidden.
  * ``-oX -`` writes structured XML to stdout, which we parse with ElementTree
    instead of grepping human-readable text — far more reliable.

Why the scan is batched
-----------------------
nmap does *not* stream ``<host>`` blocks: it buffers them until a host group
finishes, so a killed scan leaves an XML file containing only ``<hosthint>``
discovery hints and nothing usable. One long invocation therefore risks losing
every result to a single timeout. Instead we run small batches and persist each
one as it lands, which also gives the UI real ``scanned / total`` progress.

Safety by design (nmap is a dual-use tool):
  * Opt-in: a separate action layered on the ping sweep, never the default.
  * Safe defaults: top-100 ports, connect scan, normal timing with a per-host
    cap, NO aggressive scripts (``-sC`` / ``--script`` / ``-A`` are never added),
    OS detection off unless explicitly requested.
  * Scoped to authorized ranges: reuses the same CIDR validation + host cap as
    the ping sweep. Only scan networks you are authorized to scan.
  * Graceful fallback: if the nmap binary is missing we say so clearly (and a
    ``mock`` mode simulates results so the UI is demonstrable without nmap).

The scan runs as a cancelable background task; the blocking subprocess is pushed
to a thread so the API stays responsive and the UI can poll live status.
"""
import asyncio
import ipaddress
import json
import logging
import os
import platform
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from . import database as db
from .discovery import MAX_HOSTS, ensure_authorized_range, parse_network, spec_contains, spec_label

log = logging.getLogger("nmap_scan")

_IS_WINDOWS = platform.system() == "Windows"

DEFAULT_TOP_PORTS = 100
MAX_TOP_PORTS = 1000
DEFAULT_TIMING = 3          # -T3: nmap's "normal"; -T2 serialises probes (~8x slower)
MAX_TIMING = 3              # never allow -T4/-T5 (aggressive)
DEFAULT_HOST_TIMEOUT = 60   # per-host cap so one unresponsive box cannot eat the budget
HOSTS_PER_BATCH = 8         # a timeout/cancel then loses at most one batch
DEFAULT_TIMEOUT = 240       # floor for the whole job, in seconds
MAX_TIMEOUT = 3600

_state: dict | None = None
_task: asyncio.Task | None = None
_cancel: asyncio.Event | None = None

_AVAILABILITY_TTL = 60.0
_availability_cache: tuple[float, bool] | None = None


class NmapUnavailableError(RuntimeError):
    """Raised when a real deep scan is requested but nmap is not installed."""


def find_nmap() -> str | None:
    """Locate the nmap binary: PATH first, then common Windows install dirs."""
    found = shutil.which("nmap")
    if found:
        return found
    if _IS_WINDOWS:
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
            if base:
                cand = Path(base) / "Nmap" / "nmap.exe"
                if cand.is_file():
                    return str(cand)
    return None


def nmap_available() -> bool:
    """Whether nmap is installed, cached briefly.

    The UI polls discovery status every second; walking PATH and stat-ing install
    dirs on each poll is wasted filesystem work. Only this hint can go stale —
    start_deep_scan resolves the binary through find_nmap() directly.
    """
    global _availability_cache
    now = time.monotonic()
    if _availability_cache is None or now - _availability_cache[0] >= _AVAILABILITY_TTL:
        _availability_cache = (now, find_nmap() is not None)
    return _availability_cache[1]


def build_command(nmap: str, cidr: str, *, top_ports: int = DEFAULT_TOP_PORTS,
                  service_detection: bool = True, os_detection: bool = False,
                  timing: int = DEFAULT_TIMING, host_timeout: int = DEFAULT_HOST_TIMEOUT,
                  targets_file: str | None = None, skip_discovery: bool = False) -> list[str]:
    """Assemble a *safe* nmap command. Pure function — easy to unit-test.

    Never adds aggressive options (``-sC``, ``--script``, ``-A``). OS detection
    (``-O``) is opt-in because it is more intrusive and needs privileges.

    ``targets_file`` scans a batch of addresses instead of the whole CIDR.
    ``skip_discovery`` (``-Pn``) is only correct when the ping sweep already
    proved those addresses alive — otherwise nmap would port-scan dead hosts.
    """
    top_ports = max(1, min(int(top_ports), MAX_TOP_PORTS))
    timing = max(0, min(int(timing), MAX_TIMING))
    host_timeout = max(5, min(int(host_timeout), 600))
    cmd = [nmap, "-sT", f"-T{timing}", "--top-ports", str(top_ports),
           "--open", "-n", "-oX", "-", "--host-timeout", f"{host_timeout}s"]
    if service_detection:
        cmd += ["-sV", "--version-light"]
    if os_detection:
        cmd += ["-O", "--osscan-limit"]
    if skip_discovery:
        cmd.append("-Pn")
    if targets_file:
        cmd += ["-iL", targets_file]
    else:
        cmd.append(cidr)
    return cmd


def estimate_timeout(host_count: int, service_detection: bool) -> int:
    """A whole-job budget sized to the work, instead of one fixed guess.

    Measured on a real LAN at -T3: ~6 s per live host with ``--version-light``,
    ~1 s for a plain port scan. The 1.5x headroom covers slow responders; the
    operator can still override it, and cancelling always keeps what landed.
    """
    per_host = 6.0 if service_detection else 1.0
    return max(DEFAULT_TIMEOUT, min(MAX_TIMEOUT, int(host_count * per_host * 1.5)))


def resolve_targets(cidr: str, hosts: list[str] | None) -> list[str]:
    """The whole range, or an explicit subset that must sit inside it.

    A deep scan must never reach an address outside the range the operator
    authorized, even if the caller supplies the list.
    """
    in_range = parse_network(cidr)  # validates the CIDR/range and enforces the host cap
    if hosts is None:
        return in_range
    unique: dict[str, None] = {}
    for raw in hosts:
        try:
            addr = ipaddress.ip_address(str(raw).strip())
        except ValueError as exc:
            raise ValueError(f"Invalid host address '{raw}': {exc}") from exc
        if not spec_contains(cidr, str(addr)):
            raise ValueError(
                f"{addr} is outside {spec_label(cidr)} — deep scans stay inside the authorized range."
            )
        unique[str(addr)] = None
    if not unique:
        raise ValueError("No hosts selected — pick at least one host, or scan the whole range.")
    if len(unique) > MAX_HOSTS:
        raise ValueError(f"Too many hosts ({len(unique)}); the cap is {MAX_HOSTS}.")
    return list(unique)


def parse_nmap_xml(xml_text: str) -> list[dict]:
    """Parse ``nmap -oX`` output into per-host dicts. Pure function.

    Each host: {ip, hostname, ports:[{port,protocol,service,product,version}], os}.
    Hosts that are not "up" and ports that are not "open" are skipped.
    """
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    hosts: list[dict] = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addr = host.find("address")
        ip = addr.get("addr") if addr is not None else None
        if not ip:
            continue
        hostname = None
        names = host.find("hostnames")
        if names is not None:
            hn = names.find("hostname")
            if hn is not None:
                hostname = hn.get("name")
        ports: list[dict] = []
        ports_el = host.find("ports")
        if ports_el is not None:
            for p in ports_el.findall("port"):
                state = p.find("state")
                if state is None or state.get("state") != "open":
                    continue
                svc = p.find("service")
                ports.append({
                    "port": int(p.get("portid", "0")),
                    "protocol": p.get("protocol", "tcp"),
                    "service": svc.get("name") if svc is not None else None,
                    "product": svc.get("product") if svc is not None else None,
                    "version": svc.get("version") if svc is not None else None,
                })
        os_guess = None
        os_el = host.find("os")
        if os_el is not None:
            match = os_el.find("osmatch")
            if match is not None:
                os_guess = match.get("name")
        hosts.append({"ip": ip, "hostname": hostname, "ports": ports, "os": os_guess})
    return hosts


# A few plausible device profiles so the mock demo looks like a real inventory.
_MOCK_PROFILES = [
    {"os": "Linux 5.4 (Ubuntu)", "ports": [
        {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH", "version": "8.2p1"},
        {"port": 80, "protocol": "tcp", "service": "http", "product": "nginx", "version": "1.18.0"},
    ]},
    {"os": "Windows Server 2019", "ports": [
        {"port": 135, "protocol": "tcp", "service": "msrpc", "product": "Microsoft Windows RPC", "version": None},
        {"port": 445, "protocol": "tcp", "service": "microsoft-ds", "product": "Windows Server 2019", "version": None},
        {"port": 3389, "protocol": "tcp", "service": "ms-wbt-server", "product": "Microsoft Terminal Services", "version": None},
    ]},
    {"os": "Cisco IOS 15.2", "ports": [
        {"port": 22, "protocol": "tcp", "service": "ssh", "product": "Cisco SSH", "version": "2.0"},
        {"port": 23, "protocol": "tcp", "service": "telnet", "product": "Cisco IOS telnetd", "version": None},
        {"port": 80, "protocol": "tcp", "service": "http", "product": "Cisco IOS httpd", "version": None},
    ]},
    {"os": "Linux 3.10 (synology)", "ports": [
        {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH", "version": "7.4"},
        {"port": 443, "protocol": "tcp", "service": "https", "product": "nginx", "version": None},
        {"port": 5000, "protocol": "tcp", "service": "http", "product": "Synology DSM", "version": None},
    ]},
    {"os": "FreeBSD 13.0", "ports": [
        {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH", "version": "8.0"},
        {"port": 53, "protocol": "tcp", "service": "domain", "product": "BIND", "version": "9.16"},
    ]},
    {"os": "HP LaserJet firmware", "ports": [
        {"port": 80, "protocol": "tcp", "service": "http", "product": "HP LaserJet httpd", "version": None},
        {"port": 9100, "protocol": "tcp", "service": "jetdirect", "product": "HP JetDirect", "version": None},
    ]},
]


def mock_results(cidr: str) -> list[dict]:
    """Simulated nmap output for a whole range. Pure function."""
    return mock_results_for(parse_network(cidr))


def mock_results_for(ips: list[str]) -> list[dict]:
    """Simulated nmap output for demo/testing when nmap is absent.

    Deterministic per address so repeated scans are stable. Pure function.
    """
    out: list[dict] = []
    for i, ip in enumerate(ips):
        profile = _MOCK_PROFILES[i % len(_MOCK_PROFILES)]
        out.append({
            "ip": ip,
            "hostname": f"host-{ip.replace('.', '-')}.local",
            "ports": [dict(p) for p in profile["ports"]],
            "os": profile["os"],
        })
    return out


def _temp_path(suffix: str) -> str:
    tmp = tempfile.NamedTemporaryFile(suffix=suffix, delete=False)
    tmp.close()
    return tmp.name


def _run_nmap(cmd: list[str], timeout: int, is_cancelled) -> str:
    """Run nmap, streaming stdout and stderr to temp files.

    Both streams must go to files: an unread stderr PIPE fills its OS buffer and
    blocks nmap forever, which surfaces as a bogus timeout.
    Polls for cancellation and a hard timeout so a scan can always be stopped.
    Blocking — call via asyncio.to_thread.
    """
    xml_path = _temp_path(".xml")
    err_path = _temp_path(".log")
    try:
        with open(xml_path, "w", encoding="utf-8") as out, open(err_path, "w", encoding="utf-8") as err:
            proc = subprocess.Popen(cmd, stdout=out, stderr=err, text=True)
        deadline = time.time() + timeout
        while proc.poll() is None:
            if is_cancelled():
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                raise asyncio.CancelledError()
            if time.time() > deadline:
                proc.kill()
                proc.wait()
                raise TimeoutError(f"nmap timed out after {timeout}s")
            time.sleep(0.3)
        if proc.returncode != 0:
            err = Path(err_path).read_text(encoding="utf-8", errors="replace")
            raise RuntimeError(f"nmap exited {proc.returncode}: {err.strip()[:200]}")
        return Path(xml_path).read_text(encoding="utf-8")
    finally:
        Path(xml_path).unlink(missing_ok=True)
        Path(err_path).unlink(missing_ok=True)


def _run_batch(nmap: str, network: str, options: dict, batch: list[str],
               skip_discovery: bool, timeout: int, is_cancelled) -> str:
    """Scan one batch of addresses. Blocking — call via asyncio.to_thread."""
    list_path = _temp_path(".txt")
    try:
        Path(list_path).write_text("\n".join(batch) + "\n", encoding="utf-8")
        cmd = build_command(nmap, network, targets_file=list_path,
                            skip_discovery=skip_discovery, **options)
        return _run_nmap(cmd, timeout, is_cancelled)
    finally:
        Path(list_path).unlink(missing_ok=True)


def _snapshot() -> dict | None:
    if _state is None:
        return None
    keys = ("id", "cidr", "status", "total", "scanned", "found", "started_at",
            "finished_at", "error", "mode", "options", "timeout", "scope")
    return {k: _state[k] for k in keys}


async def start_deep_scan(cidr: str, *, top_ports: int = DEFAULT_TOP_PORTS,
                          service_detection: bool = True, os_detection: bool = False,
                          timing: int = DEFAULT_TIMING, mock: bool = False,
                          timeout: int | None = None, allow_public: bool = False,
                          hosts: list[str] | None = None) -> dict:
    """Begin a deep scan. Must be called from the running event loop.

    ``hosts`` narrows the scan to addresses the ping sweep already found; those
    are scanned with -Pn so nmap does not repeat host discovery.
    """
    global _state, _task, _cancel
    if _state and _state["status"] == "running":
        raise RuntimeError("A deep scan is already running — cancel it first.")
    targets = resolve_targets(cidr, hosts)
    ensure_authorized_range(cidr, allow_public)
    network = spec_label(cidr)
    nmap = None if mock else find_nmap()
    if not mock and nmap is None:
        raise NmapUnavailableError(
            "nmap is not installed or not on PATH. Install it (https://nmap.org/download.html) "
            "or use mock mode to preview the UI."
        )
    top_ports = max(1, min(int(top_ports), MAX_TOP_PORTS))
    timing = max(0, min(int(timing), MAX_TIMING))
    budget = (estimate_timeout(len(targets), service_detection) if timeout is None
              else max(10, min(int(timeout), MAX_TIMEOUT)))
    options = {"top_ports": top_ports, "service_detection": bool(service_detection),
               "os_detection": bool(os_detection), "timing": timing}
    _cancel = asyncio.Event()
    _state = {
        "id": int(time.time() * 1000), "cidr": network, "status": "running",
        "total": len(targets), "scanned": 0, "found": 0,
        "started_at": time.time(), "finished_at": None, "error": None,
        "mode": "mock" if mock else "nmap", "options": options,
        "timeout": budget, "scope": "hosts" if hosts is not None else "range",
    }
    _task = asyncio.create_task(_run(network, nmap, mock, options, budget, targets))
    return _snapshot()


async def _run(network: str, nmap: str | None, mock: bool, options: dict,
               timeout: int, targets: list[str]) -> None:
    global _state
    deadline = time.monotonic() + timeout
    # -Pn tells nmap to skip its own reachability probe and port-scan anyway, so it is
    # only honest for addresses somebody already proved exist (AGENTS.md §10): one the
    # sweep saw, or one the operator monitors. A hand-typed list the sweep never saw keeps
    # nmap's discovery, which is the gentler and more truthful option.
    skip_discovery = _state["scope"] == "hosts"
    proven: set[str] = set()
    if skip_discovery and not mock:
        def evidence() -> set[str]:
            seen = {h["ip"] for h in db.list_discovered_hosts()}
            seen |= {t["address"] for t in db.list_targets()}
            return seen
        proven = await asyncio.to_thread(evidence)

    def persist(results: list[dict]) -> None:
        for r in results:
            db.upsert_deep_scan(r["ip"], r["hostname"], r["ports"], r["os"])
        _state["found"] += len(results)

    try:
        if mock:
            results = await asyncio.to_thread(mock_results_for, targets)
            await asyncio.to_thread(persist, results)
            _state["scanned"] = len(targets)
        else:
            for start in range(0, len(targets), HOSTS_PER_BATCH):
                if _cancel.is_set():
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"deep scan budget of {timeout}s exhausted")
                batch = targets[start:start + HOSTS_PER_BATCH]
                xml_text = await asyncio.to_thread(
                    _run_batch, nmap, network, options, batch,
                    skip_discovery and all(ip in proven for ip in batch),
                    max(1, int(remaining)), _cancel.is_set)
                # Save each batch before starting the next: nmap buffers <host>
                # blocks, so this is the only point its results are recoverable.
                await asyncio.to_thread(persist, parse_nmap_xml(xml_text))
                _state["scanned"] += len(batch)
        _state["status"] = "cancelled" if _cancel.is_set() else "done"
    except asyncio.CancelledError:
        _state["status"] = "cancelled"
    except TimeoutError:
        _state["status"] = "partial" if _state["scanned"] else "error"
        _state["error"] = (
            f"Time budget of {timeout}s reached after {_state['scanned']}/{len(targets)} hosts. "
            f"{_state['found']} enriched host(s) were kept — raise the budget, turn off service "
            "detection, or scan fewer hosts to finish."
        )
        log.warning("Deep scan hit its time budget: %s", _state["error"])
    except NmapUnavailableError as exc:
        _state["status"] = "error"
        _state["error"] = str(exc)
    except Exception as exc:  # surface unexpected failures to the UI
        _state["status"] = "partial" if _state["scanned"] else "error"
        _state["error"] = f"{type(exc).__name__}: {exc}"
        log.exception("Deep scan failed")
    finally:
        _state["finished_at"] = time.time()


def cancel() -> dict | None:
    if _state and _state["status"] == "running" and _cancel is not None:
        _cancel.set()
    return _snapshot()


def status() -> dict | None:
    return _snapshot()


async def shutdown() -> None:
    global _task
    if _cancel is not None:
        _cancel.set()
    if _task is not None:
        _task.cancel()
        try:
            await _task
        except (asyncio.CancelledError, Exception):
            pass
    _task = None
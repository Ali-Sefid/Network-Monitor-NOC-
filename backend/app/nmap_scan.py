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
  * ``-T2`` is a polite timing template (slow, low load) so we never flood the network.
  * ``-oX -`` writes structured XML to stdout, which we parse with ElementTree
    instead of grepping human-readable text — far more reliable.

Safety by design (nmap is a dual-use tool):
  * Opt-in: a separate action layered on the ping sweep, never the default.
  * Safe defaults: top-100 ports, connect scan, polite timing, NO aggressive
    scripts (``-sC`` / ``--script`` / ``-A`` are never added), OS detection off
    unless explicitly requested.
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
from .discovery import parse_network

log = logging.getLogger("nmap_scan")

_IS_WINDOWS = platform.system() == "Windows"

DEFAULT_TOP_PORTS = 100
MAX_TOP_PORTS = 1000
DEFAULT_TIMING = 2          # -T2: polite
MAX_TIMING = 3              # never allow -T4/-T5 (aggressive) by default
DEFAULT_TIMEOUT = 240       # seconds; nmap -sV on a /24 can take a while

_state: dict | None = None
_task: asyncio.Task | None = None
_cancel: asyncio.Event | None = None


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
    return find_nmap() is not None


def build_command(nmap: str, cidr: str, *, top_ports: int = DEFAULT_TOP_PORTS,
                  service_detection: bool = True, os_detection: bool = False,
                  timing: int = DEFAULT_TIMING) -> list[str]:
    """Assemble a *safe* nmap command. Pure function — easy to unit-test.

    Never adds aggressive options (``-sC``, ``--script``, ``-A``). OS detection
    (``-O``) is opt-in because it is more intrusive and needs privileges.
    """
    top_ports = max(1, min(int(top_ports), MAX_TOP_PORTS))
    timing = max(0, min(int(timing), MAX_TIMING))
    cmd = [nmap, "-sT", f"-T{timing}", "--top-ports", str(top_ports),
           "--open", "-n", "-oX", "-"]
    if service_detection:
        cmd += ["-sV", "--version-light"]
    if os_detection:
        cmd += ["-O", "--osscan-limit"]
    cmd.append(cidr)
    return cmd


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
    """Simulated nmap output for demo/testing when nmap is absent.

    Deterministic per address so repeated scans are stable. Pure function.
    """
    hosts = parse_network(cidr)
    out: list[dict] = []
    for i, ip in enumerate(hosts):
        profile = _MOCK_PROFILES[i % len(_MOCK_PROFILES)]
        out.append({
            "ip": ip,
            "hostname": f"host-{ip.replace('.', '-')}.local",
            "ports": [dict(p) for p in profile["ports"]],
            "os": profile["os"],
        })
    return out


def _run_nmap(cmd: list[str], timeout: int, is_cancelled) -> str:
    """Run nmap, streaming XML to a temp file (avoids pipe deadlock on big output).

    Polls for cancellation and a hard timeout so a scan can always be stopped.
    Blocking — call via asyncio.to_thread.
    """
    tmp = tempfile.NamedTemporaryFile("w+", suffix=".xml", delete=False)
    xml_path = tmp.name
    tmp.close()
    try:
        with open(xml_path, "w", encoding="utf-8") as out:
            proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.PIPE, text=True)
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
        err = (proc.stderr.read() if proc.stderr else "") or ""
        if proc.returncode != 0:
            raise RuntimeError(f"nmap exited {proc.returncode}: {err.strip()[:200]}")
        return Path(xml_path).read_text(encoding="utf-8")
    finally:
        Path(xml_path).unlink(missing_ok=True)


def _snapshot() -> dict | None:
    if _state is None:
        return None
    keys = ("id", "cidr", "status", "total", "found", "started_at", "finished_at",
            "error", "mode", "options")
    return {k: _state[k] for k in keys}


async def start_deep_scan(cidr: str, *, top_ports: int = DEFAULT_TOP_PORTS,
                          service_detection: bool = True, os_detection: bool = False,
                          timing: int = DEFAULT_TIMING, mock: bool = False,
                          timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Begin a deep scan. Must be called from the running event loop."""
    global _state, _task, _cancel
    if _state and _state["status"] == "running":
        raise RuntimeError("A deep scan is already running — cancel it first.")
    hosts = parse_network(cidr)  # validates CIDR + enforces the host cap
    network = str(ipaddress.ip_network(cidr, strict=False))
    nmap = None if mock else find_nmap()
    if not mock and nmap is None:
        raise NmapUnavailableError(
            "nmap is not installed or not on PATH. Install it (https://nmap.org/download.html) "
            "or use mock mode to preview the UI."
        )
    top_ports = max(1, min(int(top_ports), MAX_TOP_PORTS))
    timing = max(0, min(int(timing), MAX_TIMING))
    timeout = max(10, min(int(timeout), 900))
    options = {"top_ports": top_ports, "service_detection": bool(service_detection),
               "os_detection": bool(os_detection), "timing": timing}
    _cancel = asyncio.Event()
    _state = {
        "id": int(time.time() * 1000), "cidr": network, "status": "running",
        "total": len(hosts), "found": 0, "started_at": time.time(), "finished_at": None,
        "error": None, "mode": "mock" if mock else "nmap", "options": options,
    }
    _task = asyncio.create_task(_run(network, nmap, mock, options, timeout))
    return _snapshot()


async def _run(network: str, nmap: str | None, mock: bool, options: dict, timeout: int) -> None:
    global _state
    try:
        if mock:
            results = await asyncio.to_thread(mock_results, network)
        else:
            cmd = build_command(nmap, network, **options)
            xml_text = await asyncio.to_thread(_run_nmap, cmd, timeout, _cancel.is_set)
            results = parse_nmap_xml(xml_text)
        if _cancel.is_set():
            _state["status"] = "cancelled"
        else:
            for r in results:
                db.upsert_deep_scan(r["ip"], r["hostname"], r["ports"], r["os"])
            _state["found"] = len(results)
            _state["status"] = "done"
    except asyncio.CancelledError:
        _state["status"] = "cancelled"
    except NmapUnavailableError as exc:
        _state["status"] = "error"
        _state["error"] = str(exc)
    except Exception as exc:  # surface unexpected failures to the UI
        _state["status"] = "error"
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
"""Unit tests for the collector's ping command and output parsing."""
import subprocess
from unittest.mock import Mock

import pytest

from app import collector
from app.collector import _TIME_RE


def test_parses_linux_ping():
    assert _TIME_RE.search("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.3 ms").group(1) == "12.3"


def test_parses_windows_ping():
    assert _TIME_RE.search("Reply from 1.1.1.1: bytes=32 time=14ms TTL=57").group(1) == "14"


def test_parses_sub_millisecond():
    assert _TIME_RE.search("time<1 ms").group(1) == "1"


def test_no_match_returns_none():
    assert _TIME_RE.search("Request timed out.") is None


@pytest.mark.parametrize(("system", "flags"), [
    ("Darwin", ["-c", "1", "-W", "2000"]),
    ("Linux", ["-c", "1", "-W", "2"]),
    ("Windows", ["-n", "1", "-w", "2000"]),
])
def test_ping_uses_platform_timeout_units(system, flags, monkeypatch):
    monkeypatch.setattr(collector, "_SYSTEM", system)
    run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout="time=5 ms"))
    monkeypatch.setattr(collector.subprocess, "run", run)

    assert collector.ping_host("127.0.0.1", timeout=2) == (True, 5.0)
    run.assert_called_once_with(
        ["ping", *flags, "127.0.0.1"], capture_output=True, text=True, timeout=4
    )


@pytest.mark.parametrize(("stdout", "expected"), [
    (
        "Reply from 192.0.2.1: Destination host unreachable.\r\n"
        "Packets: Sent = 1, Received = 1, Lost = 0 (0% loss),\r\n",
        (False, None),
    ),
    ("Reply from 192.0.2.1: TTL expired in transit.", (False, None)),
    ("Reply from 192.0.2.5: bytes=32 time<1ms TTL=64\r\n", (True, 1.0)),
    ("Antwort von 192.0.2.5: Bytes=32 Zeit=2ms TTL=64\r\n", (True, None)),
    ("Reply from ::1: time=2ms\r\n", (True, 2.0)),
])
def test_windows_ping_requires_an_echo_reply(stdout, expected, monkeypatch):
    monkeypatch.setattr(collector, "_SYSTEM", "Windows")
    monkeypatch.setattr(
        collector.subprocess, "run", Mock(return_value=subprocess.CompletedProcess([], 0, stdout=stdout))
    )
    assert collector.ping_host("192.0.2.5") == expected

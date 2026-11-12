"""Unit tests for the collector's ping output parsing (no network needed)."""
from app.collector import _TIME_RE


def test_parses_linux_ping():
    assert _TIME_RE.search("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.3 ms").group(1) == "12.3"


def test_parses_windows_ping():
    assert _TIME_RE.search("Reply from 1.1.1.1: bytes=32 time=14ms TTL=57").group(1) == "14"


def test_parses_sub_millisecond():
    assert _TIME_RE.search("time<1 ms").group(1) == "1"


def test_no_match_returns_none():
    assert _TIME_RE.search("Request timed out.") is None
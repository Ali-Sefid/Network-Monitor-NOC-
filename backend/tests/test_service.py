"""Tests for TCP service monitoring (local sockets, no external network)."""
import socket

import pytest

from app.collector import collect_target, tcp_check
from app.targets import validate_target


def _listener() -> socket.socket:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    return srv


def test_tcp_check_up_and_latency():
    srv = _listener()
    port = srv.getsockname()[1]
    try:
        up, latency = tcp_check("127.0.0.1", port, timeout=2)
        assert up is True
        assert latency is not None and latency >= 0
    finally:
        srv.close()


def test_tcp_check_down_on_closed_port():
    srv = _listener()
    port = srv.getsockname()[1]
    srv.close()  # guarantee nothing is listening -> connection refused
    up, latency = tcp_check("127.0.0.1", port, timeout=1)
    assert up is False
    assert latency is None


def test_collect_target_service_reports_port():
    srv = _listener()
    port = srv.getsockname()[1]
    try:
        sample = collect_target({"name": "svc", "type": "service", "address": "127.0.0.1", "port": port})
        assert sample["up"] is True
        assert sample["latency_ms"] is not None
        assert sample["extra"] == {"port": port}
    finally:
        srv.close()


def test_validate_service_defaults_port():
    t = validate_target({"name": "web", "type": "service", "address": "example.com"})
    assert t["port"] == 443


def test_validate_service_custom_port():
    t = validate_target({"name": "ssh", "type": "service", "address": "10.0.0.5", "port": 22})
    assert t["port"] == 22


def test_validate_service_rejects_bad_port():
    with pytest.raises(ValueError):
        validate_target({"name": "bad", "type": "service", "address": "h", "port": 70000})


def test_validate_service_requires_address():
    with pytest.raises(ValueError):
        validate_target({"name": "noaddr", "type": "service"})
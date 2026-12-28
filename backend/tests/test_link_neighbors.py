import struct
import subprocess

from app import link_neighbors, neighbor_discovery


MAC = bytes.fromhex("021122334455")
CDP_DEST = bytes.fromhex("01000ccccccc")
LLDP_DEST = bytes.fromhex("0180c200000e")


def cdp_tlv(kind: int, data: bytes) -> bytes:
    return struct.pack("!HH", kind, len(data) + 4) + data


def cdp_frame() -> bytes:
    addresses = bytes.fromhex("000000010101cc0004c0a80a02")
    data = (
        bytes.fromhex("aaaa0300000c200002b40000")
        + cdp_tlv(1, b"Cisco Lab")
        + cdp_tlv(3, b"Gi1/0/1")
        + cdp_tlv(6, b"Catalyst")
        + cdp_tlv(22, addresses)
    )
    return CDP_DEST + MAC + bytes.fromhex("8100000a") + len(data).to_bytes(2, "big") + data


def lldp_tlv(kind: int, data: bytes) -> bytes:
    return struct.pack("!H", kind << 9 | len(data)) + data


def lldp_frame() -> bytes:
    return (
        LLDP_DEST + MAC + bytes.fromhex("88cc")
        + lldp_tlv(1, b"\x04" + MAC)
        + lldp_tlv(2, b"\x05eth1")
        + lldp_tlv(3, b"\x00\x78")
        + lldp_tlv(5, b"Access switch")
        + lldp_tlv(8, bytes.fromhex("0501c0a80a02010000000100"))
        + lldp_tlv(0, b"")
    )


def test_parses_tagged_cisco_advertisement_and_lldp_management_address():
    cdp = link_neighbors.parse_frame(cdp_frame(), set())
    lldp = link_neighbors.parse_frame(lldp_frame(), set())
    assert cdp["identity"] == "Cisco Lab" and cdp["platform"] == "Catalyst"
    assert lldp["identity"] == "Access switch" and lldp["interface"] == "eth1"
    assert cdp["ip"] == lldp["ip"] == "192.168.10.2"
    assert cdp["protocols"] == ["CDP"] and lldp["protocols"] == ["LLDP"]
    assert link_neighbors.parse_frame(cdp_frame()[:-1], set()) is None
    assert link_neighbors.parse_frame(lldp_frame()[:-1], set()) is None
    assert link_neighbors.parse_frame(lldp_frame(), {"02:11:22:33:44:55"}) is None
    rows = neighbor_discovery._merge([cdp, lldp])
    assert len(rows) == 1 and rows[0]["protocols"] == ["CDP", "LLDP"]


def test_listener_uses_nonpromiscuous_filtered_capture_and_stops(monkeypatch):
    ethernet = cdp_frame()
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 2048, 1)
    capture = header + struct.pack("<IIII", 5, 0, len(ethernet), len(ethernet)) + ethernet
    events = []

    class Process:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def communicate(self, timeout=None):
            if timeout == link_neighbors.WAIT_SECONDS:
                raise subprocess.TimeoutExpired("tcpdump", timeout)
            return capture, b""

        def terminate(self):
            events.append("terminate")

    def open_process(args, **_):
        assert args[1:5] == ["-i", "lan0", "-y", "EN10MB"]
        assert "-p" in args
        assert args[-1].startswith("ether dst 01:00:0c:cc:cc:cc")
        return Process()

    monkeypatch.setattr(link_neighbors.shutil, "which", lambda _: "/usr/sbin/tcpdump")
    monkeypatch.setattr(link_neighbors.subprocess, "Popen", open_process)
    rows, warning = link_neighbors.listen("lan0", set())
    assert rows[0]["identity"] == "Cisco Lab" and not warning
    assert events == ["terminate"]

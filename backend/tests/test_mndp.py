import ipaddress
import socket
import struct
from types import SimpleNamespace

from fastapi.testclient import TestClient

from app import database as db, link_neighbors, mndp
from app.config import settings
from app.main import app


LAN = {"name": "lan0", "address": "192.168.10.2", "subnet": "192.168.10.0/24"}
NETWORK = ipaddress.IPv4Network(LAN["subnet"])
MAC = bytes.fromhex("021122334455")


def tlv(kind, data):
    return struct.pack("!HH", kind, len(data)) + data


def announcement(*fields):
    return b"\0\1\0\0" + tlv(1, MAC) + b"".join(tlv(kind, value) for kind, value in fields)


def test_announcement_with_identity_and_local_address():
    packet = announcement((5, b"Lab router"), (7, b"7.20"), (8, b"MikroTik"),
                          (12, b"RB5009"), (16, b"ether2"), (17, b"\xc0\xa8\x0a\x01"))
    assert mndp.parse_announcement(packet, "0.0.0.0", NETWORK) == {
        "identity": "Lab router", "version": "7.20", "platform": "MikroTik", "board": "RB5009",
        "interface": "ether2", "mac": "02:11:22:33:44:55", "ip": "192.168.10.1",
    }
    assert mndp.parse_announcement(announcement(), "0.0.0.0", NETWORK)["ip"] is None
    assert mndp.parse_announcement(packet[:-1], "192.168.10.1", NETWORK) is None
    assert mndp.parse_announcement(mndp.REQUEST, "192.168.10.1", NETWORK) is None


def test_only_connected_private_broadcast_networks_are_offered(monkeypatch):
    def address(ip, *, ptp=None):
        return SimpleNamespace(family=socket.AF_INET, address=ip, netmask="255.255.255.0", ptp=ptp)

    addresses = {"lan0": [address(LAN["address"])], "wan0": [address("8.8.8.8")],
                 "vpn0": [address("10.0.0.2", ptp="10.0.0.1")], "down0": [address("10.1.0.1")]}
    monkeypatch.setattr(mndp.psutil, "net_if_addrs", lambda: addresses)
    monkeypatch.setattr(mndp.psutil, "net_if_stats", lambda: {
        name: SimpleNamespace(isup=name != "down0") for name in addresses
    })
    assert mndp.interfaces() == [LAN]


def test_collect_filters_by_interface_and_sends_one_broadcast(monkeypatch):
    monkeypatch.setattr(mndp, "_PKTINFO", 8)
    monkeypatch.setattr(mndp.socket, "if_nametoindex", lambda name: 3)

    def reply(index, source, port=5678, packet=None):
        info = struct.pack("=I4s4s", index, bytes(4), bytes(4))
        return (packet or announcement((5, b"Router")), [(socket.IPPROTO_IP, 8, info)], 0, (source, port))

    replies = iter([
        reply(4, "192.168.10.1"), reply(3, "192.168.20.1"),
        reply(3, "192.168.10.1", port=1234), reply(3, LAN["address"]),
        reply(3, "0.0.0.0"), reply(3, "192.168.10.1"),
    ])
    sent = []

    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def setsockopt(self, *_):
            pass

        def bind(self, address):
            assert address == ("0.0.0.0", 5678)

        def settimeout(self, seconds):
            assert 0 < seconds <= mndp.WAIT_SECONDS

        def sendmsg(self, payloads, metadata, flags, destination):
            sent.append((payloads, metadata, flags, destination))

        def recvmsg(self, *_):
            return next(replies, None) or self.timeout()

        def timeout(self):
            raise TimeoutError

    monkeypatch.setattr(mndp.socket, "socket", lambda *_: FakeSocket())
    assert [row["ip"] for row in mndp.collect(LAN)] == ["192.168.10.1"]
    assert sent == [([bytes(4)], [(socket.IPPROTO_IP, 8, struct.pack(
        "=I4s4s", 3, socket.inet_aton(LAN["address"]), bytes(4),
    ))], 0, ("192.168.10.255", 5678))]


def test_api_requires_authorization_and_keeps_latest_result(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "neighbors.db"))
    monkeypatch.setattr(settings, "mndp_enabled", True)
    db.init_db()
    monkeypatch.setattr(mndp, "interfaces", lambda: [LAN])
    rows = [mndp.parse_announcement(announcement(), "192.168.10.1", NETWORK)]
    monkeypatch.setattr(mndp, "collect", lambda local: rows if local == LAN else [])
    monkeypatch.setattr(link_neighbors, "listen", lambda *_: ([], None))
    monkeypatch.setattr(link_neighbors, "available", lambda: False)
    client = TestClient(app)
    url = "/api/discovery/neighbors"
    payload = {"name": LAN["name"], "address": LAN["address"], "authorized": True}
    assert client.post(url, json={**payload, "authorized": False}).status_code == 422
    assert client.post(url, json={**payload, "address": "192.168.20.2"}).status_code == 422
    response = client.post(url, json=payload)
    assert response.status_code == 200 and response.json()["neighbors"] == [{**rows[0], "protocols": ["MNDP"]}]
    assert client.get(url).json() == {
        "enabled": True, "interfaces": [LAN], "listen_seconds": 8, "result": response.json(),
    }
    monkeypatch.setattr(settings, "mndp_enabled", False)
    assert client.post(url, json=payload).status_code == 422

"""Unit tests for bandwidth rate computation (pure functions, no DB/network)."""
from app.bandwidth import COUNTER32_MAX, interface_rates


def _sample(ts, interfaces, uptime=1000.0):
    return {"ts": ts, "up": 1, "extra": {"uptime_seconds": uptime, "interfaces": interfaces}}


def _iface(idx, in_oct, out_oct, name=None, status="up"):
    return {"index": idx, "name": name or f"if{idx}", "oper_status": status,
            "in_octets": in_oct, "out_octets": out_oct}


def test_basic_rate():
    # 125_000 bytes over 10 s = 100_000 bps in; 25_000 bytes = 20_000 bps out.
    samples = [
        _sample(0, [_iface(1, 1_000_000, 500_000)]),
        _sample(10, [_iface(1, 1_125_000, 525_000)]),
    ]
    out = interface_rates(samples)
    assert len(out) == 1
    pts = out[0]["points"]
    assert len(pts) == 1
    assert pts[0]["in_bps"] == 100_000.0
    assert pts[0]["out_bps"] == 20_000.0
    assert pts[0]["ts"] == 10


def test_counter_wrap():
    # Counter sits just below 2**32 then wraps to a small value.
    prev = COUNTER32_MAX - 1000
    cur = 9000  # wrapped: real delta = 10_000 bytes
    samples = [
        _sample(0, [_iface(1, prev, prev)]),
        _sample(10, [_iface(1, cur, cur)]),
    ]
    pts = interface_rates(samples)[0]["points"]
    assert pts[0]["in_bps"] == 8_000.0  # 10_000 * 8 / 10


def _iface64(idx, in64, out64, in32=None, out32=None):
    row = _iface(idx, in64 if in32 is None else in32, out64 if out32 is None else out32)
    row["in_octets_64"], row["out_octets_64"] = in64, out64
    return row


def test_64_bit_counters_survive_several_32_bit_wraps():
    """A gigabit link crosses 2**32 bytes in ~34 s, so one interval can hide several
    rollovers. The ifXTable counters are the only honest reading of that traffic."""
    total = 5_000_000_000                       # 1 Gbps for 40 s
    low = total % COUNTER32_MAX                 # what a 32-bit counter shows
    pts = interface_rates([
        _sample(0, [_iface64(1, 0, 0)]),
        _sample(40, [_iface64(1, total, total, in32=low, out32=low)]),
    ])[0]["points"]
    assert pts[0]["in_bps"] == 1_000_000_000.0
    plain = interface_rates([
        _sample(0, [_iface(1, 0, 0)]),
        _sample(40, [_iface(1, low, low)]),
    ])[0]["points"]
    assert plain[0]["in_bps"] < 200_000_000.0    # the same traffic, under-reported


def test_64_bit_decrease_is_a_reset_not_a_wrap():
    samples = [
        _sample(0, [_iface64(1, 9_000_000_000, 9_000_000_000)]),
        _sample(10, [_iface64(1, 1000, 1000)]),
    ]
    assert interface_rates(samples) == []


def test_reboot_skips_pair():
    # Uptime goes backwards -> device rebooted -> counters reset -> no rate.
    samples = [
        _sample(0, [_iface(1, 5_000_000, 5_000_000)], uptime=9000),
        _sample(10, [_iface(1, 100, 100)], uptime=5),
    ]
    assert interface_rates(samples) == []


def test_drop_larger_than_counter_space_is_dropped():
    # A drop bigger than one full 32-bit space is not a single wrap -> unusable.
    big = COUNTER32_MAX + 5_000_000
    samples = [
        _sample(0, [_iface(1, big, big)]),
        _sample(10, [_iface(1, 0, 0)]),
    ]
    assert interface_rates(samples) == []


def test_missing_interface_skipped():
    samples = [
        _sample(0, [_iface(1, 0, 0), _iface(2, 0, 0)]),
        _sample(10, [_iface(1, 125_000, 0)]),  # if2 disappears this poll
    ]
    out = interface_rates(samples)
    assert [i["index"] for i in out] == [1]


def test_down_sample_has_no_counters():
    samples = [
        _sample(0, [_iface(1, 0, 0)]),
        {"ts": 10, "up": 0, "extra": None},
        _sample(20, [_iface(1, 250_000, 0)]),
    ]
    out = interface_rates(samples)
    # The down sample has no counters, so it breaks both adjacent pairs -> a gap.
    assert out == []


def test_single_sample_empty():
    assert interface_rates([_sample(0, [_iface(1, 0, 0)])]) == []


def test_multiple_interfaces_sorted():
    samples = [
        _sample(0, [_iface(2, 0, 0), _iface(1, 0, 0)]),
        _sample(10, [_iface(2, 125_000, 0), _iface(1, 125_000, 0)]),
    ]
    out = interface_rates(samples)
    assert [i["index"] for i in out] == [1, 2]


def test_zero_dt_skipped():
    samples = [
        _sample(5, [_iface(1, 0, 0)]),
        _sample(5, [_iface(1, 125_000, 0)]),
    ]
    assert interface_rates(samples) == []
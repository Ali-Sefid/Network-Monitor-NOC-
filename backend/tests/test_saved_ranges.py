"""Tests for the operator-editable saved range list (the Discovery presets)."""
import pytest

from app import database as db
from app import ranges
from app.config import settings


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "ranges.db"))
    db.init_db()
    yield


# --- normalization ----------------------------------------------------------

def test_normalize_canonicalises_host_bits():
    r = ranges.normalize({"cidr": "192.168.200.37/24"})
    assert r["cidr"] == "192.168.200.0/24"
    assert r["hosts"] == 254 and r["private"] is True
    assert r["id"] and r["label"] == ""


def test_host_counts_match_the_sweep():
    assert ranges.normalize({"cidr": "10.0.0.0/22"})["hosts"] == 1022
    assert ranges.normalize({"cidr": "10.0.0.0/30"})["hosts"] == 2
    assert ranges.normalize({"cidr": "10.0.0.1/31"})["hosts"] == 2
    assert ranges.normalize({"cidr": "10.0.0.1/32"})["hosts"] == 1


def test_public_ranges_are_flagged_but_allowed():
    # Saving is bookmarking, not scanning: authorization is enforced at sweep time.
    r = ranges.normalize({"cidr": "8.8.8.0/24"})
    assert r["private"] is False and r["cidr"] == "8.8.8.0/24"


def test_label_is_trimmed_and_truncated():
    r = ranges.normalize({"cidr": "10.0.0.0/24", "label": "  " + "x" * 90 + "  "})
    assert len(r["label"]) == ranges.MAX_LABEL


@pytest.mark.parametrize("cidr", ["", "   ", "not-a-cidr", "10.0.0.256/24",
                                  "10.0.0.0/33", "10.0.0.0/8", "2001:db8::/64"])
def test_invalid_ranges_are_rejected(cidr):
    with pytest.raises(ValueError):
        ranges.normalize({"cidr": cidr})


def test_bare_address_is_saved_as_a_single_host():
    # The sweep's CIDR box accepts a bare address, so the preset list must too.
    r = ranges.normalize({"cidr": "192.168.200.5"})
    assert r["cidr"] == "192.168.200.5/32" and r["hosts"] == 1


def test_keeps_a_caller_supplied_id():
    assert ranges.normalize({"id": "abc123", "cidr": "10.0.0.0/24"})["id"] == "abc123"


# --- defaults + storage -----------------------------------------------------

def test_first_read_seeds_the_defaults_with_stable_ids(temp_db):
    first = ranges.get_ranges()
    assert [r["cidr"] for r in first] == list(ranges.DEFAULT_RANGES)
    assert all(r["id"] for r in first)
    assert ranges.get_ranges() == first          # ids do not churn on every read
    assert db.get_saved_ranges() == first


def test_save_replaces_the_whole_list_in_order(temp_db):
    ranges.get_ranges()
    saved = ranges.save_ranges([
        {"cidr": "192.168.200.0/24", "label": "Company LAN"},
        {"cidr": "10.10.0.0/24", "label": "Lab"},
    ])
    assert [r["cidr"] for r in saved] == ["192.168.200.0/24", "10.10.0.0/24"]
    assert [r["label"] for r in ranges.get_ranges()] == ["Company LAN", "Lab"]
    assert len({r["id"] for r in saved}) == 2


def test_reorder_persists(temp_db):
    saved = ranges.get_ranges()
    reordered = [saved[2], saved[0], saved[1], saved[3]]
    ranges.save_ranges(reordered)
    assert [r["cidr"] for r in ranges.get_ranges()] == [r["cidr"] for r in reordered]


def test_edit_in_place_keeps_the_id(temp_db):
    original = ranges.get_ranges()[0]
    ranges.save_ranges([{**original, "cidr": "192.168.200.0/24", "label": "HQ"}])
    got = ranges.get_ranges()
    assert got[0]["id"] == original["id"]
    assert got[0]["cidr"] == "192.168.200.0/24" and got[0]["label"] == "HQ"


def test_delete_every_range_is_allowed_and_stays_empty(temp_db):
    ranges.save_ranges([])
    assert ranges.get_ranges() == []             # empty must not re-seed the defaults
    assert ranges.get_ranges() == []


def test_the_seed_never_overwrites_a_saved_list(temp_db):
    assert db.seed_saved_ranges([{"cidr": "10.0.0.0/24"}]) is True
    assert db.seed_saved_ranges([{"cidr": "10.9.9.0/24"}]) is False
    assert [r["cidr"] for r in db.get_saved_ranges()] == ["10.0.0.0/24"]


def test_a_seed_cannot_overwrite_a_concurrent_first_save(temp_db, monkeypatch):
    """Two sessions opening Discover on a fresh install both see "nothing saved"; the
    defaults must not be written over the list the other one has just typed."""
    real_get = db.get_saved_ranges
    other = [{"id": "x", "label": "HQ", "cidr": "192.168.200.0/24", "hosts": 254, "private": True}]

    def racy():
        value = real_get()
        if value is None and not racy.fired:
            racy.fired = True
            db.set_saved_ranges(other)   # lands after this reader looked, before it seeds
            return None                  # the stale answer the reader already has
        return value

    racy.fired = False
    monkeypatch.setattr(db, "get_saved_ranges", racy)
    assert [r["cidr"] for r in ranges.get_ranges()] == ["192.168.200.0/24"]


def test_duplicate_cidr_is_rejected_even_in_another_form(temp_db):
    with pytest.raises(ValueError, match="already saved"):
        ranges.save_ranges([{"cidr": "10.0.0.0/24"}, {"cidr": "10.0.0.77/24"}])


def test_invalid_entry_names_its_position(temp_db):
    with pytest.raises(ValueError, match="Range #2"):
        ranges.save_ranges([{"cidr": "10.0.0.0/24"}, {"cidr": "nope"}])
    assert [r["cidr"] for r in ranges.get_ranges()] == list(ranges.DEFAULT_RANGES)


def test_duplicate_ids_are_reissued(temp_db):
    saved = ranges.save_ranges([{"id": "same", "cidr": "10.0.0.0/24"},
                                {"id": "same", "cidr": "10.1.0.0/24"}])
    assert saved[0]["id"] != saved[1]["id"]


def test_cap_on_saved_ranges(temp_db):
    entries = [{"cidr": f"10.0.{i}.0/24"} for i in range(ranges.MAX_RANGES + 1)]
    with pytest.raises(ValueError, match="Too many"):
        ranges.save_ranges(entries)
    assert len(ranges.save_ranges(entries[:ranges.MAX_RANGES])) == ranges.MAX_RANGES


def test_non_list_payload_is_rejected(temp_db):
    with pytest.raises(ValueError):
        ranges.save_ranges({"cidr": "10.0.0.0/24"})
    with pytest.raises(ValueError, match="not an object"):
        ranges.save_ranges(["10.0.0.0/24"])


def test_a_corrupt_row_does_not_break_the_list(temp_db):
    db.set_saved_ranges([{"cidr": "10.0.0.0/24"}, "junk", {"cidr": "broken"},
                         {"cidr": "10.0.0.9/24"}, {"cidr": "10.1.0.0/24"}])
    got = ranges.get_ranges()
    assert [r["cidr"] for r in got] == ["10.0.0.0/24", "10.1.0.0/24"]  # junk + dupe dropped


def test_unreadable_blob_falls_back_to_the_defaults(temp_db):
    with db.get_conn() as conn:
        conn.execute("INSERT INTO settings(key,value) VALUES('discovery_ranges','{not json')")
    assert [r["cidr"] for r in ranges.get_ranges()] == list(ranges.DEFAULT_RANGES)


# --- API --------------------------------------------------------------------

def test_api_round_trip(temp_db):
    from fastapi.testclient import TestClient

    from app.main import app
    client = TestClient(app)  # no context manager: keep the collector stopped
    seeded = client.get("/api/discovery/ranges").json()["ranges"]
    assert [r["cidr"] for r in seeded] == list(ranges.DEFAULT_RANGES)

    payload = {"ranges": [{"cidr": "192.168.200.5/24", "label": "Company LAN"},
                          {"cidr": "8.8.8.0/24"}]}
    r = client.put("/api/discovery/ranges", json=payload)
    assert r.status_code == 200
    saved = r.json()["ranges"]
    assert saved[0]["cidr"] == "192.168.200.0/24" and saved[0]["hosts"] == 254
    assert saved[1]["private"] is False
    assert client.get("/api/discovery/ranges").json()["ranges"] == saved


def test_api_rejects_bad_input(temp_db):
    from fastapi.testclient import TestClient

    from app.main import app
    client = TestClient(app)
    for body in [{"ranges": [{"cidr": "10.0.0.0/8"}]},
                 {"ranges": [{"cidr": "10.0.0.0/24"}, {"cidr": "10.0.0.1/24"}]},
                 {"ranges": [{"cidr": "2001:db8::/64"}]}]:
        assert client.put("/api/discovery/ranges", json=body).status_code == 422
    assert client.put("/api/discovery/ranges", json={"ranges": "nope"}).status_code == 422
    assert client.put("/api/discovery/ranges", json={}).status_code == 422


# --- two operators editing at once ------------------------------------------
#
# The whole list is replaced on every edit, so a second session saving a list it
# read before the first session's write must not silently erase those changes.

def test_revision_advances_on_every_write(temp_db):
    ranges.get_ranges()
    first = ranges.get_revision()
    ranges.save_ranges([{"cidr": "10.0.0.0/24"}], first)
    second = ranges.get_revision()
    assert second > first
    ranges.save_ranges([], second)
    assert ranges.get_revision() > second


def test_stale_write_is_refused_and_keeps_the_other_session_work(temp_db):
    base = ranges.get_revision()
    ranges.save_ranges([{"cidr": "192.168.200.0/24", "label": "Theirs"}], base)
    with pytest.raises(ranges.StaleRangesError):
        ranges.save_ranges([{"cidr": "10.9.0.0/24", "label": "Mine"}], base)
    assert [r["label"] for r in ranges.get_ranges()] == ["Theirs"]


def test_write_without_a_revision_is_unconditional(temp_db):
    ranges.get_ranges()
    ranges.save_ranges([{"cidr": "10.0.0.0/24"}])
    assert [r["cidr"] for r in ranges.get_ranges()] == ["10.0.0.0/24"]


def test_api_conflict_returns_409_and_the_current_list(temp_db):
    from fastapi.testclient import TestClient

    from app.main import app
    client = TestClient(app)
    base = client.get("/api/discovery/ranges").json()["rev"]
    mine = {"ranges": [{"cidr": "10.9.0.0/24"}], "base_rev": base}
    theirs = client.put("/api/discovery/ranges",
                        json={"ranges": [{"cidr": "192.168.200.0/24"}], "base_rev": base})
    assert theirs.status_code == 200
    conflict = client.put("/api/discovery/ranges", json=mine)
    assert conflict.status_code == 409
    assert "Another session" in conflict.json()["detail"]
    assert client.get("/api/discovery/ranges").json()["ranges"] == theirs.json()["ranges"]
    # Retrying with the fresh revision succeeds.
    fresh = client.get("/api/discovery/ranges").json()["rev"]
    assert client.put("/api/discovery/ranges", json={**mine, "base_rev": fresh}).status_code == 200
"""Scorer buffering, reader cursor handling and intel parsing, using a fake Elasticsearch."""

from datetime import UTC, datetime, timedelta

from sentinel.features import DnsEvent
from sentinel.ingest.reader import IncrementalReader, MemoryCursorStore
from sentinel.intel.loader import parse_hostfile
from sentinel.models.scorer import WindowBuffer

T0 = datetime(2026, 11, 26, 14, 0, tzinfo=UTC)


def test_window_buffer_releases_only_closed_windows():
    buf = WindowBuffer(seconds=60, lateness=20)
    buf.add(DnsEvent(T0 + timedelta(seconds=10), "10.10.10.20", "a.com"))
    buf.add(DnsEvent(T0 + timedelta(seconds=70), "10.10.10.20", "a.com"))
    assert buf.pop_closed(T0 + timedelta(seconds=75)) == {}  # first window ends 60, +20 lateness
    closed = buf.pop_closed(T0 + timedelta(seconds=81))
    assert len(closed) == 1 and len(buf) == 1
    assert next(iter(closed)).start == T0


class FakeES:
    """Mimics PIT + search_after over docs sorted by (ingested, shard_doc)."""

    def __init__(self, docs):
        self.docs = docs  # list of (id, ingested_iso)

    def open_point_in_time(self, **_):
        return {"id": "pit"}

    def close_point_in_time(self, **_):
        pass

    def search(self, query, size, search_after=None, **_):
        gte = query["bool"]["filter"][0]["range"]["event.ingested"]["gte"]
        rows = [(ts, i, _id) for i, (_id, ts) in enumerate(self.docs) if ts >= gte]
        rows.sort()
        if search_after:
            rows = [r for r in rows if (r[0], r[1]) > tuple(search_after)]
        hits = [
            {"_id": _id, "_index": "x", "_source": {}, "sort": [ts, i]}
            for ts, i, _id in rows[:size]
        ]
        return {"pit_id": "pit", "hits": {"hits": hits}}


def test_reader_pages_and_resumes_without_duplicates():
    docs = [
        ("a", "2026-11-26T14:00:01"),
        ("b", "2026-11-26T14:00:02"),
        ("c", "2026-11-26T14:00:02"),
        ("d", "2026-11-26T14:00:03"),
    ]
    es = FakeES(docs[:3])
    store = MemoryCursorStore()
    reader = IncrementalReader(es, "t", "idx", store, page_size=2, start_from="2026-11-26T14:00:00")
    assert [h["_id"] for h in reader.poll()] == ["a", "b", "c"]
    assert store.load("t") == "2026-11-26T14:00:02"

    # Nothing new: the boundary docs (b, c) must not be returned again
    assert reader.poll() == []
    # A late doc with the same ingest timestamp as the boundary, plus a newer one
    es.docs = docs[:3] + [("c2", "2026-11-26T14:00:02")] + docs[3:]
    assert [h["_id"] for h in reader.poll()] == ["c2", "d"]
    assert reader.poll() == []


def test_parse_hostfile_formats():
    lines = [
        "# URLhaus",
        "127.0.0.1\tevil.example.com",
        "0.0.0.0 bad.test  # comment",
        "plain.example.",
        "198.51.100.7",
        "",
        "127.0.0.1 localhost",
    ]
    assert parse_hostfile(lines) == {
        ("evil.example.com", "domain"),
        ("bad.test", "domain"),
        ("plain.example", "domain"),
        ("198.51.100.7", "ip"),
    }


def test_intel_parent_matching():
    from sentinel.intel.loader import match_domain, parent_domains

    assert parent_domains("A.b.Evil.lab.") == ["a.b.evil.lab", "b.evil.lab", "evil.lab"]
    assert parent_domains("localhost") == []
    listed = {"evil.lab": ("lab", None), "x.example.com": ("feed", None)}
    assert match_domain("data.t.evil.lab", listed) == "evil.lab"
    assert match_domain("evil.lab", listed) == "evil.lab"
    assert match_domain("notevil.lab", listed) is None
    assert match_domain("y.x.example.com", listed) == "x.example.com"
    assert match_domain("example.com", listed) is None

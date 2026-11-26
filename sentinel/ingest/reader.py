"""Incremental ("tailing") reader over Elasticsearch indices.

It tails on `event.ingested` (date_nanos, set by every ingest pipeline), not `@timestamp`.
Filebeat can deliver late, but ingest time only moves forward, so tailing on it never
skips documents that arrive late.

Each poll opens a point-in-time and pages with search_after over
[event.ingested, _shard_doc], so a burst of thousands of documents with the same
timestamp is still paged correctly. The next poll uses `gte` on the last timestamp.
IDs already seen at that exact timestamp are skipped, so boundary docs aren't processed twice.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, Protocol

from elasticsearch import Elasticsearch


class CursorStore(Protocol):
    def load(self, name: str) -> str | None: ...
    def save(self, name: str, cursor: str) -> None: ...


class MemoryCursorStore:
    def __init__(self) -> None:
        self._data: dict[str, str] = {}

    def load(self, name: str) -> str | None:
        return self._data.get(name)

    def save(self, name: str, cursor: str) -> None:
        self._data[name] = cursor


class PgCursorStore:
    """Persists cursors in the `service_state` table so services resume after restart."""

    def __init__(self, conn) -> None:
        self.conn = conn

    def load(self, name: str) -> str | None:
        row = self.conn.execute(
            "SELECT cursor FROM service_state WHERE name = %s", (name,)
        ).fetchone()
        return row["cursor"] if row else None

    def save(self, name: str, cursor: str) -> None:
        self.conn.execute(
            """INSERT INTO service_state (name, cursor) VALUES (%s, %s)
               ON CONFLICT (name) DO UPDATE SET cursor = EXCLUDED.cursor, updated_at = now()""",
            (name, cursor),
        )


@dataclass
class IncrementalReader:
    es: Elasticsearch
    name: str  # consumer name, key in the cursor store
    index: str  # e.g. "sentinel-raw-zeek-dns-*"
    store: CursorStore
    filters: list[dict[str, Any]] = field(default_factory=list)
    source_includes: list[str] | None = None
    page_size: int = 2000
    start_from: str = "now-5m"  # where a brand-new consumer starts
    _boundary_ids: set[str] = field(default_factory=set, init=False)

    def poll(self, max_docs: int = 50_000) -> list[dict[str, Any]]:
        """Return new documents (each with `_id`, `_index` and `_source`) in ingest order."""
        return list(self._iter(max_docs))

    def _iter(self, max_docs: int) -> Iterator[dict[str, Any]]:
        cursor = self.store.load(self.name) or self.start_from
        query = {
            "bool": {
                "filter": [{"range": {"event.ingested": {"gte": cursor}}}, *self.filters],
            }
        }
        pit = self.es.open_point_in_time(
            index=self.index, keep_alive="1m", ignore_unavailable=True
        )["id"]
        last_ts: str | None = None
        last_ids: set[str] = set()
        emitted = 0
        search_after = None
        try:
            while emitted < max_docs:
                kwargs: dict[str, Any] = dict(
                    pit={"id": pit, "keep_alive": "1m"},
                    query=query,
                    size=min(self.page_size, max_docs - emitted),
                    sort=[
                        {
                            "event.ingested": {
                                "order": "asc",
                                "format": "strict_date_optional_time_nanos",
                            }
                        },
                        {"_shard_doc": "asc"},
                    ],
                    track_total_hits=False,
                )
                if self.source_includes is not None:
                    kwargs["source_includes"] = self.source_includes
                if search_after is not None:
                    kwargs["search_after"] = search_after
                resp = self.es.search(**kwargs)
                pit = resp.get("pit_id", pit)
                hits = resp["hits"]["hits"]
                if not hits:
                    break
                for h in hits:
                    ts = h["sort"][0]
                    if ts == cursor and h["_id"] in self._boundary_ids:
                        continue
                    if ts != last_ts:
                        last_ts, last_ids = ts, set()
                    last_ids.add(h["_id"])
                    emitted += 1
                    yield h
                search_after = hits[-1]["sort"]
        finally:
            self.es.close_point_in_time(id=pit)

        if last_ts is not None:
            # Keep the previous boundary ids too if the cursor did not move
            self._boundary_ids = (self._boundary_ids | last_ids) if last_ts == cursor else last_ids
            self.store.save(self.name, last_ts)

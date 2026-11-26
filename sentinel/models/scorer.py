"""Live scoring: tail DNS events and write anomaly documents to `sentinel-anomalies-*`.

- Domain classifier: every new query name is scored once and cached. Only names at or
  above the threshold are written.
- Window model: events are buffered per (client, window). A window is scored once it is
  closed: its end has passed by more than `lateness` seconds, which allows for Filebeat
  delay. All window scores are written, so Kibana can show the score over time.
"""

from __future__ import annotations

import logging
from collections import OrderedDict, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import numpy as np
from elasticsearch import Elasticsearch, helpers

from sentinel.features.events import doc_to_event
from sentinel.features.window import (
    WINDOW_FEATURE_NAMES,
    DnsEvent,
    WindowKey,
    top_registered,
    window_features,
    window_start,
)
from sentinel.models import domain_model
from sentinel.models.registry import ModelBundle

log = logging.getLogger(__name__)


def anomalies_index(ts: datetime) -> str:
    return f"sentinel-anomalies-{ts:%Y.%m.%d}"


@dataclass
class WindowBuffer:
    seconds: int = 60
    lateness: int = 20
    _buf: dict[WindowKey, list[DnsEvent]] = field(default_factory=lambda: defaultdict(list))

    def add(self, ev: DnsEvent) -> None:
        start = window_start(ev.ts, self.seconds)
        self._buf[WindowKey(ev.src_ip, start, start + timedelta(seconds=self.seconds))].append(ev)

    def pop_closed(self, now: datetime) -> dict[WindowKey, list[DnsEvent]]:
        cutoff = now - timedelta(seconds=self.lateness)
        closed = {k: v for k, v in self._buf.items() if k.end <= cutoff}
        for k in closed:
            del self._buf[k]
        return closed

    def __len__(self) -> int:
        return len(self._buf)


class _LRU(OrderedDict):
    def __init__(self, maxsize: int) -> None:
        super().__init__()
        self.maxsize = maxsize

    def put(self, k, v) -> None:
        self[k] = v
        self.move_to_end(k)
        if len(self) > self.maxsize:
            self.popitem(last=False)


@dataclass
class Scorer:
    es: Elasticsearch
    window_bundle: ModelBundle | None
    domain_bundle: ModelBundle | None
    seconds: int = 60
    lateness: int = 20
    buffer: WindowBuffer = field(init=False)
    _domain_cache: _LRU = field(default_factory=lambda: _LRU(200_000), init=False)

    def __post_init__(self) -> None:
        self.buffer = WindowBuffer(self.seconds, self.lateness)

    # -- domain classifier ------------------------------------------------------
    def _score_domains(self, hits: list[tuple[dict, DnsEvent]]) -> list[dict]:
        b = self.domain_bundle
        if b is None:
            return []
        new = {(e.qname, e.registered_domain) for _, e in hits if e.qname not in self._domain_cache}
        if new:
            names, regs = zip(*new, strict=True)
            for name, p in zip(names, domain_model.score(b, list(names), list(regs)), strict=True):
                self._domain_cache.put(name, float(p))
        docs, seen = [], set()
        for h, e in hits:
            p = self._domain_cache.get(e.qname, 0.0)
            # One doc per (client, name) per poll is enough for correlation
            if p < b.threshold or (e.src_ip, e.qname) in seen:
                continue
            seen.add((e.src_ip, e.qname))
            docs.append(
                {
                    "_index": anomalies_index(e.ts),
                    "@timestamp": e.ts.isoformat(),
                    "detector": b.name,
                    "model_version": b.version,
                    "kind": "query",
                    "score": round(p, 4),
                    "threshold": round(b.threshold, 4),
                    "is_anomaly": True,
                    "source": {"ip": e.src_ip},
                    "dns": {
                        "question": {
                            "name": e.qname,
                            "registered_domain": e.registered_domain,
                            "type": e.qtype,
                        }
                    },
                    "raw_ref": f"{h['_index']}/{h['_id']}",
                }
            )
        return docs

    # -- window model -------------------------------------------------------------
    def _score_windows(self, now: datetime) -> list[dict]:
        closed = self.buffer.pop_closed(now)
        b = self.window_bundle
        if not closed or b is None:
            return []
        keys = list(closed)
        feats = [window_features(closed[k], self.seconds) for k in keys]
        x = np.asarray([[f[n] for n in WINDOW_FEATURE_NAMES] for f in feats], dtype=float)
        scores = b.estimator.score(x)
        docs = []
        for k, f, s in zip(keys, feats, scores, strict=True):
            docs.append(
                {
                    "_index": anomalies_index(k.start),
                    "@timestamp": k.end.isoformat(),
                    "detector": b.name,
                    "model_version": b.version,
                    "kind": "window",
                    "score": round(float(s), 4),
                    "threshold": round(b.threshold, 4),
                    "is_anomaly": bool(s >= b.threshold),
                    "source": {"ip": k.src_ip},
                    "dns": {"question": {"registered_domain": top_registered(closed[k])}},
                    "window": {"start": k.start.isoformat(), "end": k.end.isoformat()},
                    "features": {n: round(v, 4) for n, v in f.items()},
                }
            )
        return docs

    def process(self, hits: list[dict], now: datetime | None = None) -> int:
        """Score a batch of raw ES hits. Returns the number of anomaly docs written."""
        now = now or datetime.now(UTC)
        parsed = []
        for h in hits:
            ev = doc_to_event(h["_source"])
            if ev:
                parsed.append((h, ev))
                self.buffer.add(ev)
        docs = self._score_domains(parsed) + self._score_windows(now)
        ingested = now.isoformat()
        for d in docs:
            d["event"] = {"ingested": ingested}
        if docs:
            helpers.bulk(self.es, docs, chunk_size=1000)
        return len(docs)


def build_reader_filters() -> list[dict]:
    # Only answered or attempted queries with a name (Zeek also logs malformed DNS)
    return [{"exists": {"field": "dns.question.name"}}]

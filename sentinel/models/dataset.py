"""Build labeled training/evaluation datasets.

Labels come from `attack_runs` (ground truth). A window or query is labeled as an attack
when its source IP ran a scenario that overlapped it in time. Everything else in the time
range is labeled benign.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd
from elasticsearch import Elasticsearch

from sentinel.features.events import DNS_SOURCE_FIELDS, doc_to_event
from sentinel.features.window import (
    WINDOW_FEATURE_NAMES,
    DnsEvent,
    group_windows,
    top_registered,
    window_features,
)

DNS_INDEX = "sentinel-raw-zeek-dns-*"


@dataclass(frozen=True)
class AttackRun:
    id: int
    technique: str
    src_ip: str
    started_at: datetime
    ended_at: datetime


def load_attack_runs(conn, start: datetime, end: datetime, grace: timedelta) -> list[AttackRun]:
    rows = conn.execute(
        """SELECT id, technique, host(src_ip) AS src_ip, started_at,
                  COALESCE(ended_at, now()) AS ended_at
           FROM attack_runs
           WHERE started_at <= %s AND COALESCE(ended_at, now()) + %s >= %s""",
        (end, grace, start),
    ).fetchall()
    return [
        AttackRun(r["id"], r["technique"], r["src_ip"], r["started_at"], r["ended_at"] + grace)
        for r in rows
    ]


def label_for(
    src_ip: str, start: datetime, end: datetime, runs: list[AttackRun]
) -> tuple[int, str]:
    for r in runs:
        if r.src_ip == src_ip and r.started_at < end and start < r.ended_at:
            return 1, r.technique
    return 0, "benign"


def scan_dns_events(
    es: Elasticsearch, start: datetime, end: datetime, sources: list[str] | None = None
) -> Iterator[DnsEvent]:
    """All DNS events by @timestamp in [start, end), using a point-in-time."""
    flt = [{"range": {"@timestamp": {"gte": start.isoformat(), "lt": end.isoformat()}}}]
    if sources:
        flt.append({"terms": {"source.ip": sources}})
    pit = es.open_point_in_time(index=DNS_INDEX, keep_alive="2m", ignore_unavailable=True)["id"]
    search_after = None
    try:
        while True:
            kw = dict(
                pit={"id": pit, "keep_alive": "2m"},
                size=5000,
                query={"bool": {"filter": flt}},
                source_includes=DNS_SOURCE_FIELDS,
                sort=[{"@timestamp": "asc"}, {"_shard_doc": "asc"}],
                track_total_hits=False,
            )
            if search_after:
                kw["search_after"] = search_after
            resp = es.search(**kw)
            pit = resp.get("pit_id", pit)
            hits = resp["hits"]["hits"]
            if not hits:
                return
            for h in hits:
                ev = doc_to_event(h["_source"])
                if ev:
                    yield ev
            search_after = hits[-1]["sort"]
    finally:
        es.close_point_in_time(id=pit)


def build_window_dataset(
    events: list[DnsEvent], runs: list[AttackRun], seconds: int = 60
) -> pd.DataFrame:
    rows = []
    for key, evs in group_windows(events, seconds).items():
        label, technique = label_for(key.src_ip, key.start, key.end, runs)
        rows.append(
            {
                "src_ip": key.src_ip,
                "window_start": key.start,
                "window_end": key.end,
                "top_registered": top_registered(evs),
                **window_features(evs, seconds),
                "label": label,
                "technique": technique,
            }
        )
    cols = [
        "src_ip",
        "window_start",
        "window_end",
        "top_registered",
        *WINDOW_FEATURE_NAMES,
        "label",
        "technique",
    ]
    return pd.DataFrame(rows, columns=cols)


def build_query_dataset(events: list[DnsEvent], runs: list[AttackRun]) -> pd.DataFrame:
    rows = []
    for e in events:
        label, technique = label_for(e.src_ip, e.ts, e.ts + timedelta(microseconds=1), runs)
        rows.append(
            {
                "ts": e.ts,
                "src_ip": e.src_ip,
                "qname": e.qname,
                "registered_domain": e.registered_domain,
                "qtype": e.qtype,
                "rcode": e.rcode,
                "label": label,
                "technique": technique,
            }
        )
    df = pd.DataFrame(rows)
    return df


def load_domain_list(path: Path, label: int, limit: int | None = None) -> pd.DataFrame:
    """Read a domain list: one name per line, or a CSV like Tranco's `rank,domain`.

    Blank lines, comments and IP addresses are skipped.
    """
    names: list[str] = []
    with path.open(encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            name = line.split(",")[-1].split()[0].strip().lower().rstrip(".")
            try:
                ipaddress.ip_address(name)
                continue
            except ValueError:
                pass
            if "." in name:
                names.append(name)
            if limit and len(names) >= limit:
                break
    return pd.DataFrame({"qname": names, "label": label})

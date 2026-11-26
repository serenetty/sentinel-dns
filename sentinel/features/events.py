"""Convert Elasticsearch `sentinel-raw-*` DNS documents into DnsEvent."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sentinel.features.window import DnsEvent

# Fields the scorer needs from ES (keeps responses small)
DNS_SOURCE_FIELDS = [
    "@timestamp",
    "source.ip",
    "dns.question.name",
    "dns.question.type",
    "dns.question.registered_domain",
    "dns.response_code",
]


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def doc_to_event(source: dict[str, Any]) -> DnsEvent | None:
    """Return None for documents that are not usable DNS queries."""
    dns = source.get("dns") or {}
    q = dns.get("question") or {}
    name = q.get("name")
    src = (source.get("source") or {}).get("ip")
    ts = source.get("@timestamp")
    if not (name and src and ts):
        return None
    return DnsEvent(
        ts=parse_ts(ts),
        src_ip=src,
        qname=name,
        qtype=q.get("type") or "A",
        # Zeek leaves rcode empty for unanswered queries (timeouts)
        rcode=dns.get("response_code") or "NOANSWER",
        registered_domain=q.get("registered_domain"),
    )

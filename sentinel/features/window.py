"""Per-client behavioral features over fixed time windows.

Single queries can look innocent, while the *behavior* of a client over a minute often
does not:
- tunneling shows as many unique subdomains under one parent, TXT/NULL records and big payloads
- water-torture shows as random subdomains with a high NXDOMAIN ratio
- floods show as a high rate
- beaconing shows as very regular inter-arrival times
"""

from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

from sentinel.features.domain import shannon_entropy, split_registered

WINDOW_FEATURE_NAMES: tuple[str, ...] = (
    "query_count",
    "query_rate",
    "unique_qnames",
    "unique_qname_ratio",
    "unique_registered",
    "max_subdomains_per_registered",
    "top_registered_share",
    "nxdomain_ratio",
    "servfail_ratio",
    "txt_ratio",
    "null_any_ratio",
    "aaaa_a_ratio",
    "mean_qname_len",
    "max_qname_len",
    "mean_sub_entropy",
    "iat_mean",
    "iat_cv",
)

RARE_TYPES = frozenset({"NULL", "ANY", "*", "CNAME", "SRV"})


@dataclass(frozen=True)
class DnsEvent:
    ts: datetime
    src_ip: str
    qname: str
    qtype: str = "A"
    rcode: str = "NOERROR"
    registered_domain: str | None = None


@dataclass(frozen=True)
class WindowKey:
    src_ip: str
    start: datetime
    end: datetime


def window_start(ts: datetime, seconds: int) -> datetime:
    epoch = ts.timestamp()
    return datetime.fromtimestamp(epoch - (epoch % seconds), tz=ts.tzinfo)


def group_windows(events: Iterable[DnsEvent], seconds: int = 60) -> dict[WindowKey, list[DnsEvent]]:
    """Bucket events into tumbling windows per source IP."""
    out: dict[WindowKey, list[DnsEvent]] = defaultdict(list)
    for ev in events:
        start = window_start(ev.ts, seconds)
        out[WindowKey(ev.src_ip, start, start + timedelta(seconds=seconds))].append(ev)
    return out


def _safe_div(a: float, b: float) -> float:
    return a / b if b else 0.0


def window_features(events: list[DnsEvent], seconds: int = 60) -> dict[str, float]:
    """Features for one client's events within one window (order does not matter)."""
    n = len(events)
    if n == 0:
        return dict.fromkeys(WINDOW_FEATURE_NAMES, 0.0)

    evs = sorted(events, key=lambda e: e.ts)
    qnames = [e.qname.lower().rstrip(".") for e in evs]
    splits = [split_registered(q, e.registered_domain) for q, e in zip(qnames, evs, strict=True)]
    subs_by_reg: dict[str, set[str]] = defaultdict(set)
    for sub, reg in splits:
        subs_by_reg[reg].add(sub)
    reg_counts = Counter(reg for _, reg in splits)
    rcodes = Counter(e.rcode.upper() for e in evs)
    qtypes = Counter(e.qtype.upper() for e in evs)

    iats = [(b.ts - a.ts).total_seconds() for a, b in zip(evs, evs[1:], strict=False)]
    iat_mean = statistics.fmean(iats) if iats else 0.0
    iat_cv = _safe_div(statistics.pstdev(iats), iat_mean) if len(iats) > 1 else 0.0

    unique = len(set(qnames))
    return {
        "query_count": float(n),
        "query_rate": n / seconds,
        "unique_qnames": float(unique),
        "unique_qname_ratio": unique / n,
        "unique_registered": float(len(reg_counts)),
        "max_subdomains_per_registered": float(max(len(s - {""}) for s in subs_by_reg.values())),
        "top_registered_share": reg_counts.most_common(1)[0][1] / n,
        "nxdomain_ratio": rcodes.get("NXDOMAIN", 0) / n,
        "servfail_ratio": rcodes.get("SERVFAIL", 0) / n,
        "txt_ratio": qtypes.get("TXT", 0) / n,
        "null_any_ratio": sum(qtypes.get(t, 0) for t in RARE_TYPES) / n,
        "aaaa_a_ratio": _safe_div(qtypes.get("AAAA", 0), qtypes.get("A", 0)),
        "mean_qname_len": statistics.fmean(len(q) for q in qnames),
        "max_qname_len": float(max(len(q) for q in qnames)),
        "mean_sub_entropy": statistics.fmean(
            shannon_entropy(s.replace(".", "")) for s, _ in splits
        ),
        "iat_mean": iat_mean,
        "iat_cv": iat_cv if math.isfinite(iat_cv) else 0.0,
    }


def top_registered(events: list[DnsEvent]) -> str | None:
    """The registered domain this client queried most in the window (for correlation)."""
    if not events:
        return None
    counts = Counter(split_registered(e.qname, e.registered_domain)[1] for e in events)
    return counts.most_common(1)[0][0] or None

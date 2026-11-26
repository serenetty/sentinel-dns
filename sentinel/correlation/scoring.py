"""Combining signals from several sources into one incident risk score (no I/O).

Every signal has a weight in [0, 100], meaning roughly "how sure am I that this source
alone means trouble". Weights are combined like independent probabilities:

    risk = 100 * (1 - Π (1 - w_s / 100))     over the strongest signal of each source

Two independent sources that agree therefore score higher than either one alone, and
repeating the same source doesn't inflate the score. This matters because a flood would
otherwise turn into "critical" from window anomalies alone.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime

SOURCES = ("ml", "suricata", "intel", "zeek", "resolver", "system")
SEVERITY_ORDER = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Signal:
    src_ip: str
    source: str  # one of SOURCES
    weight: float  # 0..100
    detail: str
    ref: str  # stable unique key, used for de-duplication
    observed_at: datetime
    domain: str | None = None
    technique_hint: str | None = None


def combine(weights_by_source: Mapping[str, float]) -> float:
    p_clean = 1.0
    for w in weights_by_source.values():
        p_clean *= 1.0 - min(max(w, 0.0), 100.0) / 100.0
    return round(100.0 * (1.0 - p_clean), 2)


def strongest_per_source(signals: Iterable[Signal]) -> dict[str, float]:
    best: dict[str, float] = {}
    for s in signals:
        best[s.source] = max(best.get(s.source, 0.0), s.weight)
    return best


def severity(risk: float) -> str:
    if risk >= 85:
        return "critical"
    if risk >= 65:
        return "high"
    if risk >= 40:
        return "medium"
    return "low"


def severity_rank(sev: str | None) -> int:
    return SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else -1


# -- weights for each signal type -------------------------------------------------


def window_anomaly_weight(score: float, threshold: float | None) -> float:
    """35 at the threshold, rising to 55 at 3x the threshold."""
    if not threshold or threshold <= 0:
        return 35.0
    ratio = max(score / threshold, 1.0)
    return min(55.0, 35.0 + 10.0 * math.log2(ratio))


def query_anomaly_weight(probability: float, distinct_names: int) -> float:
    """A single suspicious name is weak evidence. Many of them from one client is strong."""
    base = 15.0 + 20.0 * max(0.0, min(1.0, (probability - 0.5) / 0.5))
    return min(50.0, base + 5.0 * math.log2(max(distinct_names, 1)))


SURICATA_SEVERITY_WEIGHT = {1: 45.0, 2: 30.0, 3: 15.0}
INTEL_WEIGHT = 50.0
RESOLVER_BYPASS_WEIGHT = 25.0


# -- technique label ---------------------------------------------------------------


def guess_technique_from_window(f: Mapping[str, float]) -> str:
    """Rule-of-thumb label for an anomalous window, used to name incidents."""
    if f.get("txt_ratio", 0) > 0.3 or f.get("null_any_ratio", 0) > 0.3:
        return "tunneling"
    if f.get("max_subdomains_per_registered", 0) >= 20 and f.get("mean_sub_entropy", 0) >= 3.0:
        return "nxdomain_flood" if f.get("nxdomain_ratio", 0) > 0.5 else "tunneling"
    if f.get("nxdomain_ratio", 0) > 0.5 and f.get("unique_registered", 0) >= 10:
        return "dga"
    if f.get("query_rate", 0) >= 20:
        return "query_flood"
    if 0 < f.get("iat_cv", 1) < 0.1 and f.get("query_count", 0) >= 5:
        return "beaconing"
    return "anomalous_behavior"


# A technique with a higher priority is kept over a lower one when several apply
_TECHNIQUE_PRIORITY = {
    "known_malicious": 9,
    "tunneling": 8,
    "dga": 7,
    "nxdomain_flood": 6,
    "query_flood": 5,
    "resolver_bypass": 4,
    "beaconing": 3,
    "ids_alert": 2,
    "anomalous_behavior": 1,
}


def pick_technique(hints: Iterable[str | None]) -> str | None:
    best = None
    for h in hints:
        if h and _TECHNIQUE_PRIORITY.get(h, 0) > _TECHNIQUE_PRIORITY.get(best or "", -1):
            best = h
    return best

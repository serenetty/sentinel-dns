"""Mission 5: score detections against ground truth.

A run counts as **detected** when an incident for the same client IP, at or above
`min_severity`, has evidence observed between the run's start and its end plus `grace`.
Time-to-detect is measured from the run's start to the first such evidence.

An incident is a **false positive** when it doesn't overlap any run of its client
(with grace). Because only lab clients run attacks, every incident in a benign-only
period is a false positive.
"""

from __future__ import annotations

import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sentinel.correlation.scoring import severity_rank


@dataclass(frozen=True)
class Run:
    id: int
    scenario: str
    technique: str
    src_ip: str
    started_at: datetime
    ended_at: datetime


@dataclass(frozen=True)
class Incident:
    id: int
    src_ip: str
    technique: str | None
    severity: str
    first_seen: datetime
    last_seen: datetime
    evidence_times: tuple[datetime, ...]


@dataclass
class TechniqueReport:
    technique: str
    runs: int = 0
    detected: int = 0
    labelled_correctly: int = 0
    ttd_seconds: list[float] = field(default_factory=list)

    @property
    def detection_rate(self) -> float:
        return self.detected / self.runs if self.runs else 0.0

    def row(self) -> dict:
        return {
            "technique": self.technique,
            "runs": self.runs,
            "detected": self.detected,
            "detection_rate": round(self.detection_rate, 3),
            "label_accuracy": round(self.labelled_correctly / self.detected, 3)
            if self.detected
            else None,
            "ttd_median_s": round(statistics.median(self.ttd_seconds), 1)
            if self.ttd_seconds
            else None,
            "ttd_max_s": round(max(self.ttd_seconds), 1) if self.ttd_seconds else None,
        }


@dataclass
class Report:
    techniques: list[TechniqueReport]
    false_positives: list[Incident]
    total_incidents: int
    period_hours: float

    def summary(self) -> dict:
        runs = sum(t.runs for t in self.techniques)
        det = sum(t.detected for t in self.techniques)
        return {
            "runs": runs,
            "detected": det,
            "detection_rate": round(det / runs, 3) if runs else None,
            "incidents": self.total_incidents,
            "false_positives": len(self.false_positives),
            "precision": round(1 - len(self.false_positives) / self.total_incidents, 3)
            if self.total_incidents
            else None,
            "fp_per_hour": round(len(self.false_positives) / self.period_hours, 3)
            if self.period_hours
            else None,
        }


def evaluate(
    runs: list[Run],
    incidents: list[Incident],
    period_hours: float,
    grace: timedelta = timedelta(minutes=2),
    min_severity: str = "medium",
) -> Report:
    min_rank = severity_rank(min_severity)
    eligible = [i for i in incidents if severity_rank(i.severity) >= min_rank]
    by_ip: dict[str, list[Incident]] = defaultdict(list)
    for inc in eligible:
        by_ip[inc.src_ip].append(inc)

    reports: dict[str, TechniqueReport] = {}
    matched: set[int] = set()
    for run in runs:
        rep = reports.setdefault(run.technique, TechniqueReport(run.technique))
        rep.runs += 1
        end = run.ended_at + grace
        best_t: datetime | None = None
        best_inc: Incident | None = None
        for inc in by_ip.get(run.src_ip, []):
            if inc.last_seen < run.started_at or inc.first_seen > end:
                continue
            matched.add(inc.id)
            times = [t for t in inc.evidence_times if run.started_at <= t <= end]
            if times and (best_t is None or min(times) < best_t):
                best_t, best_inc = min(times), inc
        if best_inc is not None and best_t is not None:
            rep.detected += 1
            rep.ttd_seconds.append((best_t - run.started_at).total_seconds())
            if best_inc.technique == run.technique:
                rep.labelled_correctly += 1

    fps = [i for i in eligible if i.id not in matched]
    return Report(
        sorted(reports.values(), key=lambda r: r.technique), fps, len(eligible), period_hours
    )


def load(conn, start: datetime, end: datetime) -> tuple[list[Run], list[Incident]]:
    runs = [
        Run(r["id"], r["scenario"], r["technique"], r["src_ip"], r["started_at"], r["ended_at"])
        for r in conn.execute(
            """SELECT id, scenario, technique, host(src_ip) AS src_ip, started_at,
                          COALESCE(ended_at, now()) AS ended_at
                   FROM attack_runs WHERE started_at >= %s AND started_at < %s
                   ORDER BY started_at""",
            (start, end),
        ).fetchall()
    ]
    incs = [
        Incident(
            r["id"],
            r["src_ip"],
            r["technique"],
            r["severity"],
            r["first_seen"],
            r["last_seen"],
            tuple(r["times"] or ()),
        )
        for r in conn.execute(
            """SELECT i.id, host(i.src_ip) AS src_ip, i.technique, i.severity, i.first_seen,
                          i.last_seen, array_agg(e.observed_at ORDER BY e.observed_at) AS times
                   FROM incidents i JOIN incident_evidence e ON e.incident_id = i.id
                   WHERE i.last_seen >= %s AND i.first_seen < %s
                   GROUP BY i.id""",
            (start, end),
        ).fetchall()
    ]
    return runs, incs

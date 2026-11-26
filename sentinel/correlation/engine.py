"""Correlation engine: collect signals from all sources, group them per client and keep
incidents up to date in Postgres (mirrored to `sentinel-incidents-*` for Kibana).

Every cycle it looks back over `lookback` minutes. A signal is identified by a stable
`ref`, and `incident_evidence` has UNIQUE (incident_id, ref), so overlapping lookbacks
never count the same evidence twice.

An incident is keyed by client IP. A new signal joins the client's open incident if that
incident was last seen within `merge_minutes`. Otherwise a new incident is opened. The
incident's domain is the domain its evidence mentions most often.
"""

from __future__ import annotations

import logging
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from elasticsearch import Elasticsearch, helpers

from sentinel.correlation import scoring
from sentinel.correlation.scoring import Signal
from sentinel.features.events import parse_ts
from sentinel.intel.loader import lookup_domains

log = logging.getLogger(__name__)

ANOMALIES = "sentinel-anomalies-*"
SURICATA = "sentinel-raw-suricata-*"
ZEEK_DNS = "sentinel-raw-zeek-dns-*"
ZEEK_CONN = "sentinel-raw-zeek-conn-*"


def _range(lookback: timedelta) -> dict:
    return {"range": {"@timestamp": {"gte": f"now-{int(lookback.total_seconds())}s"}}}


def _search(es: Elasticsearch, index: str, query: dict, size: int = 5000, **kw) -> list[dict]:
    resp = es.search(
        index=index,
        query=query,
        size=size,
        ignore_unavailable=True,
        sort=[{"@timestamp": "desc"}],
        **kw,
    )
    return resp["hits"]["hits"]


# -- signal collectors ---------------------------------------------------------------


def ml_signals(es: Elasticsearch, lookback: timedelta) -> list[Signal]:
    hits = _search(
        es, ANOMALIES, {"bool": {"filter": [_range(lookback), {"term": {"is_anomaly": True}}]}}
    )
    out: list[Signal] = []
    names_per_ip: dict[str, set[str]] = defaultdict(set)
    for h in hits:
        s = h["_source"]
        if s.get("kind") == "query":
            names_per_ip[s["source"]["ip"]].add(s["dns"]["question"]["name"])
    for h in hits:
        s = h["_source"]
        ip = s["source"]["ip"]
        q = (s.get("dns") or {}).get("question") or {}
        ts = parse_ts(s["@timestamp"])
        if s.get("kind") == "window":
            f = s.get("features") or {}
            tech = scoring.guess_technique_from_window(f)
            out.append(
                Signal(
                    ip,
                    "ml",
                    scoring.window_anomaly_weight(s["score"], s.get("threshold")),
                    f"{s['detector']}: anomalous {tech} behavior, score {s['score']:.3f} "
                    f"(rate {f.get('query_rate', 0):.1f}/s, nx {f.get('nxdomain_ratio', 0):.0%}, "
                    f"subs {f.get('max_subdomains_per_registered', 0):.0f})",
                    f"{h['_index']}/{h['_id']}",
                    ts,
                    q.get("registered_domain"),
                    tech,
                )
            )
        else:
            out.append(
                Signal(
                    ip,
                    "ml",
                    scoring.query_anomaly_weight(s["score"], len(names_per_ip[ip])),
                    f"{s['detector']}: suspicious name {q.get('name')} (p={s['score']:.2f})",
                    f"{h['_index']}/{h['_id']}",
                    ts,
                    q.get("registered_domain"),
                    "dga",
                )
            )
    return out


def suricata_signals(es: Elasticsearch, lookback: timedelta) -> list[Signal]:
    hits = _search(
        es, SURICATA, {"bool": {"filter": [_range(lookback), {"term": {"event.kind": "alert"}}]}}
    )
    out = []
    for h in hits:
        s = h["_source"]
        src = (s.get("source") or {}).get("ip")
        if not src:
            continue
        sev = int((s.get("event") or {}).get("severity") or 3)
        rule = s.get("rule") or {}
        out.append(
            Signal(
                src,
                "suricata",
                scoring.SURICATA_SEVERITY_WEIGHT.get(sev, 15.0),
                f"Suricata [{rule.get('id')}] {rule.get('name')} (sev {sev})",
                f"{h['_index']}/{h['_id']}",
                parse_ts(s["@timestamp"]),
                None,
                "ids_alert",
            )
        )
    return out


def intel_signals(es: Elasticsearch, conn, lookback: timedelta) -> list[Signal]:
    """Clients that queried a domain on a blocklist (by FQDN or registered domain)."""
    resp = es.search(
        index=ZEEK_DNS,
        size=0,
        ignore_unavailable=True,
        query={"bool": {"filter": [_range(lookback)]}},
        aggs={
            "pairs": {
                "composite": {
                    "size": 10000,
                    "sources": [
                        {"ip": {"terms": {"field": "source.ip"}}},
                        {
                            "reg": {
                                "terms": {
                                    "field": "dns.question.registered_domain",
                                    "missing_bucket": True,
                                }
                            }
                        },
                        {"name": {"terms": {"field": "dns.question.name"}}},
                    ],
                },
                "aggs": {"last": {"max": {"field": "@timestamp"}}},
            }
        },
    )
    buckets = (resp.get("aggregations") or {}).get("pairs", {}).get("buckets", [])
    hits = lookup_domains(
        conn, [b["key"]["reg"] for b in buckets] + [b["key"]["name"] for b in buckets]
    )
    out = []
    for b in buckets:
        k = b["key"]
        match = k["name"] if k["name"] in hits else (k["reg"] if k["reg"] in hits else None)
        if not match:
            continue
        src, cat = hits[match]
        ts = datetime.fromtimestamp(b["last"]["value"] / 1000, tz=UTC)
        out.append(
            Signal(
                k["ip"],
                "intel",
                scoring.INTEL_WEIGHT,
                f"Queried {k['name']}, listed by {src}" + (f" ({cat})" if cat else ""),
                f"intel:{k['ip']}:{k['name']}",
                ts,
                k["reg"] or k["name"],
                "known_malicious",
            )
        )
    return out


def bypass_signals(
    es: Elasticsearch, lookback: timedelta, resolver_ip: str, lab_cidr: str
) -> list[Signal]:
    """Lab clients sending DNS straight to an outside server instead of the lab resolver."""
    query = {
        "bool": {
            "filter": [
                _range(lookback),
                {"term": {"destination.port": 53}},
                {"term": {"source.ip": lab_cidr}},
            ],
            "must_not": [{"term": {"destination.ip": lab_cidr}}],
        }
    }
    resp = es.search(
        index=ZEEK_CONN,
        size=0,
        ignore_unavailable=True,
        query=query,
        aggs={
            "pairs": {
                "composite": {
                    "size": 1000,
                    "sources": [
                        {"ip": {"terms": {"field": "source.ip"}}},
                        {"dst": {"terms": {"field": "destination.ip"}}},
                    ],
                },
                "aggs": {"last": {"max": {"field": "@timestamp"}}},
            }
        },
    )
    out = []
    for b in (resp.get("aggregations") or {}).get("pairs", {}).get("buckets", []):
        ip, dst = b["key"]["ip"], b["key"]["dst"]
        if ip == resolver_ip:  # the resolver itself must talk to the internet
            continue
        ts = datetime.fromtimestamp(b["last"]["value"] / 1000, tz=UTC)
        out.append(
            Signal(
                ip,
                "zeek",
                scoring.RESOLVER_BYPASS_WEIGHT,
                f"{b['doc_count']} DNS connection(s) to external server {dst}, "
                "bypassing the lab resolver",
                f"bypass:{ip}:{dst}:{ts:%Y%m%d%H}",
                ts,
                None,
                "resolver_bypass",
            )
        )
    return out


# -- incident store ---------------------------------------------------------------------


@dataclass
class Correlator:
    es: Elasticsearch
    conn: object
    resolver_ip: str = "10.10.10.10"
    lab_cidr: str = "10.10.10.0/24"
    lookback: timedelta = timedelta(minutes=10)
    merge: timedelta = timedelta(minutes=15)

    def collect(self) -> list[Signal]:
        signals: list[Signal] = []
        for name, fn in (
            ("ml", lambda: ml_signals(self.es, self.lookback)),
            ("suricata", lambda: suricata_signals(self.es, self.lookback)),
            ("intel", lambda: intel_signals(self.es, self.conn, self.lookback)),
            (
                "bypass",
                lambda: bypass_signals(self.es, self.lookback, self.resolver_ip, self.lab_cidr),
            ),
        ):
            try:
                signals.extend(fn())
            except Exception:  # one broken source must not stop correlation
                log.exception("collecting %s signals failed", name)
        return signals

    def run_once(self) -> list[int]:
        """Collect and apply signals. Returns the ids of incidents that changed."""
        by_ip: dict[str, list[Signal]] = defaultdict(list)
        for s in self.collect():
            by_ip[s.src_ip].append(s)
        changed = []
        for ip, sigs in by_ip.items():
            inc = self._apply(ip, sigs)
            if inc is not None:
                changed.append(inc)
        if changed:
            self._mirror(changed)
        return changed

    def _apply(self, ip: str, signals: list[Signal]) -> int | None:
        signals.sort(key=lambda s: s.observed_at)
        with self.conn.transaction():
            row = self.conn.execute(
                """SELECT id FROM incidents
                   WHERE src_ip = %s AND status IN ('open', 'acknowledged') AND last_seen >= %s
                   ORDER BY last_seen DESC LIMIT 1 FOR UPDATE""",
                (ip, signals[0].observed_at - self.merge),
            ).fetchone()
            if row:
                inc_id = row["id"]
            else:
                # Only open an incident if there is at least one signal not seen before in
                # any incident (signals from a closed incident must not reopen it)
                fresh = [s for s in signals if not self._ref_known(ip, s.ref)]
                if not fresh:
                    return None
                inc_id = self.conn.execute(
                    """INSERT INTO incidents (src_ip, risk_score, severity, first_seen, last_seen)
                       VALUES (%s, 0, 'low', %s, %s) RETURNING id""",
                    (ip, fresh[0].observed_at, fresh[-1].observed_at),
                ).fetchone()["id"]
                signals = fresh

            added = 0
            for s in signals:
                cur = self.conn.execute(
                    """INSERT INTO incident_evidence
                         (incident_id, source, detail, score, es_ref, observed_at)
                       VALUES (%s, %s, %s, %s, %s, %s)
                       ON CONFLICT (incident_id, es_ref) DO NOTHING""",
                    (inc_id, s.source, s.detail, s.weight, s.ref, s.observed_at),
                )
                added += cur.rowcount
            if not added and row:
                return None
            self._recompute(inc_id, signals)
        return inc_id

    def _ref_known(self, ip: str, ref: str) -> bool:
        return (
            self.conn.execute(
                """SELECT 1 FROM incident_evidence e JOIN incidents i ON i.id = e.incident_id
               WHERE i.src_ip = %s AND e.es_ref = %s LIMIT 1""",
                (ip, ref),
            ).fetchone()
            is not None
        )

    def _recompute(self, inc_id: int, new_signals: list[Signal]) -> None:
        rows = self.conn.execute(
            """SELECT source, max(score) AS w, min(observed_at) AS first, max(observed_at) AS last
               FROM incident_evidence WHERE incident_id = %s GROUP BY source""",
            (inc_id,),
        ).fetchall()
        risk = scoring.combine({r["source"]: r["w"] for r in rows})
        cur = self.conn.execute(
            "SELECT technique, domain FROM incidents WHERE id = %s", (inc_id,)
        ).fetchone()
        technique = scoring.pick_technique(
            [cur["technique"], *(s.technique_hint for s in new_signals)]
        )
        domains = Counter(s.domain for s in new_signals if s.domain)
        domain = cur["domain"] or (domains.most_common(1)[0][0] if domains else None)
        self.conn.execute(
            """UPDATE incidents SET risk_score = %s, severity = %s, technique = %s, domain = %s,
                 first_seen = LEAST(first_seen, %s), last_seen = GREATEST(last_seen, %s),
                 updated_at = now()
               WHERE id = %s""",
            (
                risk,
                scoring.severity(risk),
                technique,
                domain,
                min(r["first"] for r in rows),
                max(r["last"] for r in rows),
                inc_id,
            ),
        )

    def _mirror(self, ids: list[int]) -> None:
        rows = self.conn.execute(
            """SELECT i.*, host(i.src_ip) AS ip,
                      array_agg(DISTINCT e.source) AS sources,
                      string_agg(e.detail, E'\n' ORDER BY e.observed_at) AS evidence
               FROM incidents i JOIN incident_evidence e ON e.incident_id = i.id
               WHERE i.id = ANY(%s) GROUP BY i.id""",
            (ids,),
        ).fetchall()
        actions = [
            {
                "_op_type": "index",
                "_index": f"sentinel-incidents-{r['first_seen']:%Y.%m}",
                "_id": str(r["id"]),
                "@timestamp": r["last_seen"].isoformat(),
                "incident_id": r["id"],
                "source": {"ip": r["ip"]},
                "domain": r["domain"],
                "technique": r["technique"],
                "risk_score": r["risk_score"],
                "severity": r["severity"],
                "status": r["status"],
                "first_seen": r["first_seen"].isoformat(),
                "last_seen": r["last_seen"].isoformat(),
                "evidence_sources": r["sources"],
                "evidence": r["evidence"],
            }
            for r in rows
        ]
        helpers.bulk(self.es, actions)

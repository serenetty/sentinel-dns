"""Record attack scenario executions in `attack_runs` (ground truth for evaluation).

Wrap every manual or scripted test like this:
    sentinel run start --scenario iodine-basic --technique tunneling --src-ip 10.10.10.20
    ... run the test ...
    sentinel run end <id>
or call the API (POST /attack-runs, then POST /attack-runs/{id}/end) from the attacker VM.
"""

from __future__ import annotations

import ipaddress
import json
from datetime import UTC, datetime

TECHNIQUES = (
    "tunneling",
    "dga",
    "nxdomain_flood",
    "query_flood",
    "resolver_bypass",
    "beaconing",
    "known_malicious",
    "cache_poisoning",
    "other",
)


def start_run(
    conn,
    scenario: str,
    technique: str,
    src_ip: str,
    target: str | None = None,
    params: dict | None = None,
    started_at: datetime | None = None,
) -> int:
    if technique not in TECHNIQUES:
        raise ValueError(f"technique must be one of {', '.join(TECHNIQUES)}")
    ip = ipaddress.ip_address(src_ip)
    if not ip.is_private:
        raise ValueError("src_ip must be a lab (private) address")
    return conn.execute(
        """INSERT INTO attack_runs (scenario, technique, src_ip, target, params, started_at)
           VALUES (%s, %s, %s, %s, %s::jsonb, %s) RETURNING id""",
        (
            scenario,
            technique,
            str(ip),
            target,
            json.dumps(params or {}),
            started_at or datetime.now(UTC),
        ),
    ).fetchone()["id"]


def end_run(conn, run_id: int, ended_at: datetime | None = None) -> bool:
    cur = conn.execute(
        "UPDATE attack_runs SET ended_at = %s WHERE id = %s AND ended_at IS NULL",
        (ended_at or datetime.now(UTC), run_id),
    )
    return cur.rowcount == 1


def list_runs(conn, limit: int = 50) -> list[dict]:
    return conn.execute(
        """SELECT id, scenario, technique, host(src_ip) AS src_ip, target, started_at, ended_at
           FROM attack_runs ORDER BY started_at DESC LIMIT %s""",
        (limit,),
    ).fetchall()

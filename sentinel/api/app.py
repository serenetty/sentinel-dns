"""Small REST API: incidents (for triage) and attack runs (ground truth from the attacker VM).

Run it with `sentinel api`. It binds to the lab bridge, so the attacker VM can record runs.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from sentinel import groundtruth
from sentinel.clients import pg_connect

app = FastAPI(title="SENTINEL-DNS", version="0.1.0")


def db() -> Iterator:
    conn = pg_connect()
    try:
        yield conn
    finally:
        conn.close()


class RunIn(BaseModel):
    scenario: str = Field(min_length=1, max_length=100)
    technique: str
    src_ip: str
    target: str | None = None
    params: dict = Field(default_factory=dict)


class StatusIn(BaseModel):
    status: Literal["open", "acknowledged", "resolved", "false_positive"]


@app.get("/health")
def health(conn=Depends(db)) -> dict:
    conn.execute("SELECT 1")
    return {"status": "ok"}


@app.get("/incidents")
def incidents(status: str | None = "open", limit: int = 100, conn=Depends(db)) -> list[dict]:
    q = """SELECT id, host(src_ip) AS src_ip, domain, technique, risk_score, severity, status,
                  first_seen, last_seen FROM incidents"""
    args: list = []
    if status:
        q += " WHERE status = %s"
        args.append(status)
    q += " ORDER BY last_seen DESC LIMIT %s"
    args.append(min(limit, 1000))
    return conn.execute(q, args).fetchall()


@app.get("/incidents/{incident_id}")
def incident(incident_id: int, conn=Depends(db)) -> dict:
    row = conn.execute(
        """SELECT id, host(src_ip) AS src_ip, domain, technique, risk_score, severity, status,
                  first_seen, last_seen FROM incidents WHERE id = %s""",
        (incident_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "incident not found")
    row["evidence"] = conn.execute(
        """SELECT source, detail, score, es_ref, observed_at FROM incident_evidence
           WHERE incident_id = %s ORDER BY observed_at""",
        (incident_id,),
    ).fetchall()
    row["alerts"] = conn.execute(
        "SELECT channel, sent_at, ok, response FROM alerts WHERE incident_id = %s ORDER BY sent_at",
        (incident_id,),
    ).fetchall()
    return row


def local_only(request: Request) -> None:
    """Incident triage is for the analyst on the host, not for lab machines (the attacker!)."""
    if request.client is None or request.client.host not in {"127.0.0.1", "::1"}:
        raise HTTPException(403, "incident changes are only allowed from the host itself")


@app.patch("/incidents/{incident_id}", dependencies=[Depends(local_only)])
def set_status(incident_id: int, body: StatusIn, conn=Depends(db)) -> dict:
    cur = conn.execute(
        "UPDATE incidents SET status = %s, updated_at = now() WHERE id = %s",
        (body.status, incident_id),
    )
    if cur.rowcount == 0:
        raise HTTPException(404, "incident not found")
    return {"id": incident_id, "status": body.status}


@app.get("/attack-runs")
def runs(limit: int = 50, conn=Depends(db)) -> list[dict]:
    return groundtruth.list_runs(conn, min(limit, 500))


@app.post("/attack-runs", status_code=201)
def start(body: RunIn, conn=Depends(db)) -> dict:
    try:
        run_id = groundtruth.start_run(
            conn, body.scenario, body.technique, body.src_ip, body.target, body.params
        )
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    return {"id": run_id}


@app.post("/attack-runs/{run_id}/end")
def end(run_id: int, conn=Depends(db)) -> dict:
    if not groundtruth.end_run(conn, run_id):
        raise HTTPException(409, "run not found or already ended")
    return {"id": run_id, "ended_at": datetime.now().astimezone().isoformat()}

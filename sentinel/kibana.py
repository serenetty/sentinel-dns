"""Create the Kibana data views used by the dashboards (idempotent).

Dashboards themselves are built in the Kibana UI and exported to host/kibana/*.ndjson.
`sentinel kibana-setup --import` re-imports them on a fresh stack.
"""

from __future__ import annotations

import logging
from pathlib import Path

import httpx

log = logging.getLogger(__name__)

DATA_VIEWS = [
    {
        "id": "sentinel-dns",
        "title": "sentinel-raw-zeek-dns-*,sentinel-raw-unbound-*",
        "name": "DNS queries",
        "timeFieldName": "@timestamp",
    },
    {
        "id": "sentinel-flows",
        "title": "sentinel-raw-zeek-conn-*",
        "name": "Network flows",
        "timeFieldName": "@timestamp",
    },
    {
        "id": "sentinel-ids",
        "title": "sentinel-raw-suricata-*",
        "name": "Suricata alerts",
        "timeFieldName": "@timestamp",
    },
    {
        "id": "sentinel-anomalies",
        "title": "sentinel-anomalies-*",
        "name": "ML anomalies",
        "timeFieldName": "@timestamp",
    },
    {
        "id": "sentinel-incidents",
        "title": "sentinel-incidents-*",
        "name": "Incidents",
        "timeFieldName": "@timestamp",
    },
]


def setup(kibana_url: str, user: str, password: str, import_dir: Path | None = None) -> None:
    headers = {"kbn-xsrf": "sentinel"}  # json= sets Content-Type; imports are multipart
    with httpx.Client(base_url=kibana_url, auth=(user, password), headers=headers, timeout=30) as c:
        for dv in DATA_VIEWS:
            r = c.get(f"/api/data_views/data_view/{dv['id']}")
            if r.status_code == 200:
                log.info("data view %s exists", dv["id"])
                continue
            r = c.post("/api/data_views/data_view", json={"data_view": dv})
            r.raise_for_status()
            log.info("created data view %s", dv["id"])
        if import_dir:
            for f in sorted(import_dir.glob("*.ndjson")):
                r = c.post(
                    "/api/saved_objects/_import?overwrite=true",
                    headers={"kbn-xsrf": "sentinel"},
                    files={"file": (f.name, f.read_bytes(), "application/ndjson")},
                )
                r.raise_for_status()
                log.info("imported %s: %s", f.name, r.json().get("successCount"))

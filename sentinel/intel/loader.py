"""Load threat-intel blocklists into `intel_indicators`.

Default feed: the abuse.ch URLhaus hostfile (malware distribution hosts, free, no key).
Any local file with one domain per line (or hosts-file format) also works, for example
a list of lab test domains.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Iterable

import httpx

log = logging.getLogger(__name__)

FEEDS = {
    "urlhaus": "https://urlhaus.abuse.ch/downloads/hostfile/",
}


def parse_hostfile(lines: Iterable[str]) -> set[tuple[str, str]]:
    """Return {(indicator, kind)} from hosts-file or plain-list lines."""
    out: set[tuple[str, str]] = set()
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        # hosts format: "127.0.0.1 evil.example"; plain format: "evil.example"
        token = parts[1] if len(parts) > 1 and _is_ip(parts[0]) else parts[0]
        token = token.lower().rstrip(".")
        if token in {"localhost", "0.0.0.0", "127.0.0.1"}:
            continue
        out.add((token, "ip" if _is_ip(token) else "domain"))
    return out


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def fetch_feed(name: str) -> list[str]:
    resp = httpx.get(
        FEEDS[name], timeout=60, follow_redirects=True, headers={"User-Agent": "sentinel-dns-lab"}
    )
    resp.raise_for_status()
    return resp.text.splitlines()


def store(conn, indicators: set[tuple[str, str]], source: str, category: str | None) -> int:
    with conn.transaction(), conn.cursor() as cur:
        cur.executemany(
            """INSERT INTO intel_indicators (indicator, kind, source, category)
               VALUES (%s, %s, %s, %s)
               ON CONFLICT (indicator, source) DO UPDATE SET last_seen = now()""",
            [(i, k, source, category) for i, k in indicators],
        )
    return len(indicators)


def lookup_domains(conn, domains: Iterable[str]) -> dict[str, tuple[str, str | None]]:
    """Map each listed domain (exact FQDN or registered domain) to (source, category)."""
    ds = sorted({d for d in domains if d})
    if not ds:
        return {}
    rows = conn.execute(
        """SELECT DISTINCT ON (indicator) indicator, source, category FROM intel_indicators
           WHERE kind = 'domain' AND indicator = ANY(%s) ORDER BY indicator, last_seen DESC""",
        (ds,),
    ).fetchall()
    return {r["indicator"]: (r["source"], r["category"]) for r in rows}

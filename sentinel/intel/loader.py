"""Load threat-intel blocklists into `intel_indicators`.

Feed: the abuse.ch URLhaus hostfile (malware distribution hosts). Since October 2026
abuse.ch exports need a free Auth-Key (https://auth.abuse.ch/), set as
SENTINEL_ABUSECH_AUTH_KEY in host/.env.

Any local file with one domain per line (or hosts-file format) also works:
`sentinel intel --file intel/lab-indicators.txt`, e.g. for the lab's own test domains.
"""

from __future__ import annotations

import ipaddress
import logging
import os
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
    headers = {"User-Agent": "sentinel-dns-lab"}
    key = os.environ.get("SENTINEL_ABUSECH_AUTH_KEY")
    if key:
        headers["Auth-Key"] = key
    resp = httpx.get(FEEDS[name], timeout=60, follow_redirects=True, headers=headers)
    if resp.status_code in (401, 403, 410) and not key:
        raise RuntimeError(
            f"{name} needs an abuse.ch Auth-Key: get one at https://auth.abuse.ch/ and set "
            "SENTINEL_ABUSECH_AUTH_KEY in host/.env (or load a local list with --file)"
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


def parent_domains(name: str) -> list[str]:
    """The name and each parent with at least two labels, most specific first.

    a.b.evil.lab -> [a.b.evil.lab, b.evil.lab, evil.lab]. A listed parent covers all its
    subdomains, even when the TLD isn't in the public suffix list (lab zones like .lab).
    """
    labels = name.lower().rstrip(".").split(".")
    return [".".join(labels[i:]) for i in range(max(len(labels) - 1, 0))]


def match_domain(name: str, listed: dict[str, tuple[str, str | None]]) -> str | None:
    """Most specific listed domain covering `name`, or None."""
    return next((d for d in parent_domains(name) if d in listed), None)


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

"""Send notifications for incidents that reached the minimum severity.

Kibana's free tier can't send to external channels, so notifications go out from here.
An incident is notified when it first reaches `min_severity`, and again each time its
severity rises (tracked in `incidents.alerted_severity`). It is never notified twice at
the same level.

Channels are configured in host/.env:
- SENTINEL_WEBHOOK_URL: generic JSON POST. A Slack/Mattermost/Discord-style `text` field is
  included.
- SENTINEL_TELEGRAM_TOKEN + SENTINEL_TELEGRAM_CHAT_ID
With neither set, alerts are written to the log (channel "log").
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

import httpx

from sentinel.correlation.scoring import SEVERITY_ORDER, severity_rank

log = logging.getLogger(__name__)

EMOJI = {"low": "🟢", "medium": "🟡", "high": "🟠", "critical": "🔴"}


def format_text(inc: dict) -> str:
    return (
        f"{EMOJI.get(inc['severity'], '')} SENTINEL-DNS incident #{inc['id']} "
        f"[{inc['severity'].upper()} · risk {inc['risk_score']:.0f}]\n"
        f"Client: {inc['ip']}  Domain: {inc.get('domain') or '-'}  "
        f"Technique: {inc.get('technique') or 'unknown'}\n"
        f"Seen: {inc['first_seen']:%H:%M:%S} → {inc['last_seen']:%H:%M:%S} UTC\n"
        f"Evidence:\n{inc.get('evidence') or ''}"
    )


@dataclass
class Notifier:
    conn: object
    min_severity: str = "high"
    webhook_url: str | None = None
    telegram_token: str | None = None
    telegram_chat_id: str | None = None
    timeout: float = 10.0

    def pending(self) -> list[dict]:
        allowed = list(SEVERITY_ORDER[severity_rank(self.min_severity) :])
        rows = self.conn.execute(
            """SELECT i.*, host(i.src_ip) AS ip,
                      (SELECT string_agg('- [' || e.source || '] ' || e.detail, E'\n'
                                         ORDER BY e.score DESC)
                       FROM (SELECT * FROM incident_evidence WHERE incident_id = i.id
                             ORDER BY score DESC LIMIT 5) e) AS evidence
               FROM incidents i
               WHERE i.status = 'open' AND i.severity = ANY(%s)""",
            (allowed,),
        ).fetchall()
        return [
            r for r in rows if severity_rank(r["severity"]) > severity_rank(r["alerted_severity"])
        ]

    def _send(self, inc: dict) -> list[tuple[str, bool, str]]:
        text = format_text(inc)
        results = []
        if self.webhook_url:
            payload = {
                "text": text,
                "incident": {
                    k: (
                        str(v)
                        if k in {"first_seen", "last_seen", "created_at", "updated_at"}
                        else v
                    )
                    for k, v in inc.items()
                    if k not in {"src_ip"}
                },
            }
            results.append(self._post("webhook", self.webhook_url, payload))
        if self.telegram_token and self.telegram_chat_id:
            results.append(
                self._post(
                    "telegram",
                    f"https://api.telegram.org/bot{self.telegram_token}/sendMessage",
                    {"chat_id": self.telegram_chat_id, "text": text},
                )
            )
        if not results:
            log.warning("ALERT\n%s", text)
            results.append(("log", True, "logged"))
        return results

    def _post(self, channel: str, url: str, payload: dict) -> tuple[str, bool, str]:
        try:
            r = httpx.post(url, json=payload, timeout=self.timeout)
            return channel, r.is_success, f"HTTP {r.status_code}"
        except httpx.HTTPError as e:
            return channel, False, f"{type(e).__name__}: {e}"

    def run_once(self) -> int:
        sent = 0
        for inc in self.pending():
            results = self._send(inc)
            with self.conn.transaction():
                for channel, ok, resp in results:
                    self.conn.execute(
                        "INSERT INTO alerts (incident_id, channel, ok, response)"
                        " VALUES (%s, %s, %s, %s)",
                        (inc["id"], channel, ok, resp[:500]),
                    )
                if any(ok for _, ok, _ in results):
                    self.conn.execute(
                        "UPDATE incidents SET alerted_severity = %s WHERE id = %s",
                        (inc["severity"], inc["id"]),
                    )
                    sent += 1
        return sent

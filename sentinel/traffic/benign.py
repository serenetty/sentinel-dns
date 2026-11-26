"""Benign DNS traffic generator: the "normal" baseline that the window model learns.

It simulates a few users browsing:
- pick a site by popularity (Zipf over a Tranco-style ranked list)
- resolve it the way a browser does (A + AAAA, sometimes HTTPS), plus a few asset hosts
- add occasional background lookups (MX, TXT, NTP pools) and a small share of typo
  NXDOMAINs, because real networks have those too
- wait an exponentially distributed think time

The generator's load is deliberately modest, at a few queries per second by default.
"""

from __future__ import annotations

import logging
import random
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import dns.exception
import dns.message
import dns.query
import dns.rdatatype

log = logging.getLogger(__name__)

FALLBACK_SITES = [
    "google.com",
    "youtube.com",
    "facebook.com",
    "wikipedia.org",
    "amazon.com",
    "github.com",
    "stackoverflow.com",
    "linkedin.com",
    "microsoft.com",
    "apple.com",
    "cloudflare.com",
    "reddit.com",
    "netflix.com",
    "bbc.co.uk",
    "lemonde.fr",
    "debian.org",
    "ubuntu.com",
    "python.org",
    "mozilla.org",
    "openstreetmap.org",
    "spotify.com",
    "twitch.tv",
    "instagram.com",
    "x.com",
    "zoom.us",
    "office.com",
    "dropbox.com",
    "gitlab.com",
    "medium.com",
    "nytimes.com",
]
ASSET_PREFIXES = ["www", "cdn", "static", "img", "api", "fonts", "assets", "login", "m"]
BACKGROUND = [
    ("pool.ntp.org", "A"),
    ("ntp.ubuntu.com", "A"),
    ("connectivity-check.ubuntu.com", "A"),
    ("gmail.com", "MX"),
    ("outlook.com", "MX"),
    ("google.com", "TXT"),
    ("_dmarc.google.com", "TXT"),
    ("detectportal.firefox.com", "A"),
    ("time.cloudflare.com", "AAAA"),
]
LAB_NAMES = ["host.sentinel.lab", "defense.sentinel.lab", "www.sentinel.lab"]


def load_sites(path: Path | None, limit: int = 5000) -> list[str]:
    if not path:
        return FALLBACK_SITES
    from sentinel.models.dataset import load_domain_list

    sites = load_domain_list(path, label=0, limit=limit)["qname"].tolist()
    return sites or FALLBACK_SITES


def typo(name: str, rng: random.Random) -> str:
    label, _, rest = name.partition(".")
    if len(label) < 3:
        return "x" + name
    i = rng.randrange(len(label) - 1)
    swapped = label[:i] + label[i + 1] + label[i] + label[i + 2 :]
    return f"{swapped}{rng.choice('qxz')}.{rest}"


@dataclass
class BenignGenerator:
    resolver: str
    sites: list[str]
    users: int = 3
    mean_think_s: float = 4.0
    zipf_s: float = 1.1
    seed: int | None = None
    timeout: float = 2.0

    def __post_init__(self) -> None:
        n = len(self.sites)
        self._weights = [1.0 / (r**self.zipf_s) for r in range(1, n + 1)]
        self._stop = threading.Event()
        self.sent = 0

    def query(self, name: str, rdtype: str) -> None:
        msg = dns.message.make_query(name, dns.rdatatype.from_text(rdtype))
        try:
            dns.query.udp(msg, self.resolver, timeout=self.timeout)
        except (dns.exception.Timeout, OSError) as e:
            log.debug("query %s %s failed: %s", name, rdtype, e)
        self.sent += 1

    def visit(self, rng: random.Random) -> None:
        site = rng.choices(self.sites, weights=self._weights, k=1)[0]
        self.query(site, "A")
        self.query(site, "AAAA")
        if rng.random() < 0.3:
            self.query(site, "HTTPS")
        for prefix in rng.sample(ASSET_PREFIXES, k=rng.randint(0, 3)):
            self.query(f"{prefix}.{site}", "A")

    def user_loop(self, uid: int) -> None:
        rng = random.Random(None if self.seed is None else self.seed + uid)
        while not self._stop.is_set():
            r = rng.random()
            if r < 0.80:
                self.visit(rng)
            elif r < 0.92:
                name, t = rng.choice(BACKGROUND)
                self.query(name, t)
            elif r < 0.97:
                self.query(rng.choice(LAB_NAMES), "A")
            else:
                self.query(typo(rng.choice(self.sites[:200]), rng), "A")
            self._stop.wait(rng.expovariate(1.0 / self.mean_think_s))

    def run(self, duration_s: float | None = None) -> int:
        threads = [
            threading.Thread(target=self.user_loop, args=(u,), daemon=True)
            for u in range(self.users)
        ]
        for t in threads:
            t.start()
        start = time.monotonic()
        try:
            while not self._stop.is_set():
                if duration_s is not None and time.monotonic() - start >= duration_s:
                    break
                time.sleep(min(10.0, duration_s or 10.0))
                log.info("benign generator: %d queries sent", self.sent)
        except KeyboardInterrupt:
            pass
        finally:
            self._stop.set()
            for t in threads:
                t.join(timeout=self.timeout + 1)
        return self.sent

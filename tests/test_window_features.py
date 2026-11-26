from datetime import UTC, datetime, timedelta

import pytest

from sentinel.features import (
    WINDOW_FEATURE_NAMES,
    DnsEvent,
    group_windows,
    top_registered,
    window_features,
)
from sentinel.features.events import doc_to_event

T0 = datetime(2026, 11, 26, 14, 0, 0, tzinfo=UTC)


def ev(sec: float, qname: str, qtype="A", rcode="NOERROR", ip="10.10.10.20", reg=None):
    return DnsEvent(T0 + timedelta(seconds=sec), ip, qname, qtype, rcode, reg)


def test_empty_window_is_all_zero():
    f = window_features([])
    assert tuple(f) == WINDOW_FEATURE_NAMES
    assert all(v == 0 for v in f.values())


def test_keys_stable_and_order():
    assert tuple(window_features([ev(0, "a.com")])) == WINDOW_FEATURE_NAMES


def test_counts_and_ratios():
    events = [
        ev(0, "www.example.com"),
        ev(1, "www.example.com", "AAAA"),
        ev(2, "nope.example.com", rcode="NXDOMAIN"),
        ev(3, "example.org", "TXT"),
    ]
    f = window_features(events, seconds=60)
    assert f["query_count"] == 4
    assert f["query_rate"] == pytest.approx(4 / 60)
    assert f["unique_qnames"] == 3
    assert f["unique_registered"] == 2
    assert f["nxdomain_ratio"] == 0.25
    assert f["txt_ratio"] == 0.25
    assert f["aaaa_a_ratio"] == 0.5
    assert f["max_subdomains_per_registered"] == 2  # www, nope under example.com
    assert f["top_registered_share"] == 0.75


def test_tunnel_like_window_stands_out():
    benign = [ev(i * 3, f"{p}.example.com") for i, p in enumerate(["www", "cdn", "www", "api"])]
    tunnel = [
        ev(i * 0.5, f"{i:04x}a9f3e1c7b2d48e6f0a1b2c3d4e5f6a7b.t.evil.lab", "TXT") for i in range(60)
    ]
    fb, ft = window_features(benign), window_features(tunnel)
    assert ft["max_subdomains_per_registered"] == 60
    assert ft["txt_ratio"] == 1.0
    assert ft["mean_sub_entropy"] > fb["mean_sub_entropy"]
    assert ft["query_rate"] > fb["query_rate"]


def test_beaconing_has_low_iat_cv():
    beacon = [ev(i * 10, "c2.example.net") for i in range(6)]
    f = window_features(beacon)
    assert f["iat_mean"] == pytest.approx(10)
    assert f["iat_cv"] == pytest.approx(0)


def test_group_windows_splits_by_ip_and_time():
    events = [ev(5, "a.com"), ev(65, "a.com"), ev(10, "b.com", ip="10.10.10.1")]
    groups = group_windows(events, 60)
    assert len(groups) == 3
    keys = sorted(groups, key=lambda k: (k.src_ip, k.start))
    assert keys[0].src_ip == "10.10.10.1"
    assert keys[1].start == T0 and keys[1].end == T0 + timedelta(seconds=60)


def test_top_registered_uses_es_value():
    events = [ev(0, "x.bbc.co.uk", reg="bbc.co.uk"), ev(1, "y.bbc.co.uk", reg="bbc.co.uk")]
    assert top_registered(events) == "bbc.co.uk"


def test_doc_to_event():
    e = doc_to_event(
        {
            "@timestamp": "2026-11-26T14:00:00.123Z",
            "source": {"ip": "10.10.10.20"},
            "dns": {
                "question": {"name": "a.b.com", "type": "TXT", "registered_domain": "b.com"},
                "response_code": "NXDOMAIN",
            },
        }
    )
    assert e and e.qtype == "TXT" and e.rcode == "NXDOMAIN" and e.registered_domain == "b.com"
    assert e.ts.tzinfo is not None
    assert doc_to_event({"@timestamp": "2026-11-26T14:00:00Z", "source": {"ip": "1.2.3.4"}}) is None
    no_rcode = doc_to_event(
        {
            "@timestamp": "2026-11-26T14:00:00Z",
            "source": {"ip": "1.2.3.4"},
            "dns": {"question": {"name": "a.com"}},
        }
    )
    assert no_rcode.rcode == "NOANSWER"

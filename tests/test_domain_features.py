import math

import pytest

from sentinel.features import FEATURE_NAMES, domain_features, shannon_entropy
from sentinel.features.domain import split_registered


def test_entropy_known_values():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("ab") == pytest.approx(1.0)
    assert shannon_entropy("abcd") == pytest.approx(2.0)
    assert shannon_entropy("0123456789abcdef") == pytest.approx(4.0)


@pytest.mark.parametrize(
    ("qname", "reg", "expected"),
    [
        ("www.example.com", None, ("www", "example.com")),
        ("example.com.", None, ("", "example.com")),
        ("a.b.c.evil.lab", None, ("a.b.c", "evil.lab")),
        ("www.bbc.co.uk", "bbc.co.uk", ("www", "bbc.co.uk")),
        ("bbc.co.uk", "bbc.co.uk", ("", "bbc.co.uk")),
        ("WWW.Example.COM", None, ("www", "example.com")),
        # registered_domain that doesn't match falls back to the heuristic
        ("x.y.example.org", "other.net", ("x.y", "example.org")),
        ("localhost", None, ("", "localhost")),
    ],
)
def test_split_registered(qname, reg, expected):
    assert split_registered(qname, reg) == expected


def test_feature_keys_are_stable():
    assert tuple(domain_features("www.google.com")) == FEATURE_NAMES


def test_benign_name():
    f = domain_features("www.google.com")
    assert f["fqdn_len"] == 14
    assert f["num_labels"] == 3
    assert f["sub_len"] == 3
    assert f["sub_digit_ratio"] == 0
    assert f["reg_label_len"] == 6


def test_tunnel_payload_scores_higher_than_benign():
    benign = domain_features("mail.google.com")
    tunnel = domain_features("4a6f686e2d446f6522c3a9e1f0b27d48.9c1e5f.t.evil.lab")
    assert tunnel["sub_len"] > 30
    assert tunnel["sub_entropy"] > benign["sub_entropy"]
    assert tunnel["sub_hex_ratio"] > 0.9
    assert tunnel["sub_num_labels"] == 3


def test_dga_registered_label():
    dga = domain_features("xkqjzvbtrplmw.com")
    assert dga["reg_label_len"] == 13
    assert dga["reg_entropy"] > 3.0
    assert dga["sub_len"] == 0


def test_empty_and_root():
    for q in ("", "."):
        f = domain_features(q)
        assert all(not math.isnan(v) for v in f.values())
        assert f["fqdn_len"] == 0

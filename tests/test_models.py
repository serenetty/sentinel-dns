import random
import string
from datetime import UTC, datetime, timedelta

import numpy as np
import pandas as pd
import pytest

from sentinel.features import WINDOW_FEATURE_NAMES, DnsEvent, window_features
from sentinel.models import domain_model, registry, window_model
from sentinel.models.dataset import AttackRun, build_window_dataset, label_for, load_domain_list

T0 = datetime(2026, 11, 26, 14, 0, tzinfo=UTC)
SITES = ["google.com", "github.com", "wikipedia.org", "example.com", "debian.org", "bbc.co.uk"]


def benign_window(rng: random.Random) -> dict:
    evs = []
    t = 0.0
    for _ in range(rng.randint(3, 25)):
        t += rng.expovariate(1 / 3)
        site = rng.choice(SITES)
        evs.append(
            DnsEvent(
                T0 + timedelta(seconds=t),
                "10.10.10.1",
                rng.choice(["", "www.", "cdn."]) + site,
                rng.choice(["A", "AAAA"]),
            )
        )
    return window_features(evs)


def tunnel_window(rng: random.Random) -> dict:
    evs = [
        DnsEvent(
            T0 + timedelta(seconds=i * 0.4),
            "10.10.10.20",
            "".join(rng.choices("0123456789abcdef", k=40)) + ".t.evil.lab",
            "TXT",
        )
        for i in range(120)
    ]
    return window_features(evs)


@pytest.mark.parametrize("algo", ["iforest", "autoencoder"])
def test_window_model_separates_tunnel_from_benign(algo, tmp_path):
    rng = random.Random(1)
    benign = pd.DataFrame([benign_window(rng) for _ in range(300)])
    bundle = window_model.train(benign, algo=algo, percentile=99)
    attack = pd.DataFrame([tunnel_window(rng) for _ in range(10)])
    s_attack = bundle.estimator.score(window_model.to_matrix(attack))
    assert (s_attack >= bundle.threshold).all()

    # Round-trip through the registry (no DB)
    path = registry.save(bundle, conn=None, models_dir=tmp_path)
    loaded = registry.load_active(window_model.NAME, conn=None, models_dir=tmp_path)
    assert path.exists() and loaded.version == bundle.version
    np.testing.assert_allclose(loaded.estimator.score(window_model.to_matrix(attack)), s_attack)


def test_window_model_needs_data():
    with pytest.raises(ValueError):
        window_model.train(pd.DataFrame([dict.fromkeys(WINDOW_FEATURE_NAMES, 0.0)] * 10))


def test_domain_classifier_learns_random_names():
    rng = random.Random(7)
    words = [
        "shop",
        "news",
        "mail",
        "cloud",
        "blog",
        "photo",
        "music",
        "travel",
        "bank",
        "game",
        "home",
        "tech",
        "food",
        "sport",
        "city",
        "book",
        "car",
        "health",
        "art",
        "data",
    ]
    benign = [f"{a}{b}.{tld}" for a in words for b in words for tld in ("com", "org", "net")]
    dga = [
        "".join(rng.choices(string.ascii_lowercase + string.digits, k=rng.randint(12, 24)))
        + rng.choice([".com", ".net", ".info"])
        for _ in range(len(benign))
    ]
    df = pd.DataFrame({"qname": benign + dga, "label": [0] * len(benign) + [1] * len(dga)})
    bundle = domain_model.train(df, target_precision=0.95)
    assert bundle.metrics["roc_auc"] > 0.95
    p = domain_model.score(bundle, ["mailcloud.com", "x7kq2v9zjw1prt.info"], [None, None])
    assert p[1] > p[0]


def test_label_for_and_window_dataset():
    runs = [AttackRun(1, "tunneling", "10.10.10.20", T0, T0 + timedelta(minutes=2))]
    assert label_for(
        "10.10.10.20", T0 + timedelta(seconds=30), T0 + timedelta(seconds=90), runs
    ) == (1, "tunneling")
    assert label_for("10.10.10.1", T0, T0 + timedelta(minutes=1), runs) == (0, "benign")
    assert (
        label_for("10.10.10.20", T0 + timedelta(minutes=3), T0 + timedelta(minutes=4), runs)[0] == 0
    )

    evs = [
        DnsEvent(T0 + timedelta(seconds=s), ip, "a.example.com")
        for s, ip in [(1, "10.10.10.20"), (2, "10.10.10.1"), (200, "10.10.10.20")]
    ]
    df = build_window_dataset(evs, runs)
    assert len(df) == 3
    assert df["label"].sum() == 1
    assert set(WINDOW_FEATURE_NAMES) <= set(df.columns)


def test_load_domain_list(tmp_path):
    f = tmp_path / "list.csv"
    f.write_text("# comment\n1,google.com\n2,Example.ORG.\n\n3,1.2.3.4\nlocalhost\n")
    df = load_domain_list(f, label=0)
    assert df["qname"].tolist() == ["google.com", "example.org"]
    assert load_domain_list(f, label=1, limit=1)["label"].tolist() == [1]

import pytest

from sentinel.correlation import scoring


def test_combine_is_probabilistic_or():
    assert scoring.combine({}) == 0
    assert scoring.combine({"ml": 50}) == 50
    assert scoring.combine({"ml": 50, "suricata": 50}) == 75
    assert scoring.combine({"ml": 100}) == 100
    # clamped
    assert scoring.combine({"ml": 150, "intel": -5}) == 100


def test_more_sources_never_lower_risk():
    one = scoring.combine({"ml": 35})
    two = scoring.combine({"ml": 35, "zeek": 25})
    three = scoring.combine({"ml": 35, "zeek": 25, "intel": 50})
    assert one < two < three


def test_single_ml_source_is_not_critical():
    # Strongest possible window anomaly alone must stay below "critical"
    w = scoring.window_anomaly_weight(score=100, threshold=1)
    assert w == 55
    assert scoring.severity(scoring.combine({"ml": w})) in {"medium", "high"}


def test_ml_plus_ids_plus_intel_is_critical():
    risk = scoring.combine({"ml": 55, "suricata": 45, "intel": 50})
    assert scoring.severity(risk) == "critical"


@pytest.mark.parametrize(
    ("risk", "sev"), [(0, "low"), (39.9, "low"), (40, "medium"), (65, "high"), (85, "critical")]
)
def test_severity_bands(risk, sev):
    assert scoring.severity(risk) == sev


def test_severity_rank():
    assert scoring.severity_rank(None) == -1
    assert scoring.severity_rank("low") < scoring.severity_rank("critical")


def test_window_weight_monotonic():
    ws = [scoring.window_anomaly_weight(s, 1.0) for s in (0.5, 1, 2, 4, 8)]
    assert ws == sorted(ws)
    assert ws[0] == ws[1] == 35


def test_query_weight_grows_with_distinct_names():
    assert scoring.query_anomaly_weight(0.9, 1) < scoring.query_anomaly_weight(0.9, 50)
    assert scoring.query_anomaly_weight(1.0, 10_000) == 50


@pytest.mark.parametrize(
    ("features", "technique"),
    [
        ({"txt_ratio": 0.9}, "tunneling"),
        (
            {"max_subdomains_per_registered": 200, "mean_sub_entropy": 3.8, "nxdomain_ratio": 0.9},
            "nxdomain_flood",
        ),
        ({"max_subdomains_per_registered": 200, "mean_sub_entropy": 3.8}, "tunneling"),
        ({"nxdomain_ratio": 0.8, "unique_registered": 40}, "dga"),
        ({"query_rate": 100}, "query_flood"),
        ({"iat_cv": 0.02, "query_count": 6}, "beaconing"),
        ({}, "anomalous_behavior"),
    ],
)
def test_guess_technique(features, technique):
    assert scoring.guess_technique_from_window(features) == technique


def test_pick_technique_priority():
    assert scoring.pick_technique([None, "ids_alert", "tunneling", "query_flood"]) == "tunneling"
    assert scoring.pick_technique(["anomalous_behavior", "known_malicious"]) == "known_malicious"
    assert scoring.pick_technique([None]) is None

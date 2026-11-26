from datetime import UTC, datetime, timedelta

from sentinel.evaluation import Incident, Run, evaluate

T0 = datetime(2026, 11, 26, 14, 0, tzinfo=UTC)
M = timedelta(minutes=1)
ATT, HOST = "10.10.10.20", "10.10.10.1"


def run(i, technique, start_min, end_min, ip=ATT):
    return Run(i, f"s{i}", technique, ip, T0 + start_min * M, T0 + end_min * M)


def inc(i, technique, first_min, last_min, sev="high", ip=ATT, evidence=None):
    times = tuple(T0 + m * M for m in (evidence or [first_min, last_min]))
    return Incident(i, ip, technique, sev, T0 + first_min * M, T0 + last_min * M, times)


def test_detected_with_ttd_and_label():
    rep = evaluate(
        [run(1, "tunneling", 10, 15)],
        [inc(100, "tunneling", 11, 14, evidence=[11.5, 13])],
        period_hours=1,
    )
    (t,) = rep.techniques
    assert t.detected == 1 and t.labelled_correctly == 1
    assert t.ttd_seconds == [90.0]
    assert rep.false_positives == []
    assert rep.summary()["precision"] == 1.0


def test_missed_run_and_false_positive():
    rep = evaluate(
        [run(1, "dga", 10, 15)],
        [inc(100, "query_flood", 40, 41), inc(101, "dga", 50, 52, ip=HOST)],
        period_hours=2,
    )
    assert rep.techniques[0].detected == 0
    assert {i.id for i in rep.false_positives} == {100, 101}
    assert rep.summary()["fp_per_hour"] == 1.0


def test_grace_period_counts_late_detection():
    late = inc(100, "tunneling", 16, 16.5, evidence=[16])
    assert evaluate([run(1, "tunneling", 10, 15)], [late], 1, grace=2 * M).techniques[0].detected
    assert (
        not evaluate([run(1, "tunneling", 10, 15)], [late], 1, grace=0 * M).techniques[0].detected
    )


def test_low_severity_ignored():
    rep = evaluate(
        [run(1, "tunneling", 10, 15)],
        [inc(100, "tunneling", 11, 12, sev="low")],
        1,
        min_severity="medium",
    )
    assert rep.techniques[0].detected == 0
    assert rep.total_incidents == 0


def test_wrong_label_still_detected():
    rep = evaluate([run(1, "dga", 0, 5)], [inc(1, "anomalous_behavior", 1, 2)], 1)
    t = rep.techniques[0]
    assert t.detected == 1 and t.labelled_correctly == 0
    assert t.row()["label_accuracy"] == 0.0

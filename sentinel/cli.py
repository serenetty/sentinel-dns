"""`sentinel` command line: services, training, datasets, ground truth and evaluation."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

log = logging.getLogger("sentinel")


def _dt(s: str) -> datetime:
    """ISO timestamp, or relative like '2h' / '30m' / '1d' meaning 'that long ago'."""
    units = {"m": "minutes", "h": "hours", "d": "days"}
    if s[-1:] in units and s[:-1].isdigit():
        return datetime.now(UTC) - timedelta(**{units[s[-1]]: int(s[:-1])})
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


# -- services --------------------------------------------------------------------------


def cmd_pipeline(a: argparse.Namespace) -> None:
    """Scorer, then correlator, then notifier, every `interval` seconds, in one process
    (saves RAM compared with three services)."""
    from sentinel.alerting.notifier import Notifier
    from sentinel.clients import es_client, pg_connect
    from sentinel.config import get_settings
    from sentinel.correlation.engine import Correlator
    from sentinel.features.events import DNS_SOURCE_FIELDS
    from sentinel.ingest.reader import IncrementalReader, PgCursorStore
    from sentinel.models import domain_model, window_model
    from sentinel.models.registry import load_active
    from sentinel.models.scorer import Scorer, build_reader_filters

    s = get_settings()
    es, conn = es_client(s), pg_connect(s)
    wb, db_ = load_active(window_model.NAME, conn), load_active(domain_model.NAME, conn)
    for name, b in ((window_model.NAME, wb), (domain_model.NAME, db_)):
        log.info(
            "%s: %s",
            name,
            f"version {b.version}, threshold {b.threshold:.4f}"
            if b
            else "NOT TRAINED (detector disabled)",
        )
    reader = IncrementalReader(
        es,
        "scorer",
        "sentinel-raw-zeek-dns-*",
        PgCursorStore(conn),
        filters=build_reader_filters(),
        source_includes=DNS_SOURCE_FIELDS,
    )
    scorer = Scorer(es, wb, db_, seconds=s.window_seconds)
    corr = Correlator(
        es, conn, s.resolver_ip, s.lab_cidrs[0], merge=timedelta(minutes=s.incident_merge_minutes)
    )
    notifier = Notifier(
        conn, s.alert_min_severity, s.webhook_url, s.telegram_token, s.telegram_chat_id
    )

    stop = False

    def _stop(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    while not stop:
        t0 = time.monotonic()
        try:
            hits = reader.poll()
            written = scorer.process(hits)
            changed = corr.run_once()
            sent = notifier.run_once()
            log.info(
                "cycle: %d events, %d anomaly docs, %d incidents updated, %d alerts, "
                "%d open windows",
                len(hits),
                written,
                len(changed),
                sent,
                len(scorer.buffer),
            )
        except Exception:
            log.exception("pipeline cycle failed")
        if a.once:
            break
        time.sleep(max(0.0, a.interval - (time.monotonic() - t0)))


def cmd_api(a: argparse.Namespace) -> None:
    import uvicorn

    uvicorn.run("sentinel.api.app:app", host=a.host, port=a.port, log_level="info")


def cmd_benign(a: argparse.Namespace) -> None:
    from sentinel.config import get_settings
    from sentinel.traffic.benign import BenignGenerator, load_sites

    gen = BenignGenerator(
        a.resolver or get_settings().resolver_ip,
        load_sites(a.domains),
        users=a.users,
        mean_think_s=a.think,
        seed=a.seed,
    )
    log.info("benign traffic → %s with %d users (Ctrl-C to stop)", gen.resolver, gen.users)
    n = gen.run(a.duration)
    log.info("sent %d queries", n)


# -- intel ---------------------------------------------------------------------------------


def cmd_intel(a: argparse.Namespace) -> None:
    from sentinel.clients import pg_connect
    from sentinel.intel import loader

    conn = pg_connect()
    if a.file:
        lines = Path(a.file).read_text(encoding="utf-8", errors="replace").splitlines()
        source = a.source or Path(a.file).stem
    else:
        lines, source = loader.fetch_feed(a.feed), a.feed
    n = loader.store(conn, loader.parse_hostfile(lines), source, a.category)
    log.info("stored %d indicators from %s", n, source)


# -- datasets & training ---------------------------------------------------------------


def cmd_export(a: argparse.Namespace) -> None:
    from sentinel.clients import es_client, pg_connect
    from sentinel.models import dataset

    start, end = _dt(a.start), _dt(a.end) if a.end else datetime.now(UTC)
    conn = pg_connect()
    runs = dataset.load_attack_runs(conn, start, end, timedelta(seconds=a.grace))
    events = list(dataset.scan_dns_events(es_client(), start, end, a.src_ip or None))
    log.info("%d DNS events, %d attack runs in range", len(events), len(runs))
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    if a.kind == "windows":
        df = dataset.build_window_dataset(events, runs, a.window)
    else:
        df = dataset.build_query_dataset(events, runs)
    df.to_parquet(out) if out.suffix == ".parquet" else df.to_csv(out, index=False)
    log.info(
        "wrote %d rows to %s (label counts: %s)",
        len(df),
        out,
        df["label"].value_counts().to_dict() if len(df) else {},
    )


def _read_table(path: str):
    import pandas as pd

    return pd.read_parquet(path) if path.endswith(".parquet") else pd.read_csv(path)


def cmd_train_window(a: argparse.Namespace) -> None:
    from sentinel.clients import pg_connect
    from sentinel.models import registry, window_model

    df = _read_table(a.data)
    benign = df[df["label"] == 0] if "label" in df else df
    bundle = window_model.train(benign, algo=a.algo, percentile=a.percentile)
    if "label" in df and df["label"].nunique() == 2:
        bundle.metrics["eval_all"] = window_model.evaluate(bundle, df)
    path = registry.save(bundle, None if a.no_db else pg_connect(), activate=not a.no_activate)
    print(
        json.dumps(
            {"artifact": str(path), "params": bundle.params, "metrics": bundle.metrics},
            indent=2,
            default=str,
        )
    )


def cmd_train_domain(a: argparse.Namespace) -> None:
    import pandas as pd

    from sentinel.clients import pg_connect
    from sentinel.models import dataset, domain_model, registry

    parts = []
    for p in a.benign:
        parts.append(dataset.load_domain_list(Path(p), 0, a.limit))
    for p in a.malicious:
        parts.append(dataset.load_domain_list(Path(p), 1, a.limit))
    if a.synthetic_malicious:
        from sentinel.models.synthetic import synthetic_malicious

        benign_names = parts[0]["qname"].tolist() if a.benign else []
        names = synthetic_malicious(a.synthetic_malicious, benign_names)
        parts.append(pd.DataFrame({"qname": names, "label": 1}))
        log.warning("using %d SYNTHETIC malicious names (stand-in for real DGA data)", len(names))
    if a.labeled:
        lab = _read_table(a.labeled)
        parts.append(
            lab[["qname", "label"] + (["registered_domain"] if "registered_domain" in lab else [])]
        )
    df = pd.concat(parts, ignore_index=True)
    log.info("training on %d names (%s)", len(df), df["label"].value_counts().to_dict())
    bundle = domain_model.train(df, target_precision=a.target_precision)
    path = registry.save(bundle, None if a.no_db else pg_connect(), activate=not a.no_activate)
    print(json.dumps({"artifact": str(path), "metrics": bundle.metrics}, indent=2))


# -- ground truth & evaluation -----------------------------------------------------------


def cmd_run(a: argparse.Namespace) -> None:
    from sentinel import groundtruth
    from sentinel.clients import pg_connect

    conn = pg_connect()
    if a.action == "start":
        params = json.loads(a.params) if a.params else {}
        print(groundtruth.start_run(conn, a.scenario, a.technique, a.src_ip, a.target, params))
    elif a.action == "end":
        if not groundtruth.end_run(conn, a.id):
            sys.exit(f"run {a.id} not found or already ended")
    else:
        for r in groundtruth.list_runs(conn, a.limit):
            print(
                f"{r['id']:>5}  {r['started_at']:%Y-%m-%d %H:%M:%S}  "
                f"{(r['ended_at'] and r['ended_at'].strftime('%H:%M:%S')) or 'running':>8}  "
                f"{r['src_ip']:<15} {r['technique']:<16} {r['scenario']}"
            )


def cmd_evaluate(a: argparse.Namespace) -> None:
    from sentinel import evaluation
    from sentinel.clients import pg_connect

    start, end = _dt(a.start), _dt(a.end) if a.end else datetime.now(UTC)
    conn = pg_connect()
    runs, incidents = evaluation.load(conn, start, end)
    rep = evaluation.evaluate(
        runs,
        incidents,
        (end - start).total_seconds() / 3600,
        timedelta(seconds=a.grace),
        a.min_severity,
    )
    rows = [t.row() for t in rep.techniques]
    if a.json:
        print(
            json.dumps(
                {
                    "summary": rep.summary(),
                    "techniques": rows,
                    "false_positives": [fp.id for fp in rep.false_positives],
                },
                default=str,
            )
        )
        return
    cols = [
        "technique",
        "runs",
        "detected",
        "detection_rate",
        "label_accuracy",
        "ttd_median_s",
        "ttd_max_s",
    ]
    print("  ".join(f"{c:>14}" for c in cols))
    for r in rows:
        print("  ".join(f"{'-' if r[c] is None else r[c]!s:>14}" for c in cols))
    print()
    for k, v in rep.summary().items():
        print(f"{k:>16}: {v}")
    if rep.false_positives:
        print(
            "\nFalse-positive incidents:",
            ", ".join(f"#{i.id} ({i.src_ip}, {i.technique})" for i in rep.false_positives[:20]),
        )


def cmd_kibana(a: argparse.Namespace) -> None:
    import os

    from sentinel import kibana
    from sentinel.config import REPO_ROOT, get_settings

    get_settings()  # loads host/.env
    kibana.setup(
        a.url,
        "elastic",
        os.environ["ELASTIC_PASSWORD"],
        REPO_ROOT / "host" / "kibana" if a.import_saved else None,
    )


# -- parser ------------------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sentinel", description=__doc__)
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("pipeline", help="run scorer + correlator + notifier loop")
    s.add_argument("--interval", type=float, default=10.0)
    s.add_argument("--once", action="store_true")
    s.set_defaults(func=cmd_pipeline)

    s = sub.add_parser("api", help="REST API (incidents, attack runs)")
    s.add_argument("--host", default="10.10.10.1")
    s.add_argument("--port", type=int, default=8000)
    s.set_defaults(func=cmd_api)

    s = sub.add_parser("benign", help="generate benign DNS traffic against the lab resolver")
    s.add_argument("--resolver")
    s.add_argument("--domains", type=Path, help="Tranco-style list (rank,domain) or one per line")
    s.add_argument("--users", type=int, default=3)
    s.add_argument("--think", type=float, default=4.0, help="mean seconds between actions")
    s.add_argument("--duration", type=float, help="seconds (default: until Ctrl-C)")
    s.add_argument("--seed", type=int)
    s.set_defaults(func=cmd_benign)

    s = sub.add_parser("intel", help="load threat-intel indicators")
    s.add_argument("--feed", default="urlhaus", help="built-in feed name (default urlhaus)")
    s.add_argument("--file", help="local list instead of a feed")
    s.add_argument("--source", help="source name when using --file")
    s.add_argument("--category")
    s.set_defaults(func=cmd_intel)

    s = sub.add_parser("export", help="export a labeled dataset from Elasticsearch")
    s.add_argument("kind", choices=["windows", "queries"])
    s.add_argument("--start", required=True, help="ISO time or relative (6h, 2d)")
    s.add_argument("--end")
    s.add_argument("--src-ip", action="append")
    s.add_argument("--window", type=int, default=60)
    s.add_argument("--grace", type=int, default=60, help="seconds after a run still labeled attack")
    s.add_argument("--out", required=True, help=".csv (or .parquet if pyarrow is installed)")
    s.set_defaults(func=cmd_export)

    s = sub.add_parser("train-window", help="train the behavioral window model")
    s.add_argument("data", help="window dataset (.csv/.parquet) from `sentinel export windows`")
    s.add_argument("--algo", choices=["iforest", "autoencoder"], default="iforest")
    s.add_argument("--percentile", type=float, default=99.5)
    s.add_argument("--no-db", action="store_true", help="don't register in Postgres")
    s.add_argument("--no-activate", action="store_true")
    s.set_defaults(func=cmd_train_window)

    s = sub.add_parser("train-domain", help="train the per-query name classifier")
    s.add_argument("--benign", action="append", default=[], help="benign domain list (repeatable)")
    s.add_argument(
        "--malicious", action="append", default=[], help="DGA/malicious list (repeatable)"
    )
    s.add_argument("--labeled", help="labeled query dataset from `sentinel export queries`")
    s.add_argument(
        "--synthetic-malicious",
        type=int,
        default=0,
        metavar="N",
        help="add N synthetic machine-looking names as positives (stand-in data)",
    )
    s.add_argument("--limit", type=int, default=200_000, help="max names per list")
    s.add_argument("--target-precision", type=float, default=0.98)
    s.add_argument("--no-db", action="store_true")
    s.add_argument("--no-activate", action="store_true")
    s.set_defaults(func=cmd_train_domain)

    s = sub.add_parser("run", help="record attack runs (ground truth)")
    rs = s.add_subparsers(dest="action", required=True)
    r = rs.add_parser("start")
    r.add_argument("--scenario", required=True)
    r.add_argument("--technique", required=True)
    r.add_argument("--src-ip", default="10.10.10.20")
    r.add_argument("--target")
    r.add_argument("--params", help="JSON object")
    r = rs.add_parser("end")
    r.add_argument("id", type=int)
    r = rs.add_parser("list")
    r.add_argument("--limit", type=int, default=30)
    s.set_defaults(func=cmd_run)

    s = sub.add_parser("evaluate", help="detection metrics against recorded attack runs")
    s.add_argument("--start", required=True)
    s.add_argument("--end")
    s.add_argument("--grace", type=int, default=120)
    s.add_argument("--min-severity", default="medium")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_evaluate)

    s = sub.add_parser("kibana-setup", help="create Kibana data views (and import dashboards)")
    s.add_argument("--url", default="http://127.0.0.1:5601")
    s.add_argument("--import", dest="import_saved", action="store_true")
    s.set_defaults(func=cmd_kibana)
    return p


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logging.getLogger("elastic_transport").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    args.func(args)


if __name__ == "__main__":
    main()

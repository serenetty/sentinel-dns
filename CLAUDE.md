# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Internship project (Topic 18, 2 interns): real-time DNS traffic monitoring with a custom ML anomaly model and a multi-source correlation engine. The required technologies are DNS, TCP/UDP, Elasticsearch, Kibana and SQL. Missions: (1) real-time collection, (2) anomaly detection, (3) multi-source correlation, (4) dashboards and alerts, (5) evaluation on realistic attack scenarios. The phased plan (architecture rationale, ML features, attack scenarios, phases 1–7) is in `docs/plan.md`. All phases have code except the attack-scenario scripts. Unit tests cover features, models, scoring, evaluation and the reader. The SQL paths were checked against a real Postgres with the schema. The lab has not yet been deployed end to end. Write all docs in English (the original brief is in French).

## Commands

```bash
make help                     # list targets
make test                     # uv run pytest
uv run pytest tests/test_domain_features.py::test_split_registered -q   # single test
make lint / make fmt          # ruff check + format

make lab-up [VM=defense]      # libvirt network + VMs (infra/scripts/lab.sh)
make lab-down [VM=attacker]
make provision [LIMIT=defense]  # Ansible via uvx (ansible-core only, no collections)
make stack-up / stack-down    # host Docker stack: ES, Kibana, Postgres
make es-setup                 # re-apply ES users/roles/ILM/templates/pipelines (idempotent)
make ssh-defense / ssh-attacker
```

`host/.env` (copied from `host/.env.example`) holds all passwords and `ELASTIC_VERSION`. `make provision` sources it to pass `SENTINEL_WRITER_PASSWORD` to Filebeat.

## Architecture

Three machines on KVM/libvirt (`qemu:///system`), sized for a 16 GB host:

- **defense** (Ubuntu 24.04, 10.10.10.10): has two NICs. `wan0` is on libvirt `default` NAT and `lan0` is on `sentinel-lab`. It is the lab's **gateway** (nftables NAT; DNS that bypasses the resolver to the internet is rate-capped), its **resolver** (Unbound, reply logging) and its **sensor** (Zeek and Suricata on `lan0`). Filebeat ships everything to the host.
- **attacker** (Kali, 10.10.10.20): its default route and resolver are both the defense VM, so all of its traffic crosses the sensors. Unbound stub-delegates `evil.lab` to it. Tunnel/C2 servers (iodined, dnscat2) run only during scenarios and never as services, so the benign baseline stays clean.
- **host** (10.10.10.1 on `virbr10`): Docker Compose in `host/`. ES is published on `LAB_HOST_IP:9200`, so the `sentinel-lab` network must be up before `make stack-up`. Kibana and Postgres listen on localhost only.

`sentinel-lab` is isolated (no `<forward>`). VMs get static IPs from cloud-init network-config, matched by the fixed MACs in `lab.sh`. There is no DHCP.

### Data flow
Filebeat filestream inputs → index `sentinel-raw-<source>-YYYY.MM.dd`, where source is one of `unbound`, `zeek-dns`, `zeek-conn`, `suricata`, `auth`. Each input names an ES ingest pipeline (`host/elastic/pipelines/<name>.json`, loaded under the file's basename) that normalizes to ECS (`source.ip`, `dns.question.name`, `dns.question.registered_domain`, `rule.*`, …). Raw Zeek/Suricata records are kept under `zeek.*`/`suricata.*` but not indexed (`enabled: false`).
- Filebeat does **not** manage templates/ILM (`setup.template.enabled: false`). `host/elastic/templates/` and `setup.sh` own them. When adding a field to a pipeline, add its mapping to `sentinel-raw.json`.
- Suricata DNS events are dropped in Filebeat because Zeek is the DNS network source. Only `alert`/`anomaly` events are shipped.
- The Filebeat version on the VM is pinned and held to match `ELASTIC_VERSION` (`group_vars/all.yml: elastic_version`). Keep the two in sync.
- ES users: `sentinel_writer` (Filebeat, create-only on `sentinel-raw-*`) and `sentinel_app` (Python services: reads raw, writes `sentinel-anomalies-*` / `sentinel-incidents-*`).

### Storage split
Elasticsearch holds time-series events, anomaly scores and mirrored incidents for Kibana. PostgreSQL (`host/sql/01-schema.sql`, run only on first start of an empty volume) holds `attack_runs` (evaluation ground truth), `intel_indicators`, `model_runs` (registry, one active version per model), `incidents`/`incident_evidence`/`alerts`. Schema changes after first start need a manual migration or `docker compose down -v`.

### Python package (`sentinel/`, CLI entry point `sentinel`, see `sentinel/cli.py`)
- `features/` is the **single source of feature extraction** for training and live scoring; never re-implement features elsewhere. `domain.py` holds the per-query lexical features and `window.py` the per-client tumbling-window behavior. `FEATURE_NAMES` / `WINDOW_FEATURE_NAMES` fix the column order; trained models depend on it and tests assert it. Prefer the ES-provided `registered_domain` (PSL-aware) over the fallback in `split_registered`.
- `ingest/reader.py` tails indices on **`event.ingested`** (date_nanos, set by every ingest pipeline), not `@timestamp`, because Filebeat can deliver late. It uses PIT + `search_after` within a poll and `gte` plus a boundary-id set across polls. Cursors persist in Postgres `service_state`.
- `models/`:
  - `window_model` is unsupervised: Isolation Forest, or a bottleneck-MLP autoencoder (the "custom" model), trained on benign windows only. Its threshold is a percentile of the benign scores.
  - `domain_model` is a supervised gradient-boosting classifier on name features. Its threshold is chosen for a target precision.
  - `registry` writes `models/<name>-<version>.joblib` plus a `model_runs` row, with one active version per model.
  - `scorer` buffers events per (client, window) and scores a window only after it closes, plus a lateness margin. Domain scores are cached.
  - `dataset` builds labeled sets by joining events with `attack_runs`.
- `correlation/`:
  - `scoring.py` holds the pure logic. Signals from each source (`ml`, `suricata`, `intel`, `zeek`) carry a 0–100 weight. Risk = 1 − Π(1 − strongest weight per source), so repeating one source doesn't inflate the score. It also defines the severity bands and the technique priority.
  - `engine.py` collects signals over a lookback window each cycle, keyed by client IP, and merges them into the open incident seen within `merge` minutes. `incident_evidence UNIQUE (incident_id, es_ref)` de-duplicates overlapping lookbacks. Signals already attached to a closed incident never reopen it. Incidents are mirrored to `sentinel-incidents-YYYY.MM` (doc id = incident id).
- `alerting/notifier.py` sends a notification when an incident reaches `SENTINEL_ALERT_MIN_SEVERITY`, and again only when its severity rises (`incidents.alerted_severity`). It sends to a webhook or Telegram, or to the log if neither is configured. Notifications are sent from Python because Kibana's free tier only has Index/Server-log connectors.
- `sentinel pipeline` runs scorer → correlator → notifier in one process loop, which saves RAM.
- `api/app.py` (FastAPI, binds 10.10.10.1:8000) lets the attacker VM record `attack_runs`. Incident status changes are **localhost-only**, so the attacker can't dismiss its own incidents.
- `traffic/benign.py` generates the benign baseline. `evaluation.py` matches runs to incidents to compute detection rate, time to detect, label accuracy and false positives per hour.
- Attack-scenario scripts are not part of the repo. Run lab tools by hand, bracketed by `sentinel run start …` / `sentinel run end <id>`, so ground truth is recorded.

Typical ML workflow: `make benign` for a few hours → `sentinel export windows --start 6h --out data/windows.csv` → `sentinel train-window data/windows.csv [--algo autoencoder]` → `sentinel train-domain --benign data/tranco.csv --malicious data/dga.txt` → `make pipeline`. `make pipeline` loads the active models at startup, so restart it after training.

## Constraints
- RAM budget: ES heap 2 GB (container 3 GB), Kibana 1.2 GB, defense 2 GB, attacker 1.5 GB. Don't add Logstash, Kafka or other heavy services.
- Attack scenarios must target only lab addresses. They must record ground truth in `attack_runs`, because evaluation depends on it.
- Timestamps are UTC everywhere. VMs run chrony and correlation relies on aligned clocks.

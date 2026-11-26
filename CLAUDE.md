# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Internship project (Topic 18, 2 interns): real-time DNS traffic monitoring with a custom ML anomaly model and a multi-source correlation engine. The required technologies are DNS, TCP/UDP, Elasticsearch, Kibana and SQL. Missions: (1) real-time collection, (2) anomaly detection, (3) multi-source correlation, (4) dashboards and alerts, (5) evaluation on realistic attack scenarios. The phased plan (architecture rationale, ML features, attack scenarios, phases 1–7) is in `docs/plan.md`. Phase 1 (lab infra) and the collection part of phase 2 are written but have not yet been run end to end. Write all docs in English (the original brief is in French).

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

### Python package (`sentinel/`)
`sentinel/features` is the **single source of feature extraction** for both training and live scoring. Never re-implement features in notebooks. `FEATURE_NAMES` defines column order; tests assert that it stays stable. Prefer the ES-provided `registered_domain` (PSL-aware) over the fallback heuristic in `split_registered`. Planned modules (not yet written): `ingest` (incremental ES reader, `search_after` on `@timestamp`), `models`, `correlation` (join by client IP + registered domain + time window → weighted risk score), `alerting` (notifications are sent from Python because Kibana's free tier only has Index/Server-log connectors), `api` (FastAPI).

## Constraints
- RAM budget: ES heap 2 GB (container 3 GB), Kibana 1.2 GB, defense 2 GB, attacker 1.5 GB. Don't add Logstash, Kafka or other heavy services.
- Attack scenarios must target only lab addresses. They must record ground truth in `attack_runs`, because evaluation depends on it.
- Timestamps are UTC everywhere. VMs run chrony and correlation relies on aligned clocks.

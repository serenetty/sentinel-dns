# SENTINEL-DNS

Real-time DNS traffic monitoring with ML anomaly detection and multi-source correlation, tested against a reproducible attacker/defender lab.

**Author:** Sirine Zanina

**Stack:** Python, scikit-learn, pandas, FastAPI, PostgreSQL, Elasticsearch, Kibana, Filebeat, Unbound, Zeek, Suricata, libvirt/KVM, cloud-init, Ansible, Docker

## What it does

- **Collects DNS traffic** from an Unbound resolver, Zeek and Suricata, normalized to ECS fields in Elasticsearch.
- **Detects tunneling, DGA domains and flooding** with Isolation Forest and Gradient Boosting models that score every query and client.
- **Correlates** model scores, Suricata alerts and abuse.ch threat intel into risk-scored incidents.
- **Serves incidents** through a FastAPI API backed by PostgreSQL, with webhook alerts and Kibana dashboards.
- **Measures itself**: an attack simulator logs ground truth for every run, so detection rate and false positives are computed, not guessed.

## Lab topology

```
                internet
                   │ (libvirt "default" NAT)
             ┌─────┴──────┐ wan0
             │  defense   │ Unbound resolver · Zeek · Suricata · Filebeat · NAT gateway
             │ 10.10.10.10│ lan0
             └─────┬──────┘
   sentinel-lab ───┼──────────────────────────── 10.10.10.0/24, isolated (virbr10)
          ┌────────┴───┐                ┌────────────────┐
          │  attacker  │                │      host      │ Elasticsearch · Kibana · PostgreSQL
          │ 10.10.10.20│                │   10.10.10.1   │ sentinel ML/correlation services
          └────────────┘                └────────────────┘
```

- The attacker's only route and resolver is the defense VM, so every packet it sends crosses the sensors.
- The defense VM delegates `evil.lab` to the attacker, which acts as an attacker-controlled authoritative nameserver for tunneling/C2.
- Filebeat ships Unbound, Zeek (dns/conn), Suricata alerts and auth logs to `sentinel-raw-<source>-*` on the host. Elasticsearch ingest pipelines normalize them to ECS fields.

## Quick start

Requirements on the host: libvirt/KVM with `virt-install`, Docker, `uv`, and an SSH key at `~/.ssh/id_ed25519.pub`.

```bash
cp host/.env.example host/.env        # then set real passwords
make lab-up                           # network + VMs (downloads Ubuntu & Kali cloud images once)
make stack-up                         # Elasticsearch, Kibana (http://localhost:5601), Postgres
make provision                        # Ansible: defense first, then attacker
make ssh-attacker
dig example.com                       # on the attacker VM; shows up in Kibana under sentinel-raw-*
```

## Running the detection pipeline

```bash
make intel                            # load lab indicators (+ URLhaus if SENTINEL_ABUSECH_AUTH_KEY is set)
make benign DOMAINS=data/tranco.csv   # benign background traffic against the lab resolver
make pipeline                         # scorer + correlator + notifier loop
make api                              # REST API: incidents and attack runs
make kibana-setup                     # Kibana data views and dashboards
```

The models are trained from data exported out of Elasticsearch:

```bash
uv run sentinel export windows --start 2d --out data/windows.csv   # labeled per-client windows
uv run sentinel export queries --start 2d --out data/queries.csv   # labeled queries
uv run sentinel train-window data/windows.csv            # behavioural model per client and time window
uv run sentinel train-domain --benign data/tranco.csv --labeled data/queries.csv   # domain name classifier
```

## Measuring detection

Every attack launched from the attacker VM is recorded as a run with its scenario, technique, source IP and time window. Evaluation compares the incidents raised against those runs:

```bash
uv run sentinel run start --scenario <name> --technique <id>   # before the attack, prints the run id
uv run sentinel run end <id>                                   # after it
uv run sentinel run list                                       # recorded runs
make evaluate SINCE=24h                                        # detection rate and false positives
```

## Security of the stack

- **Least privilege:** Filebeat writes with a dedicated `sentinel_writer` account; the services read and write incidents with a separate `sentinel_app` account.
- **No secrets in Git:** passwords live in `host/.env`, which is git-ignored; `host/.env.example` documents the variables.
- **Isolated lab:** the attacker VM sits on an isolated network whose only exit is the defense gateway.

## Project layout

```
infra/       libvirt network, cloud-init and Ansible roles (common, defense, attacker), lab.sh
host/        Docker Compose stack, Elasticsearch users/templates/pipelines, SQL schema
sentinel/    ingest, features, models, correlation, alerting, evaluation, API, CLI
intel/       lab threat-intel indicators
tests/       pytest suite (40 tests)
docs/        plan and architecture diagram
```

## Tests

```bash
make test        # 40 pytest tests: features, models, scoring, evaluation, services
make lint
```

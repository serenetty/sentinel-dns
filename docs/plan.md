# SENTINEL-DNS: Plan

## Context
Project brief (Topic 18): *Real-time DNS traffic monitoring with multi-source anomaly correlation*.
Missions: (1) real-time DNS collection, (2) DNS anomaly detection (with a custom ML model), (3) a multi-source correlation engine, (4) dashboards and alerts, (5) evaluation on realistic scenarios.
Required technologies: DNS, TCP/UDP, Elasticsearch, Kibana, SQL.
Constraints: 3 machines (attacker VM, defense VM, host), KVM/libvirt, **16 GB host RAM**, Python.
The repo is empty, so this is a greenfield project.

## Recommended architecture (changes to the 3-machine idea)

The 3-machine split is right. These changes make it work on 16 GB and give the ML model something to learn from:

1. **The defense VM is the lab's DNS resolver and sensor.** Collection only happens if attack traffic passes through it. All lab clients use it as their resolver.
2. **Run the heavy stack on the host, not on the defense VM.** Elasticsearch, Kibana, PostgreSQL and the Python services go on the host in Docker Compose. The defense VM stays light (about 2 GB) and only collects and ships logs.
3. **Isolated lab network.** A libvirt network `sentinel-lab` at 10.10.10.0/24 with the host at .1, defense at .10 and attacker at .20. It is NAT'd only while provisioning, then isolated, so attack traffic never leaves the lab.
4. **Benign traffic is required.** Without a normal baseline, an anomaly model has nothing to compare against. A benign-traffic generator runs on the host (and optionally on the attacker VM between scenarios) and replays realistic lookups (Tranco top domains, mixed qtypes, browsing-like bursts).
5. **Record ground truth for evaluation (mission 5).** Every attack run writes `{scenario, technique, src_ip, start, end}` to PostgreSQL. Detections can then be scored for precision, recall and time to detect.
6. **A realistic tunneling setup.** The defense resolver forwards the zone `evil.lab` to the attacker VM, which acts as the authoritative server (iodine/dnscat2 server side). This matches how real DNS exfiltration reaches an attacker-controlled NS.
7. **Skip Logstash and Kafka** to save RAM. Use Filebeat with Elasticsearch ingest pipelines. The Python services read Elasticsearch incrementally (`search_after` on `@timestamp`, about 5–10 s cycles), which is near-real-time and enough for this scope.
8. **Use reproducible infrastructure.** `virt-install` + cloud-init and Ansible (run through `uv`) rebuild both VMs from scratch, which keeps the final presentation demo safe. Vagrant is not installed, so it was dropped.
9. **Revision during implementation: the defense VM is also the gateway.** It has two NICs, WAN on libvirt `default` NAT and LAN on an isolated `sentinel-lab`. The attacker routes through it, so Zeek and Suricata see all lab traffic. `sentinel-lab` stays isolated permanently.

### Machine roles
| Machine | OS / RAM | Runs |
|---|---|---|
| **Attacker** (10.10.10.20) | Kali, 2 GB | Attack scenario scripts, iodine/dnscat2 servers for `evil.lab`, ground-truth logger |
| **Defense** (10.10.10.10) | Ubuntu Server 24.04, 2–2.5 GB | **Unbound or BIND9** resolver with query logging, **Zeek** (dns.log, conn.log), **Suricata** (ET DNS rules), **Filebeat** (DNS logs, Zeek, Suricata eve.json, syslog/auth) → host ES |
| **Host** (10.10.10.1) | your Linux, Docker | Elasticsearch (2 GB heap), Kibana, PostgreSQL, `sentinel` Python services (ML scoring, correlator, alerter, small FastAPI), benign traffic generator |

### Multi-source data (mission 3)
1. Resolver query logs
2. Zeek dns.log and conn.log (network view, including direct-to-IP DNS that bypasses the resolver)
3. Suricata signature alerts
4. Defense host system logs
5. Threat-intel blocklists (abuse.ch / URLhaus domains, loaded into PostgreSQL)
6. The ML anomaly scores

The correlator joins these by **client IP + domain/eTLD+1 + time window** and gives each incident a weighted risk score. Example: a high ML score, plus a Suricata hit, plus a blocklist match on the same source within 5 minutes becomes a critical incident.

### ML model (mission 2)
- **Per-query features:** FQDN length, Shannon entropy, digit/consonant ratios, label count, longest label, qtype, response code, answer size, character n-gram statistics.
- **Per-client window features (60 s):** query rate, unique subdomains per parent domain, NXDOMAIN ratio, TXT/NULL ratio, bytes out/in, inter-arrival variance.
- **Models:**
  - (a) An unsupervised baseline (Isolation Forest, then an autoencoder as your custom model) trained on benign lab traffic, for windowed behavior.
  - (b) A supervised DGA/tunneling classifier (gradient boosting or a small char-CNN) trained on public data (Tranco benign plus DGA family lists) and lab captures.
- Models are versioned in `models/`. Evaluation metrics go to PostgreSQL.

### Attack scenarios (attacker VM, lab-only)
- DNS tunneling/exfiltration (iodine, dnscat2, custom base32 exfil script)
- DGA beaconing simulation
- NXDOMAIN / random-subdomain ("water torture") floods, rate-limited
- High-rate query flood against the resolver
- Unusual qtypes (TXT/ANY bursts)
- Spoofed-response / cache-poisoning attempts (scapy)
- Direct-to-external-DNS bypass (detected via Zeek only)

## Repository structure
```
SENTINEL-DNS/
├── infra/
│   ├── Vagrantfile               # libvirt provider, 2 VMs, sentinel-lab network
│   ├── network/sentinel-lab.xml
│   └── ansible/roles/{defense,attacker,common}/
├── host/
│   ├── docker-compose.yml        # elasticsearch, kibana, postgres, sentinel services
│   ├── elastic/                  # index templates, ingest pipelines, ILM
│   ├── kibana/                   # exported dashboards (.ndjson)
│   └── sql/schema.sql            # incidents, alerts, attack_runs, intel, model_runs
├── sentinel/                     # Python package (pyproject.toml, uv)
│   ├── ingest/                   # ES incremental reader
│   ├── features/                 # per-query + window feature extraction (shared by train & serve)
│   ├── models/                   # training, scoring, model registry
│   ├── correlation/              # rules + scoring, writes incidents to PG and ES
│   ├── alerting/                 # webhook/email/Telegram notifier
│   └── api/                      # FastAPI: incidents, health, ground-truth endpoint
├── attacks/                      # scenario scripts + ground-truth logger client
├── traffic/                      # benign traffic generator
├── notebooks/                    # EDA, model experiments
├── tests/
├── data/                         # gitignored: pcaps, datasets, exports
└── docs/                         # architecture diagram, report material
```
Feature extraction lives in one module (`sentinel/features`) and is shared by training and live scoring, so the two can't drift apart.

## Implementation phases
1. **Lab infra:** Vagrantfile, libvirt network, Ansible roles. Set the attacker VM's resolver to the defense VM.
2. **Collection (M1):** Docker Compose stack on the host. Unbound + Zeek + Suricata + Filebeat on the defense VM. ES index templates and ingest pipelines (ECS-style `dns.*` fields). Check that queries show up in Kibana within seconds.
3. **Baseline and dataset:** run the benign generator for several hours and capture data. Run each attack scenario with ground truth logged. Export labeled datasets.
4. **Detection (M2):** features, model training notebooks, then the `sentinel.models` scoring service writing to `sentinel-anomalies-*`.
5. **Correlation (M3):** intel loader, correlation rules, incident store in PostgreSQL and the `sentinel-incidents` index.
6. **Dashboards and alerts (M4):** Kibana dashboards (traffic overview, top talkers, anomaly timeline, incident view) and the alerter service. Kibana's free tier only has Index/Server-log connectors, so notifications go out from Python.
7. **Evaluation (M5):** a script joins `attack_runs` with incidents to compute per-scenario detection rate, false positives on benign periods and mean time to detect. Iterate on features and thresholds.

## Verification
- `vagrant up` brings up both VMs. From the attacker VM, `dig @10.10.10.10 example.lab` resolves, and the query appears in Kibana in under 10 s.
- `docker compose ps` shows the stack healthy. ES heap is limited to 2 GB, and total host memory use stays below about 13 GB with both VMs running.
- `pytest` passes, including unit tests for feature extraction (entropy and window aggregates on fixed inputs).
- Each attack scenario script produces an incident with the right technique label. The evaluation script prints a per-scenario metrics table.
- A benign-only run of 1 hour or more produces an acceptable false-positive rate (target to be set).

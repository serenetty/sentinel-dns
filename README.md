# SENTINEL-DNS

Real-time DNS traffic monitoring with ML anomaly detection and multi-source correlation (Topic 18).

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

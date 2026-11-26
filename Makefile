SHELL := /bin/bash
COMPOSE := docker compose -f host/docker-compose.yml
ANSIBLE := uvx --from ansible-core==2.19.* ansible-playbook
SSH := ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null

.PHONY: help pipeline api benign intel kibana-setup evaluate lab-fetch lab-up lab-down lab-status provision stack-up stack-down es-setup \
        ssh-defense ssh-attacker test lint fmt check-env

help:
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

check-env:
	@test -f host/.env || { echo "host/.env missing: cp host/.env.example host/.env and edit it"; exit 1; }

## Lab VMs (libvirt qemu:///system)
lab-fetch: ## Download VM base images only (no RAM needed)
	infra/scripts/lab.sh fetch $(VM)
lab-up: ## Create sentinel-lab network and both VMs (VM=defense|attacker for one)
	infra/scripts/lab.sh up $(VM)
lab-down: ## Destroy VMs (VM=defense|attacker for one)
	infra/scripts/lab.sh down $(VM)
lab-status: ## Show lab network and VMs
	infra/scripts/lab.sh status
provision: check-env ## Configure VMs with Ansible (LIMIT=defense|attacker)
	set -a; . host/.env; set +a; cd infra/ansible && $(ANSIBLE) site.yml $(if $(LIMIT),--limit $(LIMIT))
ssh-defense:
	$(SSH) sentinel@10.10.10.10
ssh-attacker:
	$(SSH) sentinel@10.10.10.20

## Host stack (Docker)
stack-up: check-env ## Start Elasticsearch, Kibana, Postgres (lab network must be up)
	$(COMPOSE) up -d
stack-down: ## Stop the host stack (keeps volumes)
	$(COMPOSE) down
es-setup: check-env ## Re-apply ES users, templates and pipelines
	$(COMPOSE) run --rm es-setup

## SENTINEL services (run on the host; stack must be up)
pipeline: ## Scorer + correlator + alerter loop
	uv run sentinel pipeline
api: ## REST API on the lab bridge (attack-run recording, incidents)
	uv run sentinel api
benign: ## Benign DNS traffic from the host (DOMAINS=path/to/tranco.csv)
	uv run sentinel benign $(if $(DOMAINS),--domains $(DOMAINS))
intel: ## Load lab indicators (+ URLhaus if SENTINEL_ABUSECH_AUTH_KEY is set)
	uv run sentinel intel --file intel/lab-indicators.txt --category lab-c2
	set -a; . host/.env; set +a; [ -z "$$SENTINEL_ABUSECH_AUTH_KEY" ] || uv run sentinel intel --feed urlhaus
kibana-setup: ## Create Kibana data views (+ import host/kibana/*.ndjson)
	uv run sentinel kibana-setup --import
evaluate: ## Detection metrics for the last SINCE (default 24h)
	uv run sentinel evaluate --start $(or $(SINCE),24h)

## Python
test: ## Run the test suite
	uv run pytest
lint: ## Lint Python code
	uv run ruff check . && uv run ruff format --check .
fmt:
	uv run ruff check --fix . && uv run ruff format .

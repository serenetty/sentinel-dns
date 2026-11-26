-- SENTINEL-DNS relational store. Postgres runs this on first start only (empty volume).
-- Time-series events live in Elasticsearch. This database holds what needs joins,
-- lifecycle state, or ground truth.

-- Ground truth: one row per attack scenario execution (written by attacks/ scripts)
CREATE TABLE attack_runs (
    id          BIGSERIAL PRIMARY KEY,
    scenario    TEXT        NOT NULL,           -- e.g. 'dns_tunnel_iodine'
    technique   TEXT        NOT NULL,           -- e.g. 'tunneling', 'dga', 'nxdomain_flood'
    src_ip      INET        NOT NULL,
    target      TEXT,                           -- domain or resolver targeted
    params      JSONB       NOT NULL DEFAULT '{}',
    started_at  TIMESTAMPTZ NOT NULL,
    ended_at    TIMESTAMPTZ,
    CHECK (ended_at IS NULL OR ended_at >= started_at)
);
CREATE INDEX attack_runs_time ON attack_runs (started_at, ended_at);

-- Threat-intel indicators (blocklists) used by the correlator
CREATE TABLE intel_indicators (
    indicator   TEXT        NOT NULL,           -- domain (registered or FQDN) or IP
    kind        TEXT        NOT NULL CHECK (kind IN ('domain', 'ip')),
    source      TEXT        NOT NULL,           -- feed name
    category    TEXT,
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (indicator, source)
);

-- Trained model versions and their offline evaluation
CREATE TABLE model_runs (
    id          BIGSERIAL PRIMARY KEY,
    model_name  TEXT        NOT NULL,           -- e.g. 'window_iforest', 'dga_char_cnn'
    version     TEXT        NOT NULL,
    artifact    TEXT        NOT NULL,           -- path under models/
    trained_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    params      JSONB       NOT NULL DEFAULT '{}',
    metrics     JSONB       NOT NULL DEFAULT '{}',
    active      BOOLEAN     NOT NULL DEFAULT false,
    UNIQUE (model_name, version)
);
-- At most one active version per model
CREATE UNIQUE INDEX model_runs_one_active ON model_runs (model_name) WHERE active;

-- Correlated incidents (also mirrored to the ES index sentinel-incidents-* for Kibana)
CREATE TABLE incidents (
    id          BIGSERIAL PRIMARY KEY,
    src_ip      INET        NOT NULL,
    domain      TEXT,                           -- registered domain, when applicable
    technique   TEXT,                           -- best-guess label from the correlator
    risk_score  REAL        NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    severity    TEXT        NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status      TEXT        NOT NULL DEFAULT 'open'
                            CHECK (status IN ('open', 'acknowledged', 'resolved', 'false_positive')),
    alerted_severity TEXT,                      -- highest severity already notified (NULL = none)
    first_seen  TIMESTAMPTZ NOT NULL,
    last_seen   TIMESTAMPTZ NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX incidents_src_time ON incidents (src_ip, last_seen);
CREATE INDEX incidents_open ON incidents (status) WHERE status = 'open';

-- Evidence contributing to an incident, one row per signal
CREATE TABLE incident_evidence (
    id          BIGSERIAL PRIMARY KEY,
    incident_id BIGINT      NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    source      TEXT        NOT NULL CHECK (source IN ('ml', 'suricata', 'intel', 'zeek', 'resolver', 'system')),
    detail      TEXT        NOT NULL,
    score       REAL,
    es_ref      TEXT        NOT NULL,           -- index/_id of the originating doc, or a synthetic key
    observed_at TIMESTAMPTZ NOT NULL,
    UNIQUE (incident_id, es_ref)
);
CREATE INDEX incident_evidence_incident ON incident_evidence (incident_id);

-- Cursors of the incremental Elasticsearch readers (one row per consumer)
CREATE TABLE service_state (
    name        TEXT PRIMARY KEY,
    cursor      TEXT,                           -- last processed event.ingested (ISO, nanos)
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Notifications sent for incidents
CREATE TABLE alerts (
    id          BIGSERIAL PRIMARY KEY,
    incident_id BIGINT      NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    channel     TEXT        NOT NULL,           -- 'webhook', 'email', 'telegram', ...
    sent_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    ok          BOOLEAN     NOT NULL,
    response    TEXT
);

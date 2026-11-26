#!/bin/sh
# Idempotent Elasticsearch bootstrap, run by the es-setup compose service.
set -eu
ES=http://elasticsearch:9200
D=/elastic

req() { # method path [file|-]
  if [ $# -ge 3 ]; then
    code=$(curl -s -o /tmp/out -w '%{http_code}' -u "elastic:$ELASTIC_PASSWORD" \
      -X "$1" "$ES$2" -H 'Content-Type: application/json' --data-binary @"$3")
  else
    code=$(curl -s -o /tmp/out -w '%{http_code}' -u "elastic:$ELASTIC_PASSWORD" -X "$1" "$ES$2")
  fi
  case "$code" in 2*) echo "ok   $1 $2" ;; *) echo "FAIL $1 $2 -> $code"; cat /tmp/out; echo; exit 1 ;; esac
}

json() { printf '%s' "$1" > /tmp/body; echo /tmp/body; }

# The healthcheck can pass a moment before the security layer accepts requests
i=0
until curl -fs -o /dev/null -u "elastic:$ELASTIC_PASSWORD" "$ES/_security/_authenticate"; do
  i=$((i + 1)); [ "$i" -ge 60 ] && { echo "Elasticsearch security not ready after 120s"; exit 1; }
  sleep 2
done

echo "== Built-in users"
req POST /_security/user/kibana_system/_password "$(json "{\"password\":\"$KIBANA_SYSTEM_PASSWORD\"}")"

echo "== Roles and users"
req PUT /_security/role/sentinel_writer "$D/security/role-sentinel_writer.json"
req PUT /_security/role/sentinel_app "$D/security/role-sentinel_app.json"
req PUT /_security/user/sentinel_writer \
  "$(json "{\"password\":\"$SENTINEL_WRITER_PASSWORD\",\"roles\":[\"sentinel_writer\"]}")"
req PUT /_security/user/sentinel_app \
  "$(json "{\"password\":\"$SENTINEL_APP_PASSWORD\",\"roles\":[\"sentinel_app\"]}")"

echo "== ILM"
req PUT /_ilm/policy/sentinel-retention "$D/ilm/sentinel-retention.json"

echo "== Index templates"
for f in "$D"/templates/*.json; do
  req PUT "/_index_template/$(basename "$f" .json)" "$f"
done

echo "== Ingest pipelines"
for f in "$D"/pipelines/*.json; do
  req PUT "/_ingest/pipeline/$(basename "$f" .json)" "$f"
done

echo "Elasticsearch setup complete"

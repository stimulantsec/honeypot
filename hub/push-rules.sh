#!/usr/bin/env bash
# Push the hub's alert rules to any Grafana over its API (for instances that don't mount hub/grafana/provisioning).
# Usage: GRAFANA_URL=https://grafana.example GRAFANA_TOKEN=glsa_... hub/push-rules.sh [rules.yaml]
# Needs python3 with PyYAML, and a service-account token with the Admin role. Rules land in folder "Honeypot", editable in the UI;
# re-running overwrites them from the file. Datasource UIDs in the file (loki, mimir) must exist on the target.
set -euo pipefail
: "${GRAFANA_URL:?set GRAFANA_URL}" "${GRAFANA_TOKEN:?set GRAFANA_TOKEN}"
rules=${1:-$(dirname "$0")/grafana/provisioning/alerting/rules.yaml}
api() { curl -fsS -H "Authorization: Bearer $GRAFANA_TOKEN" -H 'Content-Type: application/json' -H 'X-Disable-Provenance: true' "$@"; }
curl -sS -o /dev/null -H "Authorization: Bearer $GRAFANA_TOKEN" -H 'Content-Type: application/json' \
  -d '{"uid":"honeypot","title":"Honeypot"}' "$GRAFANA_URL/api/folders" || true  # already exists → 409, fine
python3 - "$rules" <<'PY' | while read -r group body; do
import json, sys, yaml
for g in yaml.safe_load(open(sys.argv[1]))["groups"]:
    secs = int(g["interval"].rstrip("m")) * 60  # shortcut: only "Nm" intervals, extend if a group uses s/h
    rules = [dict(r, folderUID="honeypot", ruleGroup=g["name"], orgID=1) for r in g["rules"]]
    print(g["name"], json.dumps({"title": g["name"], "interval": secs, "rules": rules}))
PY
  api -X PUT -d "$body" "$GRAFANA_URL/api/v1/provisioning/folder/honeypot/rule-groups/$group" >/dev/null && echo "pushed group $group"
done

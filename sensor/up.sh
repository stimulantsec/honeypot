#!/usr/bin/env bash
# Start (or refresh) the sensor. Also run at boot by honeypot.service.
set -euo pipefail
cd /opt/honeypot
./firewall.sh
docker compose up -d --build --remove-orphans
docker compose restart suricata alloy  # pick up edited bind-mounted configs
./firewall.sh

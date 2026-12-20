#!/usr/bin/env bash
# Turn a fresh Linux box into a sensor. Run as root by `hpctl deploy`. The box should be dedicated:
# this rewrites /etc/docker/daemon.json and (unless MOVE_SSH=0) moves sshd off port 22.
set -euo pipefail
cd /opt/honeypot
: "${SENSOR:?}" "${HUB_ADDR:?}"
MGMT_PORT=${MGMT_PORT:-64295} MOVE_SSH=${MOVE_SSH:-1} HP_RUNTIME=${HP_RUNTIME:-runsc}
[[ ${ADMIN_CIDR:-} == *:* || ${ADMIN_CIDR:-} == "" || $MOVE_SSH != 1 ]] && ADMIN_CIDR=""  # shortcut: IPv4 admin restriction only
[[ -n $ADMIN_CIDR && $ADMIN_CIDR != */* ]] && ADMIN_CIDR+=/32
export DEBIAN_FRONTEND=noninteractive

command -v curl >/dev/null || { apt-get update -q && apt-get install -yq curl; }
command -v docker >/dev/null || curl -fsSL https://get.docker.com | sh
command -v iptables >/dev/null || apt-get install -yq iptables

if [[ $HP_RUNTIME == runsc ]] && ! command -v runsc >/dev/null; then
  # shortcut: gVisor from its signed apt repo, so Debian/Ubuntu only; other distros fall back to runc below
  if command -v apt-get >/dev/null; then
    apt-get install -yq gnupg >/dev/null
    curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor --yes -o /usr/share/keyrings/gvisor.gpg
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor.gpg] https://storage.googleapis.com/gvisor/releases release main" \
      > /etc/apt/sources.list.d/gvisor.list
    apt-get update -q && apt-get install -yq runsc
  fi
fi

# Fixed decoy subnet (firewall + IDS rules depend on it), no container-to-container traffic, gVisor runtime.
want='{"bip":"172.30.0.1/24","icc":false,"ip6tables":false,"runtimes":{"runsc":{"path":"/usr/bin/runsc"}},"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"3"}}'
if [[ "$(cat /etc/docker/daemon.json 2>/dev/null)" != "$want" ]]; then
  mkdir -p /etc/docker
  [[ -e /etc/docker/daemon.json ]] && cp /etc/docker/daemon.json /etc/docker/daemon.json.pre-honeypot
  echo "$want" > /etc/docker/daemon.json
  systemctl restart docker
fi

if [[ $HP_RUNTIME == runsc ]] && ! docker run --rm --runtime=runsc --network none alpine true; then
  [[ ${REQUIRE_GVISOR:-} == 1 ]] && { echo "gVisor does not work on this host" >&2; exit 1; }
  echo "!!! WARNING: gVisor (runsc) does not work here. Falling back to runc: decoys share the host kernel. !!!" >&2
  HP_RUNTIME=runc
fi

if [[ $MOVE_SSH == 1 ]] && ! grep -qs "^Port $MGMT_PORT" /etc/ssh/sshd_config.d/00-honeypot.conf; then
  echo "Port $MGMT_PORT" > /etc/ssh/sshd_config.d/00-honeypot.conf
  sshd -t
  systemctl daemon-reload
  # Ubuntu >= 22.10 socket-activates sshd; the port then lives in the regenerated ssh.socket.
  if systemctl is-active -q ssh.socket; then systemctl restart ssh.socket; fi
  systemctl restart ssh 2>/dev/null || systemctl restart sshd
fi

cat > .env <<ENV
SENSOR=$SENSOR
HUB_ADDR=$HUB_ADDR
HP_RUNTIME=$HP_RUNTIME
CATCHALL_PORTS=${CATCHALL_PORTS:-}
EXT_IF=$(ip -o route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p')
MGMT_PORT=$MGMT_PORT
MOVE_SSH=$MOVE_SSH
ADMIN_CIDR=$ADMIN_CIDR
ENV

cat > /etc/systemd/system/honeypot.service <<UNIT
[Unit]
Description=Honeypot sensor
After=docker.service network-online.target
Requires=docker.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/honeypot/up.sh
[Install]
WantedBy=multi-user.target
UNIT
# IDS rules are the "known exploit" list the analyzer relies on: refresh daily and reload without dropping capture.
cat > /etc/systemd/system/honeypot-rules.service <<UNIT
[Unit]
Description=Refresh honeypot IDS rules
After=honeypot.service
[Service]
Type=oneshot
WorkingDirectory=/opt/honeypot
ExecStart=$(command -v docker) compose run --rm rules
ExecStart=$(command -v docker) compose exec -T suricata suricatasc -c reload-rules
UNIT
cat > /etc/systemd/system/honeypot-rules.timer <<UNIT
[Unit]
Description=Daily honeypot IDS rule refresh
[Timer]
OnCalendar=daily
RandomizedDelaySec=6h
Persistent=true
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable -q honeypot.service
systemctl enable -q --now honeypot-rules.timer
./up.sh
echo "sensor $SENSOR up (runtime: $HP_RUNTIME)"

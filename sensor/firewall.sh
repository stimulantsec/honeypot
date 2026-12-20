#!/usr/bin/env bash
# Idempotent. Run before the decoys start (containment) and again after (catch-all DNAT needs the container IP).
set -euo pipefail
cd /opt/honeypot; . ./.env
BR=docker0

chain() { iptables -t "$1" -N "$2" 2>/dev/null || iptables -t "$1" -F "$2"; }
jump()  { iptables -t "$1" -C "${@:2}" 2>/dev/null || iptables -t "$1" "${JUMP_OP:--I}" "${@:2}"; }

# Containment: decoys may answer connections, never start one (to the internet, the host, or the hub).
chain filter HP-FWD
iptables -A HP-FWD -i $BR -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A HP-FWD -i $BR -j DROP
chain filter HP-IN
iptables -A HP-IN -i $BR -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A HP-IN -i $BR -j DROP
[[ -n ${ADMIN_CIDR:-} ]] && iptables -A HP-IN -p tcp --dport "$MGMT_PORT" ! -s "$ADMIN_CIDR" -j DROP
jump filter DOCKER-USER -j HP-FWD
jump filter INPUT -j HP-IN

# Catch-all: every TCP port nothing else claims goes to the catchall container, port preserved.
# UDP only for a fixed list (same as UDP_PORTS in catchall.py): a blanket rule would take the host's own UDP services (a VPN, say).
UDP_PORTS=53,123,161,389,1900,11211
chain nat HP-CATCHALL
ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' honeypot-catchall-1 2>/dev/null || true)
if [[ $ip =~ ^[0-9.]+$ ]]; then  # a stopped container reports no (or a placeholder) address
  [[ ${MOVE_SSH:-0} == 1 ]] && iptables -t nat -A HP-CATCHALL -p tcp --dport "$MGMT_PORT" -j RETURN
  iptables -t nat -A HP-CATCHALL -p tcp -j DNAT --to-destination "$ip"
  iptables -A HP-FWD -o $BR -d "$ip" -p tcp -j ACCEPT
  iptables -t nat -A HP-CATCHALL -p udp -m multiport --dports $UDP_PORTS -j DNAT --to-destination "$ip"
  iptables -A HP-FWD -o $BR -d "$ip" -p udp -m multiport --dports $UDP_PORTS -j ACCEPT
fi
# Appended, so Docker's own published-port rules (cowrie, dionaea) win.
JUMP_OP=-A jump nat PREROUTING -i "$EXT_IF" -p tcp -m addrtype --dst-type LOCAL -j HP-CATCHALL
JUMP_OP=-A jump nat PREROUTING -i "$EXT_IF" -p udp -m addrtype --dst-type LOCAL -j HP-CATCHALL

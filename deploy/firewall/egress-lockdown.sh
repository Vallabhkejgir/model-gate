#!/usr/bin/env bash
# deploy/firewall/egress-lockdown.sh
# Host UFW + iptables DOCKER-USER egress jail for Model-Gate Tor Hidden Service deployment.
# 1. Blocks all inbound clearnet HTTP ports (80, 443, 8000).
# 2. Restricts model-gate (172.28.0.10) outbound clearnet traffic strictly to
#    generativelanguage.googleapis.com:443 (blocking reverse shells and arbitrary exfiltration).
set -euo pipefail

MG_CONTAINER_IP="${MG_CONTAINER_IP:-172.28.0.10}"
TOR_CONTAINER_IP="${TOR_CONTAINER_IP:-172.28.0.20}"
UPSTREAM_HOST="${UPSTREAM_HOST:-generativelanguage.googleapis.com}"
IPSET_NAME="gemini_upstream_v4"

# 1. Configure UFW inbound lockdown on the host
if command -v ufw >/dev/null 2>&1; then
    ufw default deny incoming
    ufw default allow outgoing
    ufw deny in 8000/tcp
    ufw deny in 80/tcp
    ufw deny in 443/tcp
fi

# 2. Populate ipset with current IPv4 records for generativelanguage.googleapis.com
ipset create "${IPSET_NAME}" hash:ip family inet timeout 3600 -exist
for ip in $(dig +short A "${UPSTREAM_HOST}" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'); do
    ipset add "${IPSET_NAME}" "${ip}" timeout 3600 -exist
done

# 3. Block both containers from reaching private RFC1918 networks or cloud metadata (169.254.169.254)
for priv in 169.254.0.0/16 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16; do
    iptables -I DOCKER-USER -s "${MG_CONTAINER_IP}" -d "${priv}" -j DROP
    iptables -I DOCKER-USER -s "${TOR_CONTAINER_IP}" -d "${priv}" -j DROP
done

# 4. Allow established return traffic to model-gate
iptables -I DOCKER-USER -d "${MG_CONTAINER_IP}" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# 5. Allow model-gate outbound TCP 443 ONLY to generativelanguage.googleapis.com ipset; DROP all other egress
iptables -A DOCKER-USER -s "${MG_CONTAINER_IP}" -p tcp --dport 443 -m set --match-set "${IPSET_NAME}" dst -j ACCEPT
iptables -A DOCKER-USER -s "${MG_CONTAINER_IP}" -j DROP

echo "[OK] Egress lockdown active: ${MG_CONTAINER_IP} restricted exclusively to ${UPSTREAM_HOST}:443."

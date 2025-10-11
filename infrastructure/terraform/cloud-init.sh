#!/bin/bash
set -euo pipefail
dnf install -y docker git
systemctl enable --now docker
systemctl enable --now amazon-ssm-agent
install -d -m 0755 /usr/local/lib/docker/cli-plugins
compose_version=v2.40.3
compose_asset=docker-compose-linux-x86_64
curl -fLS "https://github.com/docker/compose/releases/download/$compose_version/$compose_asset" \
  -o "/usr/local/lib/docker/cli-plugins/$compose_asset"
curl -fLS "https://github.com/docker/compose/releases/download/$compose_version/$compose_asset.sha256" \
  -o "/usr/local/lib/docker/cli-plugins/$compose_asset.sha256"
cd /usr/local/lib/docker/cli-plugins
sha256sum -c "$compose_asset.sha256"
install -m 0755 "$compose_asset" docker-compose
rm -f "$compose_asset" "$compose_asset.sha256"
# Allow IMDSv2 from the gateway's edge address and reject it for other bridged containers.
iptables -C DOCKER-USER -d 169.254.169.254/32 ! -s 172.29.64.11/32 -j REJECT 2>/dev/null \
  || iptables -I DOCKER-USER -d 169.254.169.254/32 ! -s 172.29.64.11/32 -j REJECT
cat > /etc/systemd/system/cloudshield-imds.service <<'UNIT'
[Unit]
Description=Restrict EC2 metadata access from Docker containers
After=docker.service
Requires=docker.service
PartOf=docker.service
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'iptables -C DOCKER-USER -d 169.254.169.254/32 ! -s 172.29.64.11/32 -j REJECT || iptables -I DOCKER-USER -d 169.254.169.254/32 ! -s 172.29.64.11/32 -j REJECT'
RemainAfterExit=yes
[Install]
WantedBy=docker.service
UNIT
systemctl daemon-reload
systemctl enable --now cloudshield-imds.service

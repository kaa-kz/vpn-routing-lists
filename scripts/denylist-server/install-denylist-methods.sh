#!/usr/bin/env bash
set -euo pipefail
umask 077

PROGRAM=${0##*/}
ROOT=/etc/vpn-denylist
SERVER_ID=
INTERFACES=

usage() {
  cat <<'EOF'
Usage: install-denylist-methods.sh --server-id ID [--interfaces "amn0 docker0 br-..."]

Idempotently adopts a recognized Method 1 / Method 3 installation and installs
only a missing method. It does not install or activate a denylist release.
EOF
}

die() { printf 'ERROR %s\n' "$*" >&2; exit 1; }
unit_exists() { systemctl cat "$1" >/dev/null 2>&1; }

while (($#)); do
  case "$1" in
    --server-id) SERVER_ID=${2-}; shift 2 ;;
    --interfaces) INTERFACES=${2-}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

(( EUID == 0 )) || die "run as root"
[[ $SERVER_ID =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die "invalid --server-id"
command -v systemctl >/dev/null || die "systemd is required"
command -v ip >/dev/null || die "iproute2 is required"

if [[ -z $INTERFACES ]]; then
  INTERFACES=$(ip -o link show | awk -F': ' '$2 == "amn0" || $2 == "docker0" || $2 ~ /^br-/ {print $2}' | sort -u | xargs)
fi
[[ -n $INTERFACES ]] || die "no VPN interfaces detected; pass --interfaces"
for iface in $INTERFACES; do
  [[ $iface =~ ^[A-Za-z0-9_.:-]+$ ]] || die "invalid interface: $iface"
  ip link show dev "$iface" >/dev/null 2>&1 || die "interface does not exist: $iface"
done

M1_KIND=
M1_DNS_SERVICE=
M1_FIREWALL_SERVICE=
M3_KIND=
M3_OBSERVER_SERVICE=
M3_ENFORCER_SERVICE=

if unit_exists atakan-dns-policy.service && unit_exists atakan-dns-policy-firewall.service; then
  M1_KIND=atakan
  M1_DNS_SERVICE=atakan-dns-policy.service
  M1_FIREWALL_SERVICE=atakan-dns-policy-firewall.service
elif unit_exists bbenergy-dns-policy.service && unit_exists bbenergy-dns-policy-firewall.service; then
  M1_KIND=bbenergy
  M1_DNS_SERVICE=bbenergy-dns-policy.service
  M1_FIREWALL_SERVICE=bbenergy-dns-policy-firewall.service
elif unit_exists vpn-policy-dns.service && unit_exists vpn-policy-firewall.service; then
  M1_KIND=shest
  M1_DNS_SERVICE=vpn-policy-dns.service
  M1_FIREWALL_SERVICE=vpn-policy-firewall.service
elif unit_exists vpn-policy-dns.service && unit_exists vpn-policy.service; then
  M1_KIND=frankfurt
  M1_DNS_SERVICE=vpn-policy-dns.service
  M1_FIREWALL_SERVICE=vpn-policy.service
elif unit_exists vpn-denylist-dns.service && unit_exists vpn-denylist-dns-firewall.service; then
  M1_KIND=generic
  M1_DNS_SERVICE=vpn-denylist-dns.service
  M1_FIREWALL_SERVICE=vpn-denylist-dns-firewall.service
fi

if unit_exists atakan-sni-observer.service && unit_exists atakan-sni-enforcer.service; then
  M3_KIND=atakan
  M3_OBSERVER_SERVICE=atakan-sni-observer.service
  M3_ENFORCER_SERVICE=atakan-sni-enforcer.service
elif unit_exists vpn-sni-observer.service && unit_exists vpn-sni-enforcer.service; then
  M3_KIND=shest
  M3_OBSERVER_SERVICE=vpn-sni-observer.service
  M3_ENFORCER_SERVICE=vpn-sni-enforcer.service
elif unit_exists vpn-denylist-sni-observer.service && unit_exists vpn-denylist-sni-enforcer.service; then
  M3_KIND=generic
  M3_OBSERVER_SERVICE=vpn-denylist-sni-observer.service
  M3_ENFORCER_SERVICE=vpn-denylist-sni-enforcer.service
fi

# Refuse ambiguous partial installations instead of overwriting them.
if [[ -z $M1_KIND ]]; then
  for unit in atakan-dns-policy.service atakan-dns-policy-firewall.service \
              bbenergy-dns-policy.service bbenergy-dns-policy-firewall.service \
              vpn-policy-dns.service vpn-policy-firewall.service vpn-policy.service \
              vpn-denylist-dns.service vpn-denylist-dns-firewall.service; do
    unit_exists "$unit" && die "unrecognized partial Method 1 installation: $unit"
  done
fi
if [[ -z $M3_KIND ]]; then
  for unit in atakan-sni-observer.service atakan-sni-enforcer.service \
              vpn-sni-observer.service vpn-sni-enforcer.service \
              vpn-denylist-sni-observer.service vpn-denylist-sni-enforcer.service; do
    unit_exists "$unit" && die "unrecognized partial Method 3 installation: $unit"
  done
fi

need_packages=()
installed_suricata_package=0
[[ -n $M1_KIND ]] || command -v dnsmasq >/dev/null 2>&1 || need_packages+=(dnsmasq-base)
command -v nft >/dev/null 2>&1 || need_packages+=(nftables)
if [[ -z $M3_KIND ]] && ! command -v suricata >/dev/null 2>&1; then
  need_packages+=(suricata)
  installed_suricata_package=1
fi
if ((${#need_packages[@]})); then
  command -v apt-get >/dev/null || die "missing packages and apt-get is unavailable: ${need_packages[*]}"
  export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
  apt-get update
  apt-get install -y --no-install-recommends "${need_packages[@]}"
fi
if (( installed_suricata_package )) && unit_exists suricata.service; then
  # The package's interface-capture daemon is not part of Method 3. Only the
  # dedicated NFQUEUE observer below may run.
  systemctl disable --now suricata.service >/dev/null 2>&1 || true
fi

install -d -o root -g root -m 0755 "$ROOT" "$ROOT/releases"

if [[ -z $M1_KIND ]]; then
  getent group vpn-denylist-dns >/dev/null || groupadd --system vpn-denylist-dns
  id -u vpn-denylist-dns >/dev/null 2>&1 || useradd --system --gid vpn-denylist-dns --home-dir /nonexistent --shell /usr/sbin/nologin vpn-denylist-dns
  install -d -o root -g root -m 0755 "$ROOT/dns"
  cat > /etc/systemd/system/vpn-denylist-dns.service <<'EOF'
[Unit]
Description=Reusable filtered DNS resolver (denylist Method 1)
After=network-online.target docker.service
Wants=network-online.target docker.service
ConditionPathExists=/etc/vpn-denylist/dns/dnsmasq.conf

[Service]
Type=simple
User=vpn-denylist-dns
Group=vpn-denylist-dns
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/vpn-denylist/dns/dnsmasq.conf
Restart=on-failure
RestartSec=2s
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryMax=32M
TasksMax=32

[Install]
WantedBy=multi-user.target
EOF
  cat > /etc/systemd/system/vpn-denylist-dns-firewall.service <<'EOF'
[Unit]
Description=Reusable forced DNS and secure-DNS policy (denylist Method 1)
After=network-online.target docker.service vpn-denylist-dns.service
Requires=vpn-denylist-dns.service
ConditionPathExists=/etc/vpn-denylist/dns/policy.nft

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/usr/sbin/nft -c -f /etc/vpn-denylist/dns/policy.nft
ExecStartPre=-/usr/sbin/nft delete table inet vpn_denylist_dns
ExecStart=/usr/sbin/nft -f /etc/vpn-denylist/dns/policy.nft
ExecStop=-/usr/sbin/nft delete table inet vpn_denylist_dns

[Install]
WantedBy=multi-user.target
EOF
  M1_KIND=generic
  M1_DNS_SERVICE=vpn-denylist-dns.service
  M1_FIREWALL_SERVICE=vpn-denylist-dns-firewall.service
  M1_RESULT=INSTALLED
else
  M1_RESULT=KEEP
fi

if [[ -z $M3_KIND ]]; then
  install -d -o root -g root -m 0755 "$ROOT/sni" /var/log/vpn-denylist-suricata
  cat > /etc/systemd/system/vpn-denylist-sni-observer.service <<'EOF'
[Unit]
Description=Reusable fail-open Suricata NFQUEUE policy (denylist Method 3)
After=network-online.target docker.service
Wants=network-online.target docker.service
ConditionPathExists=/etc/vpn-denylist/current/suricata.rules

[Service]
Type=simple
ExecStart=/usr/bin/suricata -q 30 --runmode workers -c /etc/suricata/suricata.yaml -S /etc/vpn-denylist/current/suricata.rules -l /var/log/vpn-denylist-suricata
Restart=on-failure
RestartSec=2s
Nice=10
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
ReadWritePaths=/var/log/vpn-denylist-suricata /run
MemoryMax=384M
TasksMax=256

[Install]
WantedBy=multi-user.target
EOF
  cat > /etc/systemd/system/vpn-denylist-sni-enforcer.service <<'EOF'
[Unit]
Description=Reusable NFQUEUE and destination policy (denylist Method 3)
After=vpn-denylist-sni-observer.service docker.service
Requires=vpn-denylist-sni-observer.service
ConditionPathExists=/etc/vpn-denylist/sni/policy.nft

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/usr/sbin/nft -c -f /etc/vpn-denylist/sni/policy.nft
ExecStartPre=-/usr/sbin/nft delete table inet vpn_denylist_sni
ExecStart=/usr/sbin/nft -f /etc/vpn-denylist/sni/policy.nft
ExecStop=-/usr/sbin/nft delete table inet vpn_denylist_sni

[Install]
WantedBy=multi-user.target
EOF
  M3_KIND=generic
  M3_OBSERVER_SERVICE=vpn-denylist-sni-observer.service
  M3_ENFORCER_SERVICE=vpn-denylist-sni-enforcer.service
  M3_RESULT=INSTALLED
else
  M3_RESULT=KEEP
fi

cat > "$ROOT/adapter.env.new" <<EOF
VPN_DENYLIST_ADAPTER_VERSION=1
VPN_DENYLIST_SERVER_ID=$SERVER_ID
VPN_DENYLIST_INTERFACES="$INTERFACES"
VPN_DENYLIST_METHOD1_KIND=$M1_KIND
VPN_DENYLIST_METHOD1_DNS_SERVICE=$M1_DNS_SERVICE
VPN_DENYLIST_METHOD1_FIREWALL_SERVICE=$M1_FIREWALL_SERVICE
VPN_DENYLIST_METHOD3_KIND=$M3_KIND
VPN_DENYLIST_METHOD3_OBSERVER_SERVICE=$M3_OBSERVER_SERVICE
VPN_DENYLIST_METHOD3_ENFORCER_SERVICE=$M3_ENFORCER_SERVICE
EOF
chmod 0600 "$ROOT/adapter.env.new"
mv -Tf "$ROOT/adapter.env.new" "$ROOT/adapter.env"
systemctl daemon-reload

printf 'METHOD_INSTALL_OK server=%s method1=%s:%s method3=%s:%s interfaces=%q services_not_started=yes\n' \
  "$SERVER_ID" "$M1_RESULT" "$M1_KIND" "$M3_RESULT" "$M3_KIND" "$INTERFACES"

#!/usr/bin/env bash
set -euo pipefail
umask 077

ROOT=/etc/vpn-denylist
PAYLOAD=
RELEASE=
PRESERVE_METHOD3_SHA256=

usage() {
  cat <<'EOF'
Usage: apply-denylist-release.sh --payload DIR --release VERSION [--preserve-method3-nft-sha256 SHA256]

Validates and stages a complete server-bound denylist payload, atomically
switches Method 1 and Method 3 to it, and restarts only policy services.
Filtering/application tests are intentionally not performed here; their scope is selected by the current user command and may be run separately.
The optional pin preserves an existing generic Method 3 nft policy only when
its exact hash and the current/new destination CIDR inputs match. Required
for a qualified custom INPUT reply-inspection hook; it is never imported
from another server. Native syntax checks and the rollback remain enabled.
EOF
}

die() { printf 'ERROR %s\n' "$*" >&2; exit 1; }

# BEGIN METHOD3 PRESERVATION GUARD
validate_method3_preservation() {
  if [[ -n $PRESERVE_METHOD3_SHA256 ]]; then
    [[ $PRESERVE_METHOD3_SHA256 =~ ^[0-9a-f]{64}$ ]] || die "invalid Method 3 preservation hash"
    [[ $VPN_DENYLIST_METHOD3_KIND == generic ]] || die "Method 3 preservation requires generic adapter"
    [[ -f $M3_NFT && ! -L $M3_NFT ]] || die "existing Method 3 regular policy file required"
    [[ $(sha256sum "$M3_NFT" | awk '{print $1}') == "$PRESERVE_METHOD3_SHA256" ]] || die "Method 3 preservation hash mismatch"
    for family in ipv4 ipv6; do
      [[ -f $ROOT/current/$family-cidrs.txt ]] || die "current CIDR evidence missing"
      cmp -s "$ROOT/current/$family-cidrs.txt" "$RELEASE_DIR/$family-cidrs.txt" || die "CIDR inputs changed; preserved Method 3 would be stale"
    done
  elif [[ -f $M3_NFT ]] && grep -Eq 'hook[[:space:]]+input([[:space:];]|$)' "$M3_NFT"; then
    die "custom Method 3 INPUT hook requires reviewed preservation hash; refusing overwrite"
  fi
}
# END METHOD3 PRESERVATION GUARD

while (($#)); do
  case "$1" in
    --payload) PAYLOAD=${2-}; shift 2 ;;
    --release) RELEASE=${2-}; shift 2 ;;
    --preserve-method3-nft-sha256) PRESERVE_METHOD3_SHA256=${2-}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

(( EUID == 0 )) || die "run as root"
[[ $RELEASE =~ ^[0-9]+[.][0-9]+[.][0-9]+$ ]] || die "invalid --release"
[[ -d $PAYLOAD ]] || die "payload directory not found: $PAYLOAD"
[[ -r $ROOT/adapter.env ]] || die "run install-denylist-methods.sh first"
# shellcheck disable=SC1091
source "$ROOT/adapter.env"
[[ ${VPN_DENYLIST_ADAPTER_VERSION-} == 1 ]] || die "unsupported adapter version"
[[ ${VPN_DENYLIST_SERVER_ID-} =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die "invalid adapter server id"

required=(domains.txt ipv4-cidrs.txt ipv6-cidrs.txt allow-exceptions.txt method1-dnsmasq-blocked.conf suricata.rules manifest.json SHA256SUMS)
for file in "${required[@]}"; do
  [[ -f $PAYLOAD/$file ]] || die "missing payload file: $file"
done
(
  cd "$PAYLOAD"
  sha256sum -c SHA256SUMS
)
grep -Fq '"release_version": "'"$RELEASE"'"' "$PAYLOAD/manifest.json" || die "manifest release mismatch"
grep -Fq '"server_id": "'"$VPN_DENYLIST_SERVER_ID"'"' "$PAYLOAD/manifest.json" || die "manifest server mismatch"

# Allow exceptions are selected by the effective release. Validate generically;
# do not hard-code mandatory domains or silently re-enable an operator-disabled exception.
while IFS=$'	' read -r kind value server_policy client_policy extra; do
  [[ -z ${kind}${value}${server_policy}${client_policy}${extra} ]] && continue
  [[ -z $extra ]] || die "invalid allow-exceptions row: extra field"
  [[ $kind == exact-domain || $kind == domain-suffix ]] || die "invalid allow-exceptions selector type: $kind"
  [[ $server_policy == SERVER_ALLOW ]] || die "invalid allow-exceptions server policy: $server_policy"
  [[ $client_policy == DIRECT || $client_policy == PROXY ]] || die "invalid allow-exceptions client policy: $client_policy"
done < "$PAYLOAD/allow-exceptions.txt"
first_drop=$(grep -n -m1 '^drop ' "$PAYLOAD/suricata.rules" | cut -d: -f1 || true)
last_pass=$(grep -n '^pass ' "$PAYLOAD/suricata.rules" | tail -1 | cut -d: -f1 || true)
if [[ -n $last_pass && -n $first_drop ]]; then
  [[ $last_pass -lt $first_drop ]] || die "Suricata pass rules are not before drops"
fi

RELEASE_DIR="$ROOT/releases/$RELEASE"
if [[ -e $RELEASE_DIR ]]; then
  [[ -d $RELEASE_DIR ]] || die "release path is not a directory"
  (cd "$RELEASE_DIR" && sha256sum -c SHA256SUMS)
  cmp -s "$PAYLOAD/manifest.json" "$RELEASE_DIR/manifest.json" || die "immutable release collision: $RELEASE"
else
  install -d -o root -g root -m 0755 "$RELEASE_DIR.new"
  for file in "${required[@]}"; do
    install -o root -g root -m 0600 "$PAYLOAD/$file" "$RELEASE_DIR.new/$file"
  done
  (cd "$RELEASE_DIR.new" && sha256sum -c SHA256SUMS)
  mv "$RELEASE_DIR.new" "$RELEASE_DIR"
fi
# Method 1 runs as an unprivileged service account on every supported adapter.
# Keep the immutable directory traversable and its dnsmasq include readable.
chmod 0755 "$ROOT" "$ROOT/releases" "$RELEASE_DIR"
chmod 0444 "$RELEASE_DIR/method1-dnsmasq-blocked.conf"

case "$VPN_DENYLIST_METHOD1_KIND" in
  atakan)
    M1_ROOT=/etc/atakan-dns-policy; M1_CONFIG=$M1_ROOT/dnsmasq.conf; M1_NFT=$M1_ROOT/policy.nft; M1_TABLE=atakan_dns_policy ;;
  bbenergy)
    M1_ROOT=/etc/bbenergy-dns-policy; M1_CONFIG=$M1_ROOT/dnsmasq.conf; M1_NFT=$M1_ROOT/policy.nft; M1_TABLE=bbenergy_dns_policy ;;
  shest|frankfurt)
    M1_ROOT=/etc/vpn-policy; M1_CONFIG=$M1_ROOT/dnsmasq.conf; M1_NFT=$M1_ROOT/vpn-policy.nft; M1_TABLE=vpn_dns_policy ;;
  generic)
    M1_ROOT=$ROOT/dns; M1_CONFIG=$M1_ROOT/dnsmasq.conf; M1_NFT=$M1_ROOT/policy.nft; M1_TABLE=vpn_denylist_dns ;;
  *) die "unsupported Method 1 adapter: $VPN_DENYLIST_METHOD1_KIND" ;;
esac

case "$VPN_DENYLIST_METHOD3_KIND" in
  atakan)
    M3_ROOT=/etc/atakan-sni-policy; M3_RULE=$M3_ROOT/current/suricata.rules; M3_CURRENT=$M3_ROOT/current; M3_NFT=$M3_ROOT/method3-enforcer.nft; M3_TABLE=atakan_sni_enforcer ;;
  shest)
    M3_ROOT=/etc/vpn-policy/sni-nfq; M3_RULE=$M3_ROOT/active.rules; M3_CURRENT=; M3_NFT=$M3_ROOT/enforcer.nft; M3_TABLE=vpn_sni_enforcer ;;
  generic)
    M3_ROOT=$ROOT/sni; M3_RULE=$ROOT/current/suricata.rules; M3_CURRENT=$ROOT/current; M3_NFT=$M3_ROOT/policy.nft; M3_TABLE=vpn_denylist_sni ;;
  *) die "unsupported Method 3 adapter: $VPN_DENYLIST_METHOD3_KIND" ;;
esac

M1_NFT_BEFORE=
validate_method3_preservation
if [[ -f $M1_NFT ]]; then
  M1_NFT_BEFORE=$(sha256sum "$M1_NFT" | awk '{print $1}')
fi
if [[ $VPN_DENYLIST_METHOD1_KIND == shest ]]; then
  [[ -n $M1_NFT_BEFORE ]] || die "Shest combined Method 1/2 firewall is missing"
  grep -Fq 'Method 2:' "$M1_NFT" || die "Shest Method 2 guard failed"
fi

install -d -o root -g root -m 0755 "$M1_ROOT" "$M3_ROOT"
WORK=$(mktemp -d /run/vpn-denylist-apply.XXXXXX)
trap 'rm -rf -- "$WORK"' EXIT

allow_suffixes=$(awk -F '\t' '$1 == "domain-suffix" && $3 == "SERVER_ALLOW" {print $2}' "$RELEASE_DIR/allow-exceptions.txt")

if [[ $VPN_DENYLIST_METHOD1_KIND == generic ]]; then
  resolver_uid=$(id -u vpn-denylist-dns)
  {
    printf '%s\n' 'port=5353' 'listen-address=127.0.0.1'
    for iface in $VPN_DENYLIST_INTERFACES; do
      ip -o -4 addr show dev "$iface" | awk '{split($4,a,"/"); print "listen-address=" a[1]}'
    done | sort -u
    printf '%s\n' 'bind-dynamic' 'no-resolv' 'no-hosts' 'domain-needed' 'bogus-priv' 'server=1.1.1.1' 'server=1.0.0.1' 'local=/ru/'
    for suffix in $allow_suffixes; do
      printf 'server=/%s/1.1.1.1\nserver=/%s/1.0.0.1\n' "$suffix" "$suffix"
    done
    printf 'conf-file=%s/method1-dnsmasq-blocked.conf\ncache-size=512\n' "$RELEASE_DIR"
  } > "$WORK/dnsmasq.conf"

  iface_set=$(printf '%s\n' $VPN_DENYLIST_INTERFACES | awk 'BEGIN{ORS=""} {if (n++) printf ", "; printf "\"%s\"", $0}')
  cat > "$WORK/method1.nft" <<EOF
table inet vpn_denylist_dns {
  chain prerouting_dns {
    type nat hook prerouting priority -90; policy accept;
    iifname { $iface_set } meta l4proto udp th dport 53 counter redirect to :5353 comment "Method 1 VPN UDP DNS"
    iifname { $iface_set } meta l4proto tcp th dport 53 counter redirect to :5353 comment "Method 1 VPN TCP DNS"
  }
  chain output_dns {
    type nat hook output priority -90; policy accept;
    meta skuid $resolver_uid return comment "Method 1 resolver upstream"
    meta l4proto udp th dport 53 counter redirect to :5353 comment "Method 1 host UDP DNS"
    meta l4proto tcp th dport 53 counter redirect to :5353 comment "Method 1 host TCP DNS"
  }
  chain output_secure_dns {
    type filter hook output priority 10; policy accept;
    ct direction original meta l4proto tcp th dport 853 counter reject with tcp reset
    ct direction original meta nfproto ipv4 meta l4proto udp th dport 853 counter reject with icmp type admin-prohibited
    ct direction original meta nfproto ipv6 meta l4proto udp th dport 853 counter reject with icmpv6 type admin-prohibited
  }
  chain forward_secure_dns {
    type filter hook forward priority 10; policy accept;
    iifname { $iface_set } ct direction original meta l4proto tcp th dport 853 counter reject with tcp reset
    iifname { $iface_set } ct direction original meta nfproto ipv4 meta l4proto udp th dport 853 counter reject with icmp type admin-prohibited
    iifname { $iface_set } ct direction original meta nfproto ipv6 meta l4proto udp th dport 853 counter reject with icmpv6 type admin-prohibited
  }
}
EOF
else
  cp -a "$M1_CONFIG" "$WORK/dnsmasq.conf"
  sed -i '/^conf-file=/d' "$WORK/dnsmasq.conf"
  for suffix in $allow_suffixes; do
    sed -i "\\#^server=/$suffix/#d" "$WORK/dnsmasq.conf"
  done
  grep -Fqx 'local=/ru/' "$WORK/dnsmasq.conf" || printf '%s\n' 'local=/ru/' >> "$WORK/dnsmasq.conf"
  for suffix in $allow_suffixes; do
    printf 'server=/%s/1.1.1.1\nserver=/%s/1.0.0.1\n' "$suffix" "$suffix" >> "$WORK/dnsmasq.conf"
  done
  printf 'conf-file=%s/method1-dnsmasq-blocked.conf\n' "$RELEASE_DIR" >> "$WORK/dnsmasq.conf"
fi

iface_set=$(printf '%s\n' $VPN_DENYLIST_INTERFACES | awk 'BEGIN{ORS=""} {if (n++) printf ", "; printf "\"%s\"", $0}')
ipv4_elements=$(sed '/^[[:space:]]*$/d' "$RELEASE_DIR/ipv4-cidrs.txt" | paste -sd, - | sed 's/,/, /g')
ipv6_elements=$(sed '/^[[:space:]]*$/d' "$RELEASE_DIR/ipv6-cidrs.txt" | paste -sd, - | sed 's/,/, /g')
{
  printf 'table inet %s {\n' "$M3_TABLE"
  printf '  set deny_ipv4 { type ipv4_addr; flags interval;'
  [[ -z $ipv4_elements ]] || printf ' elements = { %s };' "$ipv4_elements"
  printf ' }\n'
  printf '  set deny_ipv6 { type ipv6_addr; flags interval;'
  [[ -z $ipv6_elements ]] || printf ' elements = { %s };' "$ipv6_elements"
  printf ' }\n'
  cat <<EOF
  chain output_enforce {
    type filter hook output priority 10; policy accept;
    ct direction original ip daddr @deny_ipv4 counter reject with icmp type admin-prohibited comment "Exact helper IPv4 destination deny"
    ct direction original ip6 daddr @deny_ipv6 counter reject with icmpv6 type admin-prohibited comment "Exact helper IPv6 destination deny"
    ct direction original tcp dport { 80, 443 } counter queue num 30 bypass comment "Method 3 host-network HTTP/TLS"
    ct direction original meta nfproto ipv4 udp dport 443 counter reject with icmp admin-prohibited comment "Method 3 host-network IPv4 QUIC bypass prevention"
    ct direction original meta nfproto ipv6 udp dport 443 counter reject with icmpv6 admin-prohibited comment "Method 3 host-network IPv6 QUIC bypass prevention"
  }
  chain forward_enforce {
    type filter hook forward priority 10; policy accept;
    ct direction original iifname { $iface_set } ip daddr @deny_ipv4 counter reject with icmp type admin-prohibited comment "Exact helper IPv4 destination deny"
    ct direction original iifname { $iface_set } ip6 daddr @deny_ipv6 counter reject with icmpv6 type admin-prohibited comment "Exact helper IPv6 destination deny"
    ct direction original iifname { $iface_set } tcp dport { 80, 443 } counter queue num 30 bypass comment "Method 3 VPN HTTP/TLS"
    ct direction reply oifname { $iface_set } tcp sport { 80, 443 } counter queue num 30 bypass comment "Method 3 VPN reply inspection"
    ct direction original iifname { $iface_set } meta nfproto ipv4 udp dport 443 counter reject with icmp admin-prohibited comment "Method 3 VPN IPv4 QUIC bypass prevention"
    ct direction original iifname { $iface_set } meta nfproto ipv6 udp dport 443 counter reject with icmpv6 admin-prohibited comment "Method 3 VPN IPv6 QUIC bypass prevention"
  }
}
EOF
} > "$WORK/method3.nft"
if [[ -n $PRESERVE_METHOD3_SHA256 ]]; then
  cp -- "$M3_NFT" "$WORK/method3.nft"
  [[ $(sha256sum "$WORK/method3.nft" | awk '{print $1}') == "$PRESERVE_METHOD3_SHA256" ]] || die "preserved Method 3 copy hash mismatch"
fi

dnsmasq --test --conf-file="$WORK/dnsmasq.conf"
dns_user=$(systemctl show -p User --value "$VPN_DENYLIST_METHOD1_DNS_SERVICE")
[[ -n $dns_user ]] || dns_user=root
runuser -u "$dns_user" -- test -r "$RELEASE_DIR/method1-dnsmasq-blocked.conf" \
  || die "Method 1 service user cannot read staged payload: $dns_user"
if [[ $VPN_DENYLIST_METHOD1_KIND == generic ]]; then
  sed 's/table inet vpn_denylist_dns/table inet vpn_denylist_dns_check/' "$WORK/method1.nft" > "$WORK/method1.check.nft"
  nft -c -f "$WORK/method1.check.nft"
fi
sed "s/table inet $M3_TABLE/table inet ${M3_TABLE}_check/" "$WORK/method3.nft" > "$WORK/method3.check.nft"
nft -c -f "$WORK/method3.check.nft"
suricata -T -c /etc/suricata/suricata.yaml -S "$RELEASE_DIR/suricata.rules" > "$WORK/suricata-test.log" 2>&1

current_m1=0
current_m3=0
grep -Fqx "conf-file=$RELEASE_DIR/method1-dnsmasq-blocked.conf" "$M1_CONFIG" 2>/dev/null && cmp -s "$WORK/dnsmasq.conf" "$M1_CONFIG" && current_m1=1
if [[ $VPN_DENYLIST_METHOD1_KIND == generic ]]; then
  cmp -s "$WORK/method1.nft" "$M1_NFT" 2>/dev/null || current_m1=0
fi
cmp -s "$WORK/method3.nft" "$M3_NFT" 2>/dev/null && cmp -s "$RELEASE_DIR/suricata.rules" "$M3_RULE" 2>/dev/null && current_m3=1
if (( current_m1 && current_m3 )) \
  && systemctl is-active --quiet "$VPN_DENYLIST_METHOD1_DNS_SERVICE" \
  && systemctl is-active --quiet "$VPN_DENYLIST_METHOD1_FIREWALL_SERVICE" \
  && systemctl is-active --quiet "$VPN_DENYLIST_METHOD3_OBSERVER_SERVICE" \
  && systemctl is-active --quiet "$VPN_DENYLIST_METHOD3_ENFORCER_SERVICE"; then
  printf 'DENYLIST_RELEASE_KEEP server=%s release=%s filter_tests=not_run_by_updater\n' "$VPN_DENYLIST_SERVER_ID" "$RELEASE"
  exit 0
fi

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
BACKUP=/var/backups/vpn-denylist/$STAMP-before-$RELEASE
install -d -o root -g root -m 0700 "$BACKUP"
paths=("$ROOT")
[[ $M1_ROOT == "$ROOT"* ]] || paths+=("$M1_ROOT")
[[ $M3_ROOT == "$ROOT"* ]] || paths+=("$M3_ROOT")
tar -cpf "$BACKUP/policy-files.tar" "${paths[@]}"
systemctl is-active --quiet "$VPN_DENYLIST_METHOD1_DNS_SERVICE" && : > "$BACKUP/m1-dns.was-active" || true
systemctl is-active --quiet "$VPN_DENYLIST_METHOD1_FIREWALL_SERVICE" && : > "$BACKUP/m1-fw.was-active" || true
systemctl is-active --quiet "$VPN_DENYLIST_METHOD3_OBSERVER_SERVICE" && : > "$BACKUP/m3-observer.was-active" || true
systemctl is-active --quiet "$VPN_DENYLIST_METHOD3_ENFORCER_SERVICE" && : > "$BACKUP/m3-enforcer.was-active" || true
CHANGED=0

rollback() {
  local rc=$?
  trap - ERR
  if (( CHANGED )); then
    systemctl stop "$VPN_DENYLIST_METHOD3_ENFORCER_SERVICE" "$VPN_DENYLIST_METHOD3_OBSERVER_SERVICE" \
                   "$VPN_DENYLIST_METHOD1_FIREWALL_SERVICE" "$VPN_DENYLIST_METHOD1_DNS_SERVICE" >/dev/null 2>&1 || true
    tar -xpf "$BACKUP/policy-files.tar" -C /
    systemctl daemon-reload
    [[ -f $BACKUP/m1-dns.was-active ]] && systemctl restart "$VPN_DENYLIST_METHOD1_DNS_SERVICE" || true
    [[ -f $BACKUP/m1-fw.was-active ]] && systemctl restart "$VPN_DENYLIST_METHOD1_FIREWALL_SERVICE" || true
    [[ -f $BACKUP/m3-observer.was-active ]] && systemctl restart "$VPN_DENYLIST_METHOD3_OBSERVER_SERVICE" || true
    [[ -f $BACKUP/m3-enforcer.was-active ]] && systemctl restart "$VPN_DENYLIST_METHOD3_ENFORCER_SERVICE" || true
  fi
  printf 'ROLLBACK server=%s release=%s rc=%s backup=%s\n' "$VPN_DENYLIST_SERVER_ID" "$RELEASE" "$rc" "$BACKUP" >&2
  exit "$rc"
}
trap rollback ERR

validate_method3_preservation
# Cover a failure during the first file replacement, not only after symlinks.
CHANGED=1
install -o root -g root -m 0644 "$WORK/dnsmasq.conf" "$M1_CONFIG.new"
mv -Tf "$M1_CONFIG.new" "$M1_CONFIG"
if [[ $VPN_DENYLIST_METHOD1_KIND == generic ]]; then
  install -o root -g root -m 0600 "$WORK/method1.nft" "$M1_NFT.new"
  mv -Tf "$M1_NFT.new" "$M1_NFT"
fi

install -o root -g root -m 0600 "$WORK/method3.nft" "$M3_NFT.new"
mv -Tf "$M3_NFT.new" "$M3_NFT"
if [[ -n $M3_CURRENT ]]; then
  ln -s "$RELEASE_DIR" "$M3_CURRENT.new"
  mv -Tf "$M3_CURRENT.new" "$M3_CURRENT"
else
  ln -s "$RELEASE_DIR/suricata.rules" "$M3_RULE.new"
  mv -Tf "$M3_RULE.new" "$M3_RULE"
fi

dnsmasq --test --conf-file="$M1_CONFIG"
sed "s/table inet $M3_TABLE/table inet ${M3_TABLE}_check/" "$M3_NFT" > "$WORK/method3.active-check.nft"
nft -c -f "$WORK/method3.active-check.nft"
systemctl daemon-reload
systemctl enable "$VPN_DENYLIST_METHOD1_DNS_SERVICE" "$VPN_DENYLIST_METHOD1_FIREWALL_SERVICE" \
                 "$VPN_DENYLIST_METHOD3_OBSERVER_SERVICE" "$VPN_DENYLIST_METHOD3_ENFORCER_SERVICE" >/dev/null
systemctl restart "$VPN_DENYLIST_METHOD1_DNS_SERVICE"
systemctl restart "$VPN_DENYLIST_METHOD1_FIREWALL_SERVICE"
systemctl restart "$VPN_DENYLIST_METHOD3_OBSERVER_SERVICE"
systemctl restart "$VPN_DENYLIST_METHOD3_ENFORCER_SERVICE"

systemctl is-active --quiet "$VPN_DENYLIST_METHOD1_DNS_SERVICE"
systemctl is-active --quiet "$VPN_DENYLIST_METHOD1_FIREWALL_SERVICE"
systemctl is-active --quiet "$VPN_DENYLIST_METHOD3_OBSERVER_SERVICE"
systemctl is-active --quiet "$VPN_DENYLIST_METHOD3_ENFORCER_SERVICE"
nft list table inet "$M1_TABLE" >/dev/null
nft list table inet "$M3_TABLE" >/dev/null
if [[ $VPN_DENYLIST_METHOD1_KIND != generic ]]; then
  [[ $(sha256sum "$M1_NFT" | awk '{print $1}') == "$M1_NFT_BEFORE" ]] || die "existing Method 1 firewall changed unexpectedly"
fi
ss -H -lntu | grep -Eq '(^|[[:space:]])[^[:space:]]*:5353([[:space:]]|$)'
cmp -s "$RELEASE_DIR/suricata.rules" "$M3_RULE"
if [[ -n $PRESERVE_METHOD3_SHA256 ]]; then
  [[ $(sha256sum "$M3_NFT" | awk '{print $1}') == "$PRESERVE_METHOD3_SHA256" ]]
fi
grep -Fqx "conf-file=$RELEASE_DIR/method1-dnsmasq-blocked.conf" "$M1_CONFIG"

install -d -o root -g root -m 0755 /var/lib/vpn-denylist
printf 'server=%s\nrelease=%s\nactivated_utc=%s\nmethod1=%s\nmethod3=%s\nfilter_tests=not_run_by_updater\n' \
  "$VPN_DENYLIST_SERVER_ID" "$RELEASE" "$(date -u +%FT%TZ)" "$VPN_DENYLIST_METHOD1_KIND" "$VPN_DENYLIST_METHOD3_KIND" \
  > /var/lib/vpn-denylist/active-release
chmod 0644 /var/lib/vpn-denylist/active-release
cp "$WORK/suricata-test.log" "$BACKUP/suricata-test.log"
printf 'release=%s\nserver=%s\nactivated_utc=%s\nfilter_tests=not_run_by_updater\n' \
  "$RELEASE" "$VPN_DENYLIST_SERVER_ID" "$(date -u +%FT%TZ)" > "$BACKUP/deployment.txt"

trap - ERR
printf 'DENYLIST_RELEASE_ACTIVE server=%s release=%s method1=%s method3=%s backup=%s filter_tests=not_run_by_updater\n' \
  "$VPN_DENYLIST_SERVER_ID" "$RELEASE" "$VPN_DENYLIST_METHOD1_KIND" "$VPN_DENYLIST_METHOD3_KIND" "$BACKUP"

#!/usr/bin/env bash
# Aurum NOX on Proxmox VE: creates ONE new unprivileged LXC and installs aunox in it with deploy/install.sh.
# Nothing that exists on the host is changed. Run on the Proxmox host, from the unpacked aunox package:
#   bash deploy/proxmox.sh [--id 150] [--name aunox] [--storage local-lvm] [--disk 20] [--memory 2048] [--cores 2]
#                          [--bridge vmbr0] [--ip dhcp | --ip 192.0.2.10/24 --gw 192.0.2.1] [--dns 192.0.2.53]
#                          [--no-detector] [--no-start]
set -euo pipefail
ID=""; NAME=aunox; STORAGE=local-lvm; DISK=20; MEMORY=2048; CORES=2; BRIDGE=vmbr0; IP=dhcp; GW=""; DNS=""; PASS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --id|--name|--storage|--disk|--memory|--cores|--bridge|--ip|--gw|--dns)
      [ $# -ge 2 ] || { echo "$1 needs a value" >&2; exit 2; }
      v=${1#--}; printf -v "${v^^}" '%s' "$2"; shift 2;;
    --no-detector|--no-start) PASS+=("$1"); shift;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done
SRC=$(cd "$(dirname "$0")/.." && pwd)
fail() { echo "  ERROR: $*" >&2; exit 1; }
ok() { echo "  OK: $*"; }
[ "$(id -u)" = 0 ] || fail "run as root"
command -v pct >/dev/null || fail "this is not a Proxmox host"
[ "$IP" = dhcp ] || [ -n "$GW" ] || fail "a fixed address needs --gw"
[ -n "$ID" ] || ID=$(pvesh get /cluster/nextid)

echo "== LXC $ID"
if pct status "$ID" >/dev/null 2>&1; then
  [ "$(pct config "$ID" | sed -n 's/^hostname: //p')" = "$NAME" ] && pct config "$ID" | grep '^tags:.*aunox' >/dev/null \
    || fail "ID $ID is taken by something else, choose another with --id"
  ok "exists already, made by this script: only aunox is installed again"
  [ "$(pct status "$ID")" = "status: running" ] || pct start "$ID"
else
  qm status "$ID" >/dev/null 2>&1 && fail "ID $ID is taken by a VM, choose another with --id"
  pvesm status --storage "$STORAGE" >/dev/null 2>&1 || fail "storage $STORAGE not found (pvesm status)"
  T=$(pveam list local 2>/dev/null | awk '$1 ~ /debian-1[23]-standard/ {print $1}' | sort -V | tail -1)
  if [ -z "$T" ]; then
    pveam update >/dev/null || true
    N=$(pveam available --section system | awk '$2 ~ /^debian-1[23]-standard/ {print $2}' | sort -V | tail -1)
    [ -n "$N" ] || fail "no Debian template found"
    pveam download local "$N" >/dev/null; T="local:vztmpl/$N"
  fi
  NET="name=eth0,bridge=$BRIDGE,ip=$IP"; [ -n "$GW" ] && NET="$NET,gw=$GW"
  OPT=(); [ -n "$DNS" ] && OPT=(--nameserver "$DNS")
  pct create "$ID" "$T" --hostname "$NAME" --unprivileged 1 --features nesting=1,keyctl=1 --ostype debian \
    --cores "$CORES" --memory "$MEMORY" --swap 512 --rootfs "$STORAGE:$DISK" --net0 "$NET" "${OPT[@]}" \
    --onboot 1 --timezone host --tags aunox --description "Aurum NOX: network graph and log anomaly detector" >/dev/null
  ok "created from $T on $STORAGE"
  pct start "$ID"
fi
for _ in $(seq 1 45); do pct exec "$ID" -- getent hosts download.docker.com >/dev/null 2>&1 && break; sleep 2; done
pct exec "$ID" -- getent hosts download.docker.com >/dev/null 2>&1 || fail "LXC $ID has no network or DNS (pct enter $ID; ip a)"
ok "address $(pct exec "$ID" -- hostname -I | awk '{print $1}')"

P=$(mktemp); trap 'rm -f "$P"' EXIT
tar czf "$P" -C "$(dirname "$SRC")" "$(basename "$SRC")"
pct exec "$ID" -- rm -rf /root/aunox-package
pct exec "$ID" -- mkdir -p /root/aunox-package
pct push "$ID" "$P" /root/aunox-package/p.tar.gz
pct exec "$ID" -- tar xzf /root/aunox-package/p.tar.gz -C /root/aunox-package --strip-components=1
pct exec "$ID" -- rm /root/aunox-package/p.tar.gz
pct exec "$ID" -- bash /root/aunox-package/deploy/install.sh --without-graylog "${PASS[@]}"
pct exec "$ID" -- rm -rf /root/aunox-package

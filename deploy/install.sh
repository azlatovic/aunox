#!/usr/bin/env bash
# Aurum NOX on any Debian or Ubuntu machine: physical, VM or container. Installs Docker if it is missing, builds the
# images and starts aunox. Run it again to update: data and settings are kept.
#   sudo bash deploy/install.sh [--with-graylog | --without-graylog] [--no-detector] [--no-start]
# --with-graylog also installs a new Graylog (Open) on this machine and connects the two. 8 GB of memory at least.
# With neither of the two, a first installation asks; where nobody can answer, it installs aunox only.
set -euo pipefail
DETECTOR=1; START=1; GRAYLOG=""
for a in "$@"; do
  case "$a" in
    --with-graylog) GRAYLOG=1;;
    --without-graylog) GRAYLOG=0;;
    --no-detector) DETECTOR=0;;
    --no-start) START=0;;          # install and test, then leave it stopped (to move data in from another machine)
    *) echo "unknown option: $a" >&2; exit 2;;
  esac
done
SRC=$(cd "$(dirname "$0")/.." && pwd)
DIR=/opt/aunox
fail() { echo "  ERROR: $*" >&2; exit 1; }
ok() { echo "  OK: $*"; }
[ "$(id -u)" = 0 ] || fail "run as root"
. /etc/os-release
VERSION=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$SRC/app/__init__.py")
[ -n "$VERSION" ] || fail "run it from the unpacked aunox package"
grep -qs '^COMPOSE_FILE=.*graylog' "$DIR/.env" && GRAYLOG=1          # installed with Graylog before: stays so
if [ -z "$GRAYLOG" ] && [ ! -d "$DIR" ] && [ "$START" = 1 ] && (: <>/dev/tty) 2>/dev/null; then
  cat > /dev/tty <<'EOF'
What should this machine run?

  1) aunox and a new Graylog   you have no Graylog yet, or want a separate one for NetFlow (8 GB of memory)
  2) aunox only                you have a Graylog that receives NetFlow

EOF
  while :; do
    printf 'Your choice [1 or 2]: ' > /dev/tty
    # some versions of sudo pass no keys on when the script comes through a pipe: never wait for ever
    read -r -t 60 A < /dev/tty || fail "no answer arrived. Start it again with the answer in the command:
    curl -fsSL https://raw.githubusercontent.com/azlatovic/aunox/main/install.sh | sudo bash -s -- --with-graylog
  or --without-graylog"
    case "$A" in 1) GRAYLOG=1; break;; 2) GRAYLOG=0; break;; esac
  done
fi
GRAYLOG=${GRAYLOG:-0}
[ "$GRAYLOG$START" != 10 ] || fail "--with-graylog and --no-start do not go together"
APT="apt-get -o DPkg::Lock::Timeout=600 -q"                         # a fresh machine is often still updating itself
MEM=$(awk '/^MemTotal/ {print int($2/1024)}' /proc/meminfo)
FREE=$(df -BG --output=avail /var | tail -1 | tr -dc 0-9)

if [ "$GRAYLOG" = 1 ] && ! docker inspect aunox-graylog >/dev/null 2>&1; then
  echo "== Is this machine fit for Graylog?"
  [ "$(uname -m)" != x86_64 ] || grep -qw avx /proc/cpuinfo || fail "the processor shows no AVX, which MongoDB needs. In a virtual machine set the CPU type to \"host\" (Proxmox: VM > Hardware > Processors > Type), then stop and start the VM"
  [ "$MEM" -ge 7000 ] || fail "Graylog needs 8 GB of memory, this machine has $MEM MB"
  [ "$FREE" -ge 30 ] || fail "only $FREE GB free on /var, 30 GB is the least (Ubuntu's installer often leaves half of the disk unused: see vgs, lvextend -r)"
  command -v ss >/dev/null && for P in 514 2055 5044 9000; do
    [ -z "$(ss -Hlntu "sport = :$P")" ] || fail "port $P is in use already. Is there a Graylog or syslog server on this machine?"
  done
  ok "$MEM MB of memory, $FREE GB free"
fi

echo "== Docker"
if ! docker compose version >/dev/null 2>&1; then
  case "$ID" in debian|ubuntu) ;; *) fail "install Docker with the compose plugin first (automatic only on Debian and Ubuntu)";; esac
  # Docker takes 172.17.0.0/16 and up for itself, which many sites really use: machines there could not open aunox.
  # 198.18.0.0/15 is set aside for lab tests and not used in networks (RFC 2544).
  if [ ! -e /etc/docker/daemon.json ]; then
    mkdir -p /etc/docker
    printf '{\n  "bip": "198.18.255.1/24",\n  "default-address-pools": [ { "base": "198.18.0.0/17", "size": 24 } ]\n}\n' > /etc/docker/daemon.json
  fi
  export DEBIAN_FRONTEND=noninteractive
  $APT update >/dev/null || fail "apt-get update failed (network or DNS?)"
  $APT install -y ca-certificates curl >/dev/null
  CODENAME=${UBUNTU_CODENAME:-$VERSION_CODENAME}
  if curl -fsSI "https://download.docker.com/linux/$ID/dists/$CODENAME/Release" >/dev/null 2>&1; then
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$ID $CODENAME stable" > /etc/apt/sources.list.d/docker.list
  $APT update >/dev/null
  PKGS="docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin"
  else PKGS="docker.io docker-compose-v2 docker-buildx"; fi        # Docker has no packages for this release yet
  $APT install -y $PKGS > /tmp/aunox-docker.log 2>&1 || { tail -15 /tmp/aunox-docker.log; fail "Docker could not be installed"; }
fi
docker info >/dev/null 2>&1 || fail "Docker does not run: systemctl status docker"
ok "$(docker --version)"

echo "== aunox $VERSION"
if [ "$SRC" != "$DIR" ]; then
  [ -d "$DIR" ] && { BAK="$DIR.bak-$(date +%Y%m%d-%H%M%S)"; mv "$DIR" "$BAK"; }
  cp -a "$SRC" "$DIR"
  if [ -n "${BAK:-}" ]; then for f in .env detector.env .moved .graylog-connected; do if [ -f "$BAK/$f" ]; then cp -a "$BAK/$f" "$DIR/$f"; fi; done
    if [ -f "$BAK/graylog-password.txt" ]; then mv "$BAK/graylog-password.txt" "$DIR/"; fi; fi
fi
cd "$DIR"
if [ "$DETECTOR" = 1 ]; then grep -qs '^COMPOSE_PROFILES=' .env || echo "COMPOSE_PROFILES=detector" >> .env
else [ -f .env ] && sed -i '/^COMPOSE_PROFILES=/d' .env; fi
if [ "$GRAYLOG" = 1 ] && ! grep -qs '^GRAYLOG_PASSWORD_SECRET=' .env; then
  rnd() { head -c 512 /dev/urandom | base64 -w0 | tr -dc 'A-Za-z0-9' | cut -c1-"$1"; }
  PW=$(rnd 20); HEAP=$((MEM / 3 / 1024)); [ "$HEAP" -ge 2 ] || HEAP=2; [ "$HEAP" -le 16 ] || HEAP=16
  (umask 077; echo "$PW" > graylog-password.txt; touch .env; chmod 600 .env
   cat >> .env <<EOF
COMPOSE_FILE=docker-compose.yml:docker-compose.graylog.yml
GRAYLOG_PASSWORD_SECRET=$(rnd 96)
GRAYLOG_ROOT_PASSWORD_SHA2=$(printf %s "$PW" | sha256sum | cut -d' ' -f1)
GRAYLOG_ADDRESS=$(hostname -I | awk '{print $1}')
OPENSEARCH_HEAP=${HEAP}g
GRAYLOG_LOG_GB=$((FREE / 2))
EOF
  )
fi
echo "  building the images, this takes a few minutes the first time"
docker compose -p aunox build > /tmp/aunox-build.log 2>&1 || { tail -20 /tmp/aunox-build.log; fail "build failed, log: /tmp/aunox-build.log"; }
ok "images built"
bash deploy/update.sh install 10001 || echo "  The update service could not be set up: update with this command, not from the page"

if [ "$GRAYLOG" = 1 ]; then
  echo "== Graylog"
  if [ "$(cat /proc/sys/vm/max_map_count)" -lt 262144 ]; then
    echo "vm.max_map_count=262144" > /etc/sysctl.d/60-aunox-graylog.conf; sysctl -q -w vm.max_map_count=262144
  fi
  docker compose -p aunox pull -q mongodb datanode graylog > /tmp/aunox-pull.log 2>&1 || { tail -5 /tmp/aunox-pull.log; fail "the Graylog images could not be downloaded"; }
  docker compose -p aunox up -d mongodb datanode graylog > /tmp/aunox-graylog.log 2>&1 || { tail -15 /tmp/aunox-graylog.log; fail "Graylog did not start"; }
  echo "  Graylog is starting, the first time this takes a few minutes"
  UP=0; for _ in $(seq 1 180); do curl -fsS -m 3 http://127.0.0.1:9000/api/system/lbstatus >/dev/null 2>&1 && { UP=1; break; }; sleep 5; done
  [ "$UP" = 1 ] || { docker logs --tail 15 aunox-graylog 2>&1 | cut -c1-300; fail "Graylog does not answer on :9000. See: docker logs aunox-graylog, docker logs aunox-datanode. Then run this script again"; }
  ok "Graylog answers on :9000"
  if [ ! -e .graylog-connected ] && [ -s graylog-password.txt ]; then
    docker compose -p aunox stop aunox >/dev/null 2>&1 || true
    GRAYLOG_PASSWORD=$(cat graylog-password.txt) LOG_GB=$(sed -n 's/^GRAYLOG_LOG_GB=//p' .env) \
      docker compose -p aunox run --rm -T --no-deps -e GRAYLOG_PASSWORD -e LOG_GB -e AUNOX_HOST=198.18.200.10 --entrypoint python aunox - < deploy/graylog_setup.py \
      || fail "Graylog and aunox are not connected. Run this script again"
    touch .graylog-connected
  fi
fi

echo "== Start"
if ! docker compose -p aunox up -d > /tmp/aunox-up.log 2>&1; then
  tail -15 /tmp/aunox-up.log
  if grep -qi "permission denied" /tmp/aunox-up.log && grep -qa "container=lxc" /proc/1/environ 2>/dev/null; then
    echo "  This is an LXC container: Docker may be newer than the Proxmox host allows. Update the host (apt full-upgrade) and try again."
  fi
  fail "the containers did not start"
fi
for _ in $(seq 1 60); do curl -fsS -m 3 http://127.0.0.1:8090/api/ping >/dev/null 2>&1 && break; sleep 2; done
curl -fsS -m 3 http://127.0.0.1:8090/api/ping >/dev/null || fail "aunox does not answer on :8090 - see: docker logs aunox"
ok "aunox $VERSION answers on :8090"
if [ "$DETECTOR" = 1 ]; then
  for _ in $(seq 1 30); do docker logs aunox-detector 2>&1 | grep "Start v" >/dev/null && break; sleep 2; done
  docker logs aunox-detector 2>&1 | grep "Start v" >/dev/null || fail "the detector does not run - see: docker logs aunox-detector"
  ok "detector runs"
fi
if [ "$START" = 0 ]; then
  docker compose -p aunox stop -t 60 >/dev/null 2>&1
  ok "installed and tested, stopped again (--no-start)"
else
  IP=$(hostname -I | awk '{print $1}')
  echo
  echo "aunox:    http://$IP:8090   (set the admin password now)"
  if [ "$GRAYLOG" = 1 ]; then
    echo "Graylog:  http://$IP:9000   user admin, password: $(cat graylog-password.txt 2>/dev/null || echo "as you know it")"
    [ ! -s graylog-password.txt ] || echo "          Note it, then delete $DIR/graylog-password.txt"
    grep -qs '^MAIL_ENABLED=' .env || echo "Mail on alerts:  sudo bash $DIR/deploy/mail.sh"
    echo "Send to $IP:  syslog 514 (UDP or TCP), NetFlow v5 or v9 2055/udp, Winlogbeat 5044/tcp"
  fi
fi

#!/usr/bin/env bash
# Mail on alerts, for the Graylog that install.sh --with-graylog made: sets its mail server and installs the alerts of aunox.
#   sudo bash /opt/aunox/deploy/mail.sh
# It asks for everything. Or give it in variables: MAIL_SERVER, MAIL_PORT, MAIL_USER, MAIL_PASSWORD, MAIL_FROM, MAIL_TO
# (several recipients with commas), GRAYLOG_PASSWORD. Run it again to change something.
# Another Graylog: set transport_email_* in its server.conf, then in aunox: Settings > Send alarms > Mail to.
set -euo pipefail
DIR=$(cd "$(dirname "$0")/.." && pwd)
fail() { echo "  ERROR: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "run it with sudo"
cd "$DIR"
grep -qs '^COMPOSE_FILE=.*graylog' .env || fail "this machine has no Graylog made by aunox"

ask() {      # ask <variable> <question> [default] [secret]: only what is not given already
  local v=$1 a
  [ -z "${!v+x}" ] || return 0
  (: <>/dev/tty) 2>/dev/null || fail "$v is missing"
  printf '%s%s: ' "$2" "${3:+ [$3]}" > /dev/tty
  if [ "${4:-}" = secret ]; then read -rs -t 300 a < /dev/tty || fail "no answer"; echo > /dev/tty; else read -r -t 300 a < /dev/tty || fail "no answer"; fi
  printf -v "$v" %s "${a:-${3:-}}"
}
ask MAIL_SERVER "Mail server (SMTP)"
ask MAIL_PORT "Port (587 usual, 465 with TLS from the start, 25 for a relay)" 587
ask MAIL_USER "User name (empty: the server asks for none)"
[ -n "$MAIL_USER" ] && ask MAIL_PASSWORD "Password" "" secret
ask MAIL_FROM "Sender address" "$(case "$MAIL_USER" in *@*) echo "$MAIL_USER";; esac)"
ask MAIL_TO "Who gets the mail (several with commas)"
MAIL_PASSWORD=${MAIL_PASSWORD:-}
[[ "$MAIL_SERVER" =~ ^[A-Za-z0-9.:-]+$ ]] || fail "mail server: a name or an address"
[[ "$MAIL_PORT" =~ ^[0-9]{1,5}$ ]] || fail "port: a number"
ADDR='[^][:space:],;"'\''<>@]+@[A-Za-z0-9.-]+'
[[ "$MAIL_FROM" =~ ^$ADDR$ ]] || fail "sender: an address like name@example.com"
MAIL_TO=$(echo "$MAIL_TO" | tr ',;' '  ' | xargs | tr ' ' ',')
[[ "$MAIL_TO" =~ ^$ADDR(,$ADDR)*$ ]] || fail "recipients: addresses like name@example.com"
case "$MAIL_USER$MAIL_PASSWORD" in *\'*|*\\*|*$'\n'*) fail "user name and password must not contain ' or \\";; esac
if [ -z "${GRAYLOG_PASSWORD:-}" ] && [ -s graylog-password.txt ]; then GRAYLOG_PASSWORD=$(cat graylog-password.txt); fi
[ -n "${GRAYLOG_PASSWORD:-}" ] || { unset GRAYLOG_PASSWORD; ask GRAYLOG_PASSWORD "Password of the Graylog user admin (used once, not kept)" "" secret; }

SSL=false; [ "$MAIL_PORT" != 465 ] || SSL=true
TLS=true; [ "$SSL" = false ] || TLS=false
AUTH=false; [ -z "$MAIL_USER" ] || AUTH=true
NEW=$(umask 077; mktemp .env.XXXXXX)
grep -v '^MAIL_' .env > "$NEW" || true
cat >> "$NEW" <<EOF
MAIL_ENABLED=true
MAIL_SERVER='$MAIL_SERVER'
MAIL_PORT=$MAIL_PORT
MAIL_AUTH=$AUTH
MAIL_USER='$MAIL_USER'
MAIL_PASSWORD='$MAIL_PASSWORD'
MAIL_STARTTLS=$TLS
MAIL_SSL=$SSL
MAIL_FROM='$MAIL_FROM'
EOF
chmod 600 "$NEW"; mv "$NEW" .env
echo "== Graylog starts again with the mail server, this takes a minute or two"
docker compose -p aunox up -d graylog > /tmp/aunox-mail.log 2>&1 || { tail -5 /tmp/aunox-mail.log; fail "Graylog did not start"; }
UP=0; for _ in $(seq 1 120); do curl -fsS -m 3 http://127.0.0.1:9000/api/system/lbstatus >/dev/null 2>&1 && { UP=1; break; }; sleep 3; done
[ "$UP" = 1 ] || fail "Graylog does not answer on :9000. See: docker logs aunox-graylog"
echo "== Alerts"
docker compose -p aunox stop aunox >/dev/null 2>&1 || true      # it keeps its settings in memory and would write them back
RC=0
GRAYLOG_PASSWORD=$GRAYLOG_PASSWORD MAIL_TO=$MAIL_TO AUNOX_URL="http://$(hostname -I | awk '{print $1}'):8090" \
  docker compose -p aunox run --rm -T --no-deps -e GRAYLOG_PASSWORD -e MAIL_TO -e AUNOX_URL --entrypoint python aunox - < deploy/graylog_setup.py || RC=$?
docker compose -p aunox up -d aunox >/dev/null 2>&1 || fail "aunox did not start again: docker logs aunox"
[ "$RC" = 0 ] || fail "not finished. Correct it and run this again"
echo "  OK: done. The mail server is in $DIR/.env, the alerts are in Graylog under Alerts > Event Definitions"

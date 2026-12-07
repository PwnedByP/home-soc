#!/usr/bin/env bash
# Home SOC setup: checks this box, writes .env, builds the front door and creates the first person.
# Safe to run again: it keeps an existing .env and the people already added.
#
#   ./setup.sh                       asks before anything it can't work out
#   ./setup.sh --yes --admin sam     no questions: defaults, and a generated password shown once
#   ./setup.sh --public-url http://192.168.1.20:8080
set -euo pipefail
cd "$(dirname "$0")"

YES=0
ADMIN=""
PUBLIC_URL=""

usage() {
  sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    -y | --yes) YES=1 ;;
    --admin) ADMIN="${2:-}"; shift ;;
    --public-url) PUBLIC_URL="${2:-}"; shift ;;
    -h | --help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

ok() { printf '  ok    %s\n' "$*"; }
warn() { printf '  warn  %s\n' "$*"; }
stop() { printf '  stop  %s\n' "$*" >&2; exit 1; }

# ask "Question" "default": the answer in REPLY. With --yes, or with no terminal, the default.
ask() {
  if [ "$YES" = 1 ] || [ ! -t 0 ]; then
    REPLY="$2"
    return
  fi
  read -r -p "$1 [$2]: " REPLY
  REPLY="${REPLY:-$2}"
}

# set_env KEY VALUE: replace KEY's line in .env, or add it.
set_env() {
  local tmp
  tmp="$(mktemp)"
  awk -v key="$1" -v value="$2" '
    BEGIN { done = 0 }
    index($0, key "=") == 1 { print key "=" value; done = 1; next }
    { print }
    END { if (!done) print key "=" value }
  ' .env >"$tmp"
  cat "$tmp" >.env
  rm -f "$tmp"
}

get_env() {
  awk -v key="$1" 'index($0, key "=") == 1 { print substr($0, length(key) + 2); exit }' .env
}

# What listens on a port, if `ss` can tell. $1 = port, $2 = "t" (TCP) or "tu" (TCP and UDP).
listening() {
  command -v ss >/dev/null 2>&1 || return 0
  ss -H -ln"$2" "sport = :$1" 2>/dev/null | head -n 1
}

# This box's address on the local network, without sending anything anywhere.
lan_address() {
  local address=""
  if command -v ip >/dev/null 2>&1; then
    address="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }')"
  fi
  if [ -z "$address" ] && command -v hostname >/dev/null 2>&1; then
    address="$(hostname -I 2>/dev/null | awk '{ print $1 }')"
  fi
  printf '%s' "${address:-localhost}"
}

echo "Checking this box"

command -v docker >/dev/null 2>&1 || stop "Docker isn't installed. Install Docker Engine (https://docs.docker.com/engine/install/), then run this again."
docker info >/dev/null 2>&1 || stop "Docker is installed but not answering. Start it (sudo systemctl start docker), or add yourself to the docker group and log in again."
docker compose version >/dev/null 2>&1 || stop "The Docker Compose plugin is missing. Install the docker-compose-plugin package, then run this again."
ok "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null), Compose $(docker compose version --short 2>/dev/null)"

if [ -r /proc/meminfo ]; then
  memory_mb="$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)"
  if [ "$memory_mb" -lt 1500 ]; then
    warn "Only ${memory_mb} MB of memory. Home SOC wants 2 GB, and a local AI model much more."
  else
    ok "${memory_mb} MB of memory"
  fi
fi

# Ports. When Home SOC is already running, its own ports are of course taken.
running="$(docker compose ps --status running -q frontdoor 2>/dev/null || true)"
if [ -z "$running" ]; then
  front_port=8080
  [ -f .env ] && front_port="$(get_env HOMESOC_PORT)"
  for port in "${front_port:-8080}" 8081 8082 8083; do
    holder="$(listening "$port" t)"
    [ -z "$holder" ] || stop "Port $port is already in use on this box. Free it, or for the front door pick another HOMESOC_PORT in .env."
  done
  ok "ports ${front_port:-8080} and 8081-8083 are free"
fi

holder="$(listening 53 tu)"
if [ -n "$holder" ]; then
  warn "Port 53 (DNS) is in use on this box, often by systemd-resolved. The DNS filter will need it. To free it:"
  warn "  set DNSStubListener=no in /etc/systemd/resolved.conf, then"
  warn "  sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf && sudo systemctl restart systemd-resolved"
elif command -v ss >/dev/null 2>&1; then
  ok "port 53 is free for the DNS filter"
fi

echo
echo "Settings (.env)"

created=0
if [ ! -f .env ]; then
  cp .env.example .env
  chmod 600 .env
  created=1
  ok "created .env from .env.example"
else
  ok "keeping the .env you already have"
fi

if [ -n "$PUBLIC_URL" ] || [ "$created" = 1 ]; then
  if [ -z "$PUBLIC_URL" ]; then
    ask "Address people will type to reach Home SOC" "http://$(lan_address):$(get_env HOMESOC_PORT)"
    PUBLIC_URL="$REPLY"
  fi
  case "$PUBLIC_URL" in
    http://* | https://*) ;;
    *) stop "\"$PUBLIC_URL\" should start with http:// or https://" ;;
  esac
  set_env HOMESOC_PUBLIC_URL "${PUBLIC_URL%/}"
fi
ok "front door address: $(get_env HOMESOC_PUBLIC_URL)"

echo
echo "Building the front door"
docker compose build --quiet frontdoor
ok "built"

echo
echo "People"
user_cmd() { docker compose run --rm --no-deps "$@"; }
people="$(user_cmd -T frontdoor node scripts/user.js list)"
if [ "$people" = "No people yet." ]; then
  ask "Username for the first person (an admin)" "${ADMIN:-admin}"
  ADMIN="$(printf '%s' "$REPLY" | tr '[:upper:]' '[:lower:]')"
  if [ "$YES" = 1 ] || [ ! -t 0 ]; then
    user_cmd -T frontdoor node scripts/user.js add "$ADMIN" --admin --generate
  else
    echo "  Choose a password for $ADMIN (nothing shows as you type):"
    user_cmd frontdoor node scripts/user.js add "$ADMIN" --admin
  fi
else
  ok "keeping the people already added:"
  printf '%s\n' "$people" | sed 's/^/        /'
fi

echo
echo "Ready. Start Home SOC with:"
echo "  docker compose up -d"
echo "then open $(get_env HOMESOC_PUBLIC_URL) and sign in."

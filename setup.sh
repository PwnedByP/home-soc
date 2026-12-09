#!/usr/bin/env bash
# Home SOC setup: checks this box, writes .env, builds everything and creates the first person.
# Safe to run again: it keeps an existing .env and the people already added.
#
#   ./setup.sh                       asks before anything it can't work out
#   ./setup.sh --yes --admin sam     no questions: defaults, and a generated password shown once
#   ./setup.sh --public-url http://192.168.1.20:8080
#   ./setup.sh --scope 192.168.1.0/24   the network the watcher scans (only ever scan your own)
set -euo pipefail
cd "$(dirname "$0")"

YES=0
ADMIN=""
PUBLIC_URL=""
SCOPE=""
SCOPE_GIVEN=0

usage() {
  sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    -y | --yes) YES=1 ;;
    --admin) ADMIN="${2:-}"; shift ;;
    --public-url) PUBLIC_URL="${2:-}"; shift ;;
    --scope) SCOPE="${2:-}"; SCOPE_GIVEN=1; shift ;;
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
  # A .env saved by a Windows editor ends its lines in \r; drop it, or an empty setting looks set.
  awk -v key="$1" 'index($0, key "=") == 1 { value = substr($0, length(key) + 2); sub(/\r$/, "", value); print value; exit }' .env
}

# What listens on a port, if `ss` can tell. $1 = port, $2 = "t" (TCP) or "tu" (TCP and UDP).
listening() {
  command -v ss >/dev/null 2>&1 || return 0
  ss -H -ln"$2" "sport = :$1" 2>/dev/null | head -n 1
}

# The addresses something already answers DNS on, one per line: "0.0.0.0", "127.0.0.53", "::"...
dns_holders() {
  command -v ss >/dev/null 2>&1 || return 0
  { ss -H -lnu "sport = :$1"; ss -H -lnt "sport = :$1"; } 2>/dev/null | awk -v port="$1" '
    { for (i = 1; i <= NF; i++) if ($i ~ (":" port "$")) { a = substr($i, 1, length($i) - length(port) - 1); break } }
    { sub(/%.*/, "", a); gsub(/[][]/, "", a); if (a == "*") a = "0.0.0.0"; if (a != "") print a; a = "" }
  ' | sort -u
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

# The LAN address with its prefix, like 192.168.1.20/24: the watcher reads it as the whole subnet.
lan_subnet() {
  local address
  address="$(lan_address)"
  [ "$address" != "localhost" ] && command -v ip >/dev/null 2>&1 || return 0
  ip -4 -o addr show 2>/dev/null | awk -v a="$address" '{ split($4, p, "/"); if (p[1] == a) { print $4; exit } }'
}

# A random key, as hex.
random_key() {
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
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
  front_port='' dns_filter_port='' watcher_port='' soc_port=''
  if [ -f .env ]; then
    front_port="$(get_env HOMESOC_PORT)"
    dns_filter_port="$(get_env HOMESOC_DNS_FILTER_PORT)"
    watcher_port="$(get_env HOMESOC_WATCHER_PORT)"
    soc_port="$(get_env HOMESOC_SOC_PORT)"
  fi
  ports="${front_port:-8080} ${dns_filter_port:-8081} ${watcher_port:-8082} ${soc_port:-8083}"
  for port in $ports; do
    holder="$(listening "$port" t)"
    [ -z "$holder" ] || stop "Port $port is already in use on this box. Free it, or pick other ports in .env (HOMESOC_PORT, HOMESOC_DNS_FILTER_PORT, HOMESOC_WATCHER_PORT, HOMESOC_SOC_PORT)."
  done
  ok "ports ${ports// /, } are free"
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
  # A newer release may bring new settings: add the ones this .env doesn't have yet, with their defaults.
  while IFS= read -r line; do
    line="${line%$'\r'}"
    case "$line" in '' | '#'*) continue ;; esac
    key="${line%%=*}"
    if ! grep -q "^${key}=" .env; then
      printf '%s\n' "$line" >>.env
      ok "added the new setting $key"
    fi
  done <.env.example
fi

# Ask for the address on a new .env, and on one copied from .env.example by hand that still holds its placeholder.
placeholder="$(awk 'index($0, "HOMESOC_PUBLIC_URL=") == 1 { v = substr($0, 20); sub(/\r$/, "", v); print v; exit }' .env.example)"
current="$(get_env HOMESOC_PUBLIC_URL)"
if [ -n "$PUBLIC_URL" ] || [ "$created" = 1 ] || [ -z "$current" ] || [ "$current" = "$placeholder" ]; then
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

# DNS. Something else answering on the DNS port stops the DNS filter from starting. The usual one is
# systemd-resolved, which only holds 127.0.0.53 (and .54) for the box itself: then Home SOC answers on the
# box's LAN address instead, and both work. Anything else has to be moved first.
dns_port="$(get_env HOMESOC_DNS_PORT)"
dns_port="${dns_port:-53}"
dns_bind="$(get_env HOMESOC_DNS_BIND)"
dns_bind="${dns_bind:-0.0.0.0}"
if [ -n "$(docker compose ps --status running -q adguard 2>/dev/null || true)" ]; then
  ok "the DNS filter is already running on ${dns_bind}:${dns_port}"
elif ! command -v ss >/dev/null 2>&1; then
  warn "can't check port $dns_port (no ss command); if the DNS filter won't start, something else holds it"
else
  holders="$(dns_holders "$dns_port")"
  others="$(printf '%s\n' "$holders" | grep -v -E '^(127\.0\.0\.5[34])?$' || true)"
  if [ -z "$holders" ]; then
    ok "port $dns_port is free for the DNS filter"
  elif [ -z "$others" ] && [ "$dns_bind" = "0.0.0.0" ]; then
    dns_bind="$(lan_address)"
    [ "$dns_bind" != "localhost" ] || stop "systemd-resolved holds port $dns_port and this box's LAN address can't be found. Set HOMESOC_DNS_BIND in .env to it."
    set_env HOMESOC_DNS_BIND "$dns_bind"
    ok "systemd-resolved keeps 127.0.0.53 for this box; the DNS filter answers on $dns_bind"
  elif [ -z "$others" ] || { [ "$dns_bind" != "0.0.0.0" ] && ! printf '%s\n' "$holders" | grep -q -x -E "${dns_bind//./\\.}|0\.0\.0\.0|::"; }; then
    ok "port $dns_port is free on $dns_bind for the DNS filter"
  else
    stop "Port $dns_port (DNS) is already in use on $(printf '%s' "$holders" | tr '\n' ' ')- another DNS server (Pi-hole, dnsmasq, bind?). Stop it, or try Home SOC beside it with HOMESOC_DNS_PORT=5300 in .env."
  fi
fi

echo
echo "Building the front door, the network watcher and the SOC assistant"
docker compose build --quiet frontdoor watcher soc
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
echo "DNS filter (AdGuard Home)"
docker compose up -d --quiet-pull adguard 2>/dev/null ||
  stop "The DNS filter didn't start. Run: docker compose up -d adguard   to see why (often: port ${dns_port} is in use)."
gate_auth="$(user_cmd -T frontdoor node scripts/adguard-setup.js)" || stop "AdGuard's setup didn't finish (the reason is above)."
set_env ADGUARD_GATE_AUTH "${gate_auth#ADGUARD_GATE_AUTH=}"
ok "AdGuard is set up; the front door signs you in to it (its account is in .env)"

echo
echo "Network watcher"
if [ -z "$(get_env WATCHER_GATE_KEY)" ]; then
  set_env WATCHER_GATE_KEY "$(random_key)"
  ok "made the key the front door uses to reach the watcher (in .env)"
fi
# The scope: which network it may scan. Asked once; kept after that unless --scope is given.
current_scope="$(get_env WATCHER_SCOPE)"
if [ "$SCOPE_GIVEN" = 0 ] && [ -n "$current_scope" ]; then
  SCOPE="$current_scope"
elif [ "$SCOPE_GIVEN" = 0 ]; then
  if [ "$YES" = 1 ] || [ ! -t 0 ]; then
    SCOPE=""
  else
    echo "  The watcher scans one network for new devices and open ports. Only scan a network you own."
    ask "Network to watch (empty: don't scan)" "$(lan_subnet)"
    SCOPE="$REPLY"
  fi
fi
if [ -n "$SCOPE" ]; then
  checked="$(docker compose run --rm --no-deps -T -e WATCHER_SCOPE="$SCOPE" watcher python -m watcher check-scope 2>/dev/null)" ||
    stop "The watcher won't scan \"$SCOPE\". ${checked#Refused: } Run ./setup.sh --scope <your network> to choose again."
  case "$checked" in OK:*) ;; *) stop "Couldn't check the watcher's scope. Run: docker compose run --rm watcher python -m watcher check-scope" ;; esac
  set_env WATCHER_SCOPE "$SCOPE"
  ok "the watcher scans ${checked#OK: }"
else
  set_env WATCHER_SCOPE ""
  warn "no network to watch yet, so the watcher stays idle. Choose one with: ./setup.sh --scope 192.168.1.0/24"
fi

echo
echo "SOC assistant"
if [ -z "$(get_env SOC_GATE_KEY)" ]; then
  set_env SOC_GATE_KEY "$(random_key)"
  ok "made the key the front door uses to reach the SOC assistant (in .env)"
fi
mkdir -p soc-inbox
ok "drop log files in $(pwd)/soc-inbox for it to read"
# A model is optional. Asked once, when .env is new; after that, edit SOC_LLM_URL and SOC_LLM_MODEL in .env.
if [ "$created" = 1 ] && [ "$YES" = 0 ] && [ -t 0 ] && [ -z "$(get_env SOC_LLM_URL)" ]; then
  echo "  A language model can explain each incident in plain words. Without one, the rules still find incidents"
  echo "  and map them to ATT&CK. For Ollama on this machine: http://host.docker.internal:11434/v1"
  ask "Model server address (empty: no model)" ""
  if [ -n "$REPLY" ]; then
    llm_url="$REPLY"
    ask "Model name (for example qwen2.5:3b)" ""
    set_env SOC_LLM_URL "$llm_url"
    set_env SOC_LLM_MODEL "$REPLY"
  fi
fi
if [ -n "$(get_env SOC_LLM_URL)" ]; then
  if answer="$(docker compose run --rm --no-deps -T soc python -m soc check-model 2>/dev/null)"; then
    ok "${answer#OK: }"
  else
    warn "the model didn't answer: ${answer#The model did not answer: }. The SOC assistant works without it; fix SOC_LLM_URL / SOC_LLM_MODEL in .env when you can."
  fi
else
  ok "no model: incidents come from the rules, with ATT&CK techniques (add one any time in .env)"
fi

dns_where="$(get_env HOMESOC_DNS_BIND)"
[ "$dns_where" = "0.0.0.0" ] && dns_where="$(lan_address)"

echo
echo "Ready. Start Home SOC with:"
echo "  docker compose up -d"
echo "then open $(get_env HOMESOC_PUBLIC_URL) and sign in."
echo
echo "To filter a device, set its DNS server to $dns_where (port $(get_env HOMESOC_DNS_PORT))."
echo "For the whole house, put $dns_where as the DNS server in your router's DHCP settings,"
echo "and give this box a fixed address there so it never changes."
if [ -n "$(get_env WATCHER_SCOPE)" ]; then
  echo
  echo "The watcher's first scan, a minute after it starts, learns your network. From then on it scans"
  echo "every day at $(get_env WATCHER_SCAN_AT) and lists new devices and newly opened ports as findings."
fi

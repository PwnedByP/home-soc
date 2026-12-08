#!/usr/bin/env bash
# The watcher end to end, against a throwaway lab network of test containers: never a real network.
# Run from anywhere after ./setup.sh, with the first admin's username and password:
#   watcher/tests/lab.sh ci 'the-password'
# It leaves Home SOC running (with the lab network attached) and removes its test containers.
set -euo pipefail
cd "$(dirname "$0")/../.."
user="$1"
password="$2"
compose=(docker compose -f compose.yaml -f watcher/tests/compose.lab.yaml)

step() { printf '\n== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
cleanup() { docker rm -f homesoc-lab-old homesoc-lab-new >/dev/null 2>&1 || true; }
trap cleanup EXIT

# curl from inside the soc network, so this works the same on a CI runner and on Docker Desktop.
network=home-soc_soc
incurl() { docker run --rm --network "$network" curlimages/curl:8.17.0 -s "$@"; }
scan() { "${compose[@]}" exec -T watcher python -m watcher scan; }

step "Lab network and one test device (10.99.0.10, web on port 80)"
docker network inspect homesoc-lab >/dev/null 2>&1 || docker network create --subnet 10.99.0.0/24 homesoc-lab >/dev/null
cleanup
docker run -d --name homesoc-lab-old --network homesoc-lab --ip 10.99.0.10 busybox:1.37 httpd -f -p 80 -h /tmp >/dev/null
"${compose[@]}" up -d --wait

step "A public scope is refused"
# The base compose file only: the lab one pins the watcher's lab address, which the running watcher holds.
if out="$(docker compose run --rm --no-deps -T -e WATCHER_SCOPE=8.8.8.0/24 watcher python -m watcher check-scope 2>/dev/null)"; then
  fail "8.8.8.0/24 was accepted: $out"
fi
echo "$out"
grep -q 'not a private address' <<<"$out" || fail "unexpected refusal: $out"

step "Baseline scan: learns the network, no findings"
out="$(scan)"; echo "$out"
grep -q ': ok, 1 devices, 1 open ports, 0 new findings' <<<"$out" || fail "baseline"

step "A new device (10.99.0.11) and a new port on the old one (22)"
docker run -d --name homesoc-lab-new --network homesoc-lab --ip 10.99.0.11 busybox:1.37 httpd -f -p 80 -h /tmp >/dev/null
docker exec homesoc-lab-old httpd -p 22 -h /tmp
out="$(scan)"; echo "$out"
grep -q ': ok, 2 devices, 3 open ports, 2 new findings' <<<"$out" || fail "second scan"
! grep -q 'Version check on .* failed' <<<"$out" || fail "version detection (-sV) on the new ports failed"

step "Nothing new: no new findings"
out="$(scan)"; echo "$out"
grep -q '0 new findings' <<<"$out" || fail "third scan"

step "Through the front door: refused signed out, findings shown signed in"
code="$(incurl -o /dev/null -w '%{http_code}' http://frontdoor:8082/)"
[ "$code" != 200 ] || fail "the watcher answered without a sign-in"
echo "signed out: $code"
code="$(incurl -o /dev/null -w '%{http_code}' http://watcher:8000/)"
[ "$code" = 403 ] || fail "the watcher answered a request that skipped the gate ($code)"
echo "straight to the watcher, skipping the gate: $code"
cookie="$(incurl -D - -o /dev/null -X POST --data-urlencode "username=$user" --data-urlencode "password=$password" http://frontdoor:8080/signin |
  sed -n 's/^[Ss]et-[Cc]ookie: \(homesoc_session=[^;]*\).*/\1/p')"
[ -n "$cookie" ] || fail "couldn't sign in as $user"
page="$(incurl -H "Cookie: $cookie" http://frontdoor:8082/)"
for want in 'New device' '10.99.0.11' 'New open port' '22/tcp' 'Watching <strong>10.99.0.0/28</strong>'; do
  grep -q "$want" <<<"$page" || fail "the page doesn't show: $want"
done
echo "page shows both findings"

step "Acknowledge one through the gate"
id="$(grep -o 'action="/findings/[0-9]*/ack"' <<<"$page" | head -n 1 | grep -o '[0-9]*')"
code="$(incurl -o /dev/null -w '%{http_code}' -X POST -H "Cookie: $cookie" -H 'Sec-Fetch-Site: same-origin' "http://frontdoor:8082/findings/$id/ack")"
[ "$code" = 303 ] || fail "acknowledge answered $code"
page="$(incurl -H "Cookie: $cookie" http://frontdoor:8082/)"
grep -q 'Acknowledged (1)' <<<"$page" || fail "the finding wasn't acknowledged"
echo "acknowledged finding $id"

printf '\nAll watcher lab checks passed.\n'

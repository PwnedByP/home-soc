#!/usr/bin/env bash
# The SOC assistant end to end: a replayed SSH brute force, a phishing domain looked up through the DNS filter,
# and failed front door sign-ins become incidents with the right ATT&CK techniques, first with no model,
# then with a (fake) model. Run from anywhere after ./setup.sh, with the first admin's username and password:
#   soc/tests/lab.sh ci 'the-password'
set -euo pipefail
cd "$(dirname "$0")/../.."
user="$1"
password="$2"
compose=(docker compose -f compose.yaml -f soc/tests/compose.lab.yaml)
network=home-soc_soc

step() { printf '\n== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; "${compose[@]}" logs --no-color --tail 40 soc >&2 || true; exit 1; }
incurl() { docker run --rm --network "$network" curlimages/curl:8.17.0 -s "$@"; }

step "Start everything, the SOC assistant with no model"
"${compose[@]}" up -d --wait

cookie="$(incurl -D - -o /dev/null -X POST --data-urlencode "username=$user" --data-urlencode "password=$password" http://frontdoor:8080/signin |
  sed -n 's/^[Ss]et-[Cc]ookie: \(homesoc_session=[^;]*\).*/\1/p')"
[ -n "$cookie" ] || fail "couldn't sign in as $user"
soc_page() { incurl -H "Cookie: $cookie" "http://frontdoor:8083$1"; }
# wait_for TEXT PATH: the SOC page at PATH shows TEXT within a minute.
wait_for() {
  for _ in $(seq 30); do
    page="$(soc_page "${2:-/}")"
    if grep -q -- "$1" <<<"$page"; then return 0; fi
    sleep 2
  done
  fail "the SOC page never showed: $1"
}

step "Signed out the SOC page refuses; skipping the gate is refused too"
[ "$(incurl -o /dev/null -w '%{http_code}' http://frontdoor:8083/)" != 200 ] || fail "answered without a sign-in"
[ "$(incurl -o /dev/null -w '%{http_code}' http://soc:8000/)" = 403 ] || fail "answered a request that skipped the gate"
grep -q 'No model is set' <<<"$(soc_page /)" || fail "the page should say there is no model"

step "Replay an SSH brute force: drop an auth.log in soc-inbox"
cp soc/tests/samples/auth.log soc-inbox/lab-auth.log
wait_for 'SSH brute force from 203.0.113.50'
grep -q '<code>T1110.001</code>' <<<"$(soc_page /)" || fail "the brute force should map to T1110.001"
echo "SSH brute force → T1110.001"

step "A phishing domain from the DNS filter's own phishing list, looked up by a device"
list_id="$("${compose[@]}" exec -T soc python -c '
import base64, json, os, urllib.request
auth = base64.b64encode(os.environ["ADGUARD_GATE_AUTH"].encode()).decode()
status = json.load(urllib.request.urlopen(urllib.request.Request("http://adguard/control/filtering/status", headers={"Authorization": "Basic " + auth})))
print(next(f["id"] for f in status["filters"] if "phish" in (f["name"] + f["url"]).lower()))')"
domain="$("${compose[@]}" exec -T adguard sh -c "sed -n 's/^||\([a-z0-9.-]*[a-z]\)\^\$/\1/p' /opt/adguardhome/work/data/filters/$list_id.txt | head -n 1")"
[ -n "$domain" ] || fail "no domain found in the phishing list ($list_id)"
echo "looking up $domain (from list $list_id)"
docker run --rm --network "$network" busybox:1.37 nslookup "$domain" adguard >/dev/null 2>&1 || true
wait_for "Phishing site blocked for"
grep -q '<code>T1566.002</code>' <<<"$(soc_page /)" || fail "the phishing domain should map to T1566.002"
echo "phishing domain → T1566.002"

step "Failed sign-ins at the front door"
for i in $(seq 12); do
  incurl -o /dev/null -X POST --data-urlencode "username=intruder$i" --data-urlencode "password=wrong" http://frontdoor:8080/signin
done
wait_for "Home SOC front door"
echo "front door brute force found"

step "The same incidents, explained by a model (a fake one that picks the first allowed technique)"
LAB_LLM_URL=http://model:8000/v1 LAB_LLM_MODEL=fake "${compose[@]}" up -d --wait soc model
grep -q 'Model: <strong>fake</strong>' <<<"$(soc_page /)" || fail "the page should name the model"
listing="$(soc_page /)"
id="$(grep -o 'href="/incidents/[0-9]*">SSH brute force' <<<"$listing" | grep -o '[0-9]*' | head -n 1)"
code="$(incurl -o /dev/null -w '%{http_code}' -X POST -H "Cookie: $cookie" -H 'Sec-Fetch-Site: same-origin' "http://frontdoor:8083/incidents/$id/analyse")"
[ "$code" = 303 ] || fail "asking the model again answered $code"
wait_for 'Fake model: SSH brute force from 203.0.113.50' "/incidents/$id"
page="$(soc_page "/incidents/$id")"
grep -q 'Check the evidence below.' <<<"$page" || fail "the model's next steps are missing"
grep -q 'T1110/001' <<<"$page" || fail "the model's technique (T1110.001) is missing"
echo "the model's explanation and technique are shown on incident $id"

step "Acknowledge it"
code="$(incurl -o /dev/null -w '%{http_code}' -X POST -H "Cookie: $cookie" -H 'Sec-Fetch-Site: same-origin' --data 'status=acknowledged' "http://frontdoor:8083/incidents/$id/status")"
[ "$code" = 303 ] || fail "acknowledging answered $code"
grep -q 'Acknowledged by' <<<"$(soc_page "/incidents/$id")" || fail "not acknowledged"

rm -f soc-inbox/lab-auth.log
printf '\nAll SOC lab checks passed.\n'

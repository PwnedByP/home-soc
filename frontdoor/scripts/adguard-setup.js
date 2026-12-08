'use strict';

// Sets up AdGuard Home the first time, through its own API, from inside the Docker network:
//   docker compose run --rm --no-deps -T frontdoor node scripts/adguard-setup.js
//
// First run: AdGuard is waiting in its setup wizard (port 3000, never published). This makes its one
// account, with a random password AdGuard hashes itself, then adds the malware and phishing blocklists,
// answers only private addresses, and keeps 30 days of query log. The account is printed on stdout as
//   ADGUARD_GATE_AUTH=homesoc:<password>
// for setup.sh to keep in .env: the front door's gate signs people in to AdGuard with it.
// Later runs: AdGuard is already set up, so this only checks that .env's account still works,
// and changes nothing (so settings you changed in AdGuard stay).

const crypto = require('node:crypto');

const USERNAME = 'homesoc';
const DAY_MS = 24 * 60 * 60 * 1000;

// Both from AdGuard's own list of blocklists (the one its "Add blocklist" menu offers).
const BLOCKLISTS = [
  { name: 'Malicious URL Blocklist (URLHaus)', url: 'https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt' },
  { name: 'Phishing URL Blocklist (PhishTank and OpenPhish)', url: 'https://adguardteam.github.io/HostlistsRegistry/assets/filter_30.txt' },
];

// DNS answers only these: home networks, the box itself, and IPv6 local addresses. An open resolver on
// the internet gets abused for attacks on others, so a box exposed by mistake still refuses strangers.
const PRIVATE_CLIENTS = ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '::1/128', 'fc00::/7', 'fe80::/10'];

class SetupError extends Error {}

const RESET_HINT =
  'To start AdGuard over (its settings and query log are lost): docker compose rm -sf adguard && docker volume rm home-soc_adguard-conf home-soc_adguard-work, then ./setup.sh again.';

/**
 * @param {object} options
 * @param {string} options.base        AdGuard once set up, e.g. http://adguard
 * @param {string} options.wizard      AdGuard's setup wizard, e.g. http://adguard:3000
 * @param {string} [options.auth]      "homesoc:password" from .env, if there is one
 * @param {function} [options.log]     progress lines (stderr)
 * @param {number} [options.waitMs]    how long to wait for AdGuard to answer
 * @param {function} [options.sleep]
 * @returns {Promise<{ created: boolean, auth: string }>}
 */
async function setupAdguard({ base, wizard, auth = '', log = () => {}, waitMs = 60_000, sleep = (ms) => new Promise((r) => setTimeout(r, ms)) }) {
  const state = await waitForAdguard({ base, wizard, waitMs, sleep });

  if (state === 'set-up') {
    if (!auth) throw new SetupError(`AdGuard is already set up, but .env has no ADGUARD_GATE_AUTH, so the front door can't sign in to it. ${RESET_HINT}`);
    const answer = await fetch(`${base}/control/status`, { headers: { authorization: basic(auth) } });
    if (answer.status !== 200) throw new SetupError(`AdGuard doesn't accept the ADGUARD_GATE_AUTH in .env (it answered ${answer.status}). ${RESET_HINT}`);
    log('AdGuard is already set up; leaving its settings as they are.');
    return { created: false, auth };
  }

  const password = crypto.randomBytes(24).toString('base64url');
  const newAuth = `${USERNAME}:${password}`;
  log('Setting up AdGuard: its account, DNS on port 53, admin page on port 80 inside Docker.');
  await call(`${wizard}/control/install/configure`, 'POST', '', {
    web: { ip: '0.0.0.0', port: 80 },
    dns: { ip: '0.0.0.0', port: 53 },
    username: USERNAME,
    password,
  });
  // AdGuard restarts its web server on port 80 after the wizard.
  await waitFor(async () => (await fetch(`${base}/control/status`, { headers: { authorization: basic(newAuth) } })).status === 200, waitMs, sleep, 'AdGuard to come back after setup');

  const { filters = [] } = await call(`${base}/control/filtering/status`, 'GET', newAuth);
  for (const list of BLOCKLISTS) {
    if (filters.some((one) => one.url === list.url)) continue;
    await call(`${base}/control/filtering/add_url`, 'POST', newAuth, { ...list, whitelist: false });
    log(`Added the blocklist "${list.name}".`);
  }

  const access = await call(`${base}/control/access/list`, 'GET', newAuth);
  await call(`${base}/control/access/set`, 'POST', newAuth, { allowed_clients: PRIVATE_CLIENTS, disallowed_clients: access.disallowed_clients || [], blocked_hosts: access.blocked_hosts || [] });
  log('DNS answers only devices on private networks.');

  const querylog = await call(`${base}/control/querylog/config`, 'GET', newAuth);
  await call(`${base}/control/querylog/config/update`, 'PUT', newAuth, { ...querylog, enabled: true, interval: 30 * DAY_MS });
  log('The query log keeps 30 days.');

  return { created: true, auth: newAuth };
}

const basic = (auth) => `Basic ${Buffer.from(auth).toString('base64')}`;

async function call(url, method, auth, body) {
  const headers = {};
  if (auth) headers.authorization = basic(auth);
  if (body !== undefined) headers['content-type'] = 'application/json';
  const answer = await fetch(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await answer.text();
  if (!answer.ok) throw new SetupError(`AdGuard refused ${method} ${new URL(url).pathname} (${answer.status}): ${text.trim().slice(0, 200)}`);
  try {
    return text ? JSON.parse(text) : {};
  } catch {
    return {};
  }
}

/** "wizard" while AdGuard waits for its first setup, "set-up" once it has an account. */
async function waitForAdguard({ base, wizard, waitMs, sleep }) {
  let state = '';
  await waitFor(
    async () => {
      if (await answers(`${wizard}/control/install/get_addresses`, 200)) state = 'wizard';
      else if (await answers(`${base}/control/status`, 401, 200)) state = 'set-up';
      return state !== '';
    },
    waitMs,
    sleep,
    'AdGuard to start',
  );
  return state;
}

async function answers(url, ...statuses) {
  try {
    return statuses.includes((await fetch(url, { signal: AbortSignal.timeout(3000) })).status);
  } catch {
    return false;
  }
}

async function waitFor(check, waitMs, sleep, what) {
  const until = Date.now() + waitMs;
  for (;;) {
    if (await check()) return;
    if (Date.now() >= until) throw new SetupError(`Gave up waiting for ${what}. See: docker compose logs adguard`);
    await sleep(1000);
  }
}

if (require.main === module) {
  const host = process.env.ADGUARD_HOST || 'adguard';
  setupAdguard({
    base: `http://${host}`,
    wizard: `http://${host}:3000`,
    auth: String(process.env.ADGUARD_GATE_AUTH || '').trim(),
    log: (line) => console.error(`  ${line}`),
  })
    .then(({ auth }) => console.log(`ADGUARD_GATE_AUTH=${auth}`))
    .catch((error) => {
      console.error(error instanceof SetupError ? error.message : error);
      process.exitCode = 1;
    });
}

module.exports = { setupAdguard, SetupError, BLOCKLISTS, PRIVATE_CLIENTS, USERNAME };

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

const { setupAdguard, SetupError, BLOCKLISTS, PRIVATE_CLIENTS } = require('../scripts/adguard-setup');

/** A stand-in AdGuard: the wizard on one port until configured, then the API on another with Basic auth. */
async function fakeAdguard(t, { configured = null } = {}) {
  const state = {
    account: configured, // "user:password" once set up
    calls: [],
    filters: [{ id: 1, url: 'https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt', name: 'AdGuard DNS filter' }],
    access: { allowed_clients: null, disallowed_clients: null, blocked_hosts: ['version.bind'] },
    querylog: { enabled: true, interval: 90 * 86400000, anonymize_client_ip: false, ignored: [], ignored_enabled: false },
    configure: null,
  };
  const body = (req) => new Promise((resolve) => {
    let data = '';
    req.on('data', (chunk) => (data += chunk));
    req.on('end', () => resolve(data ? JSON.parse(data) : null));
  });
  const json = (res, status, data) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(data === undefined ? '' : JSON.stringify(data));
  };

  const wizard = http.createServer(async (req, res) => {
    state.calls.push(`wizard ${req.method} ${req.url}`);
    if (state.account) return json(res, 404);
    if (req.url === '/control/install/get_addresses') return json(res, 200, { interfaces: {} });
    if (req.url === '/control/install/configure' && req.method === 'POST') {
      state.configure = await body(req);
      state.account = `${state.configure.username}:${state.configure.password}`;
      return json(res, 200);
    }
    json(res, 404);
  });
  const api = http.createServer(async (req, res) => {
    state.calls.push(`api ${req.method} ${req.url}`);
    const given = req.headers.authorization ? Buffer.from(req.headers.authorization.replace(/^Basic /, ''), 'base64').toString() : '';
    if (!state.account || given !== state.account) return json(res, 401);
    if (req.url === '/control/status') return json(res, 200, { running: true });
    if (req.url === '/control/filtering/status') return json(res, 200, { filters: state.filters });
    if (req.url === '/control/filtering/add_url') {
      const added = await body(req);
      state.filters.push({ id: state.filters.length + 1, ...added });
      return json(res, 200);
    }
    if (req.url === '/control/access/list') return json(res, 200, state.access);
    if (req.url === '/control/access/set') {
      state.access = await body(req);
      return json(res, 200);
    }
    if (req.url === '/control/querylog/config') return json(res, 200, state.querylog);
    if (req.url === '/control/querylog/config/update' && req.method === 'PUT') {
      state.querylog = await body(req);
      return json(res, 200);
    }
    json(res, 404);
  });
  for (const server of [wizard, api]) await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => [wizard, api].forEach((server) => server.close()));
  return { state, base: `http://127.0.0.1:${api.address().port}`, wizard: `http://127.0.0.1:${wizard.address().port}` };
}

const quick = { waitMs: 2000, sleep: () => new Promise((resolve) => setTimeout(resolve, 10)) };

test('first run: makes the account, adds the blocklists, private clients only, 30 days of log', async (t) => {
  const fake = await fakeAdguard(t);
  const lines = [];
  const result = await setupAdguard({ base: fake.base, wizard: fake.wizard, log: (line) => lines.push(line), ...quick });

  assert.equal(result.created, true);
  assert.match(result.auth, /^homesoc:[A-Za-z0-9_-]{32}$/);
  assert.equal(fake.state.account, result.auth);
  assert.deepEqual(fake.state.configure.web, { ip: '0.0.0.0', port: 80 });
  assert.deepEqual(fake.state.configure.dns, { ip: '0.0.0.0', port: 53 });
  assert.deepEqual(fake.state.filters.map((one) => one.url).slice(1), BLOCKLISTS.map((one) => one.url));
  assert.equal(fake.state.filters[1].whitelist, false);
  assert.deepEqual(fake.state.access.allowed_clients, PRIVATE_CLIENTS);
  assert.deepEqual(fake.state.access.blocked_hosts, ['version.bind'], "AdGuard's own blocked hosts are kept");
  assert.equal(fake.state.querylog.interval, 30 * 86400000);
  assert.equal(fake.state.querylog.enabled, true);
  assert.ok(lines.some((line) => /30 days/.test(line)));
  assert.ok(!PRIVATE_CLIENTS.some((range) => range.startsWith('0.') || range === '::/0'), 'never the whole internet');
});

test('a second run: the account in .env still works, and nothing is changed', async (t) => {
  const fake = await fakeAdguard(t, { configured: 'homesoc:kept-password' });
  const result = await setupAdguard({ base: fake.base, wizard: fake.wizard, auth: 'homesoc:kept-password', ...quick });
  assert.deepEqual(result, { created: false, auth: 'homesoc:kept-password' });
  assert.ok(!fake.state.calls.some((call) => /add_url|access\/set|config\/update|configure/.test(call)));
});

test('a second run without the account, or with a wrong one, stops and says how to start over', async (t) => {
  const fake = await fakeAdguard(t, { configured: 'homesoc:kept-password' });
  await assert.rejects(
    setupAdguard({ base: fake.base, wizard: fake.wizard, auth: '', ...quick }),
    (error) => error instanceof SetupError && /no ADGUARD_GATE_AUTH[\s\S]*docker volume rm home-soc_adguard-conf/.test(error.message),
  );
  await assert.rejects(
    setupAdguard({ base: fake.base, wizard: fake.wizard, auth: 'homesoc:wrong', ...quick }),
    (error) => error instanceof SetupError && /answered 401/.test(error.message),
  );
});

test('AdGuard never answering: gives up with where to look', async () => {
  await assert.rejects(
    setupAdguard({ base: 'http://127.0.0.1:1', wizard: 'http://127.0.0.1:1', waitMs: 50, sleep: () => new Promise((resolve) => setTimeout(resolve, 10)) }),
    /Gave up waiting for AdGuard to start\. See: docker compose logs adguard/,
  );
});

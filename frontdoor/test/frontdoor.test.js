'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const auth = require('../src/auth');
const { normaliseApps, normaliseUsers, loadApps, appsFor, groupsFor, findUser, webAddress } = require('../src/config');
const { check, createMonitor, summaryLine } = require('../src/status');
const { actionFor, noteFor, statusPayload } = require('../src/pages/home');
const { createApp } = require('../server');

const NO_ENV = {};
const upMonitor = { get: () => 'up', start() {}, stop() {} };

const config = normaliseApps(
  {
    site: { publicUrl: 'http://box.lan:8080' },
    groups: [
      { id: 'protect', name: 'Protect' },
      { id: 'watch', name: 'Watch' },
    ],
    apps: [
      { id: 'dns', name: 'DNS filter', group: 'protect', gate: { listen: 8081, upstream: 'http://adguard:80' } },
      { id: 'watcher', name: 'Watcher', group: 'watch', url: 'http://watcher.example/' },
      { id: 'soc', name: 'SOC', group: 'watch' },
      { id: 'bad', name: 'Bad', group: 'watch', url: 'javascript:alert(1)' },
    ],
  },
  NO_ENV,
);

const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const closeAll = (servers) =>
  servers.forEach((server) => {
    server.closeAllConnections();
    server.close();
  });

test('passwords: a hash verifies its own password and nothing else', async () => {
  const stored = await auth.hashPassword('correct horse battery');
  assert.match(stored, /^scrypt\$/);
  assert.equal(await auth.verifyPassword('correct horse battery', stored), true);
  assert.equal(await auth.verifyPassword('wrong', stored), false);
  assert.equal(await auth.verifyPassword('anything', 'not-a-hash'), false);
  assert.equal(await auth.verifyPassword('', auth.DUMMY_HASH), false);
});

test('sessions: a signed cookie reads back, a forged one does not, an old one is expired', () => {
  let now = 1_000_000;
  const sessions = auth.createSessions({ secret: 's'.repeat(40), ttlMs: 1000, now: () => now });
  const user = { username: 'owner', password: 'scrypt$hash' };
  const cookie = sessions.issue(user);
  assert.equal(auth.SESSION_COOKIE, 'homesoc_session');

  const session = sessions.read(cookie);
  assert.equal(session.username, 'owner');
  assert.equal(session.expired, false);
  assert.equal(sessions.read(cookie.slice(0, -2) + 'xx'), null);
  assert.equal(sessions.read('garbage'), null);
  assert.equal(auth.createSessions({ secret: 'another-secret-entirely' }).read(cookie), null);

  now += 600;
  assert.equal(sessions.read(cookie).stale, true);
  now += 600;
  assert.equal(sessions.read(cookie).expired, true);
});

test('sign-in throttle: holds after five failures, lets go when the window ends', () => {
  let now = 0;
  const limiter = auth.createLimiter({ max: 5, windowMs: 1000, now: () => now });
  for (let attempt = 0; attempt < 4; attempt += 1) limiter.fail('ip|owner');
  assert.equal(limiter.blocked('ip|owner'), false);
  limiter.fail('ip|owner');
  assert.equal(limiter.blocked('ip|owner'), true);
  assert.equal(limiter.blocked('ip|someone-else'), false);
  now = 1001;
  assert.equal(limiter.blocked('ip|owner'), false);
});

test('config: gated tools open on the front door address with their own port, and are checked inside Docker', () => {
  const dns = config.apps.find((app) => app.id === 'dns');
  assert.equal(dns.url, 'http://box.lan:8081/');
  assert.equal(dns.statusUrl, 'http://adguard/');
  assert.equal(config.apps.find((app) => app.id === 'soc').url, '');
  assert.equal(config.apps.find((app) => app.id === 'bad').url, '');
  assert.equal(webAddress('javascript:alert(1)'), '');

  // HOMESOC_PUBLIC_URL (from .env) wins over the file, so one image fits every box.
  const moved = normaliseApps({ site: { publicUrl: 'http://localhost:8080' }, groups: [{ id: 'g' }], apps: [{ id: 'a', group: 'g', gate: { listen: 8081, upstream: 'http://a:80' } }] }, { HOMESOC_PUBLIC_URL: 'http://192.168.1.20:8080/' });
  assert.equal(moved.site.publicUrl, 'http://192.168.1.20:8080');
  assert.equal(moved.apps[0].url, 'http://192.168.1.20:8081/');

  // A tool published on another port (HOMESOC_SOC_PORT and friends): the link follows; the gate still listens inside on its own.
  const published = { site: { publicUrl: 'http://box:8460' }, groups: [{ id: 'g' }], apps: [{ id: 'a', group: 'g', gate: { listen: 8083, upstream: 'http://a:80', publicPortEnv: 'HOMESOC_SOC_PORT' } }] };
  const spare = normaliseApps(published, { HOMESOC_SOC_PORT: '8463' });
  assert.equal(spare.apps[0].url, 'http://box:8463/');
  assert.equal(spare.apps[0].gate.listen, 8083);
  assert.equal(normaliseApps(published, NO_ENV).apps[0].url, 'http://box:8083/');
  assert.throws(() => normaliseApps(published, { HOMESOC_SOC_PORT: 'eighty' }), /HOMESOC_SOC_PORT in \.env must be a port number/);
  assert.throws(() => normaliseApps({ ...published, apps: [{ ...published.apps[0], gate: { ...published.apps[0].gate, publicPortEnv: '../x' } }] }, NO_ENV), /publicPortEnv/);

  assert.throws(() => normaliseApps({ groups: [{ id: 'g' }], apps: [{ id: 'a', group: 'g', gate: { listen: 80, upstream: 'http://x' } }] }, NO_ENV), /gate port/);
  assert.throws(() => normaliseApps({ groups: [{ id: 'g' }], apps: [{ id: 'a', group: 'g', gate: { listen: 9000, upstream: 'http://x', keyEnv: '../x' } }] }, NO_ENV), /keyEnv/);
  assert.throws(
    () => normaliseApps({ groups: [{ id: 'g' }], apps: [{ id: 'a', group: 'g', gate: { listen: 9000, upstream: 'http://x' } }, { id: 'b', group: 'g', gate: { listen: 9000, upstream: 'http://y' } }] }, NO_ENV),
    /used twice/,
  );
});

test('config: the shipped tool list loads, with three gated tools on 8081 to 8083', () => {
  const shipped = loadApps(path.join(__dirname, '..', 'config', 'apps.json'), { HOMESOC_PUBLIC_URL: 'http://10.0.0.5:8080' });
  assert.deepEqual(shipped.apps.map((app) => [app.id, app.gate.listen, app.url]), [
    ['dns', 8081, 'http://10.0.0.5:8081/'],
    ['watcher', 8082, 'http://10.0.0.5:8082/'],
    ['soc', 8083, 'http://10.0.0.5:8083/'],
  ]);
});

test('config: each person sees only their own tools, and empty groups disappear', () => {
  const users = normaliseUsers({
    users: [
      { username: 'Owner', name: 'Owner', apps: '*', password: 'x' },
      { username: 'guest', name: 'Guest', apps: ['watcher'], password: 'x' },
      { username: 'nobody', name: 'Nobody', apps: [], password: 'x' },
    ],
  });
  assert.equal(findUser('OWNER', users).username, 'owner');
  assert.equal(findUser('missing', users), null);
  assert.deepEqual(appsFor(findUser('guest', users), config.apps).map((app) => app.id), ['watcher']);
  assert.deepEqual(groupsFor(findUser('guest', users), config).map((group) => group.id), ['watch']);
  assert.deepEqual(groupsFor(findUser('nobody', users), config), []);
  assert.deepEqual(users.map((user) => user.admin), [true, false, false]);
});

test('status: any answer is up, no answer is down, no address is unknown', async () => {
  assert.equal(await check('http://app/', 50, async () => ({ status: 401 })), 'up');
  assert.equal(await check('http://app/', 50, async () => { throw new Error('ECONNREFUSED'); }), 'down');
  assert.equal(await check('', 50, async () => ({ status: 200 })), 'unknown');

  const monitor = createMonitor({ apps: config.apps, intervalMs: 1000, timeoutMs: 50, fetchImpl: async (url) => { if (url.includes('adguard')) throw new Error('down'); return { status: 200 }; } });
  assert.equal(monitor.get('dns'), 'checking');
  assert.equal(monitor.get('soc'), 'unknown');
  await monitor.sweep();
  assert.equal(monitor.get('dns'), 'down');
  assert.equal(monitor.get('watcher'), 'up');

  assert.equal(summaryLine(['checking', 'up']), 'Checking your tools.');
  assert.equal(summaryLine(['up', 'up', 'up']), 'All 3 tools up.');
  assert.equal(summaryLine(['up', 'down', 'unknown']), '1 of 3 tools up.');
  assert.equal(summaryLine(['up']), 'Your tool is up.');
});

test('launch cards: the action and the extra line', () => {
  const [dns, , soc] = config.apps;
  assert.deepEqual(actionFor(dns), { href: 'http://box.lan:8081/', label: 'Open', spoken: 'Open DNS filter' });
  assert.equal(actionFor(soc), null);
  assert.equal(noteFor(soc, 'unknown'), 'Address not set yet.');
  assert.equal(noteFor(dns, 'down'), 'Not responding. It may still be starting, or not be set up yet.');
  assert.equal(noteFor(dns, 'up'), '');
  const payload = statusPayload({ groups: [{ apps: [dns, soc] }], stateOf: (id) => (id === 'dns' ? 'up' : 'unknown') });
  assert.equal(payload.line, '1 of 2 tools up.');
  assert.equal(payload.apps.dns.label, 'Up');
});

test('the site: signed-out visitors reach only the sign-in page; people see only their tools', async (t) => {
  const password = await auth.hashPassword('a long test password');
  const users = normaliseUsers({
    users: [
      { username: 'owner', name: 'Sam', apps: '*', password },
      { username: 'guest', name: 'Guest', apps: ['watcher'], password },
    ],
  });
  const eventsFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'homesoc-events-')), 'events', 'frontdoor.jsonl');
  const { server } = createApp({ config, users: () => users, secret: 'k'.repeat(40), monitor: upMonitor, env: { HOMESOC_EVENTS_FILE: eventsFile } });
  await listen(server);
  t.after(() => closeAll([server]));
  const base = `http://127.0.0.1:${server.address().port}`;
  const get = (p, cookie) => fetch(base + p, { redirect: 'manual', headers: cookie ? { cookie } : {} });
  const signIn = (username, pass) =>
    fetch(base + '/signin', { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ username, password: pass }) });

  assert.equal((await get('/')).headers.get('location'), '/signin');
  assert.equal((await get('/api/status')).status, 401);
  assert.equal(await (await get('/healthz')).text(), 'ok');
  const gate = await get('/signin');
  const gateHtml = await gate.text();
  assert.equal(gate.headers.get('x-robots-tag'), 'noindex, nofollow');
  assert.match(gate.headers.get('content-security-policy'), /form-action 'self' http:\/\/box\.lan:\*/);
  assert.match(gateHtml, /<h1 class="gate__name wordmark">Home SOC<\/h1>/);
  assert.match(gateHtml, /Private\. Sign in to continue\./);
  assert.doesNotMatch(gateHtml, /DNS filter|Watcher/);

  const wrong = await signIn('owner', 'nope');
  assert.equal(wrong.status, 401);
  assert.match(await wrong.text(), /That username or password isn&#39;t right\./);
  // The failure is one event for the SOC assistant: who was tried and from where, never the password.
  const [event, ...more] = fs.readFileSync(eventsFile, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
  assert.deepEqual(more, []);
  assert.deepEqual({ kind: event.kind, user: event.user, ip: event.ip }, { kind: 'signin-failed', user: 'owner', ip: '127.0.0.1' });
  assert.doesNotMatch(JSON.stringify(event), /nope/);
  assert.equal((await signIn('', '')).status, 400);

  const ok = await signIn('owner', 'a long test password');
  assert.equal(ok.status, 303);
  assert.match(ok.headers.get('set-cookie'), /^homesoc_session=.*HttpOnly; SameSite=Lax/);
  const cookie = ok.headers.get('set-cookie').split(';')[0];
  const home = await (await get('/', cookie)).text();
  assert.match(home, /Welcome back, Sam\./);
  assert.match(home, /DNS filter[\s\S]*Watcher[\s\S]*SOC/);
  assert.match(home, /href="http:\/\/box\.lan:8081\/"/);
  assert.match(home, /href="\/admin">People</);
  assert.doesNotMatch(home, /javascript:/);
  assert.equal((await get('/nowhere', cookie)).status, 404);

  const guestCookie = (await signIn('guest', 'a long test password')).headers.get('set-cookie').split(';')[0];
  const guestHome = await (await get('/', guestCookie)).text();
  assert.match(guestHome, /Your tool is up\./);
  assert.doesNotMatch(guestHome, /DNS filter|href="\/admin"/);
  assert.equal((await get('/admin', guestCookie)).status, 403);
  assert.deepEqual(Object.keys((await (await get('/api/status', guestCookie)).json()).apps), ['watcher']);

  const out = await fetch(base + '/signout', { method: 'POST', redirect: 'manual', headers: { cookie } });
  assert.equal(out.headers.get('location'), '/signin?m=signedout');
});

test('the gate: a tool answers only to signed-in people it is assigned to, with secrets from the environment', async (t) => {
  const tool = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'tool_cookie=1; Path=/' });
    res.end(JSON.stringify({ path: req.url, cookie: req.headers.cookie || '', user: req.headers['x-homesoc-user'] || '', key: req.headers['x-homesoc-gate-key'] || '', auth: req.headers.authorization || '' }));
  });
  tool.on('upgrade', (req, socket) => {
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Seen-User: ${req.headers['x-homesoc-user']}\r\n\r\n`);
    socket.on('data', (chunk) => socket.write(chunk));
    socket.on('end', () => socket.end());
  });
  await listen(tool);
  t.after(() => closeAll([tool]));
  const toolPort = tool.address().port;

  const gated = normaliseApps(
    {
      site: { publicUrl: 'http://box.lan:8080' },
      groups: [{ id: 'watch', name: 'Watch' }],
      apps: [
        { id: 'soc', name: 'SOC', group: 'watch', gate: { listen: 20000, upstream: `http://127.0.0.1:${toolPort}`, keyEnv: 'SOC_GATE_KEY', basicAuthEnv: 'SOC_AUTH' } },
        { id: 'down', name: 'Down tool', group: 'watch', gate: { listen: 20001, upstream: 'http://127.0.0.1:1' } },
      ],
    },
    NO_ENV,
  );
  const password = await auth.hashPassword('a long test password');
  const users = normaliseUsers({
    users: [
      { username: 'owner', name: 'Owner', apps: '*', password },
      { username: 'guest', name: 'Guest', apps: ['down'], password },
    ],
  });
  const env = { SOC_GATE_KEY: 'the-real-key', SOC_AUTH: 'admin:pw' };
  const { server, gates } = createApp({ config: gated, users: () => users, secret: 'k'.repeat(40), monitor: upMonitor, env });
  await listen(server);
  for (const gate of gates) await listen(gate.server);
  t.after(() => closeAll([server, ...gates.map((g) => g.server)]));
  const base = `http://127.0.0.1:${server.address().port}`;
  const soc = `http://127.0.0.1:${gates[0].server.address().port}`;
  const down = `http://127.0.0.1:${gates[1].server.address().port}`;
  const page = { accept: 'text/html' };
  const signIn = (username, next = '') =>
    fetch(base + '/signin', { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ username, password: 'a long test password', next }) });

  // Signed out: a page is sent to sign in and told where to come back to; anything else is refused.
  const out = await fetch(soc + '/incidents', { redirect: 'manual', headers: page });
  assert.equal(out.status, 303);
  assert.equal(out.headers.get('location'), `http://box.lan:8080/signin?next=${encodeURIComponent('http://box.lan:20000/incidents')}`);
  assert.equal((await fetch(soc + '/api/x', { redirect: 'manual' })).status, 401);
  assert.equal((await fetch(soc + '/api/x', { headers: { cookie: 'homesoc_session=abc.def', 'x-homesoc-user': 'owner', 'x-homesoc-gate-key': 'guess' } })).status, 401);

  // The way back after signing in stays on the box's own host name.
  assert.equal((await signIn('owner', 'https://evil.example/')).headers.get('location'), '/');
  const ok = await signIn('owner', 'http://box.lan:20000/incidents');
  assert.equal(ok.headers.get('location'), 'http://box.lan:20000/incidents');
  const cookie = ok.headers.get('set-cookie').split(';')[0];

  // Signed in: passed through, the session taken out, the person named, the key and sign-in added.
  const through = await fetch(soc + '/rest/ping?x=1', { headers: { cookie: `${cookie}; theirs=2`, 'x-homesoc-user': 'someone-else', 'x-homesoc-gate-key': 'guess' } });
  assert.equal(through.status, 200);
  assert.equal(through.headers.get('set-cookie'), 'tool_cookie=1; Path=/');
  assert.deepEqual(await through.json(), { path: '/rest/ping?x=1', cookie: 'theirs=2', user: 'owner', key: 'the-real-key', auth: `Basic ${Buffer.from('admin:pw').toString('base64')}` });

  // A live connection goes through the same check.
  const upgrade = (c) =>
    new Promise((resolve, reject) => {
      const socket = net.connect(gates[0].server.address().port, '127.0.0.1', () => {
        socket.write(`GET /socket HTTP/1.1\r\nHost: box.lan:20000\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n${c ? `Cookie: ${c}\r\n` : ''}\r\n`);
      });
      let text = '';
      socket.on('data', (chunk) => {
        text += chunk;
        if (text.includes('\r\n\r\n')) {
          if (text.startsWith('HTTP/1.1 101') && !text.includes('ping')) return socket.write('ping');
          socket.destroy();
          resolve(text);
        }
      });
      socket.on('error', reject);
    });
  const live = await upgrade(cookie);
  assert.match(live, /^HTTP\/1\.1 101/);
  assert.match(live, /X-Seen-User: owner/);
  assert.match(await upgrade(''), /^HTTP\/1\.1 401/);

  // Someone without the tool, and a tool that is not running (phase 1: none of them are yet).
  const guest = (await signIn('guest')).headers.get('set-cookie').split(';')[0];
  assert.equal((await fetch(soc + '/', { redirect: 'manual', headers: { ...page, cookie: guest } })).headers.get('location'), 'http://box.lan:8080/no-access');
  assert.equal((await fetch(down + '/', { redirect: 'manual', headers: { ...page, cookie } })).headers.get('location'), 'http://box.lan:8080/unreachable/down');
  assert.match(await (await fetch(base + '/unreachable/down', { headers: { cookie } })).text(), /Down tool isn&#39;t answering\./);
});

test('the admin page: an admin adds and removes people; nobody else can', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'homesoc-people-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const usersFile = path.join(dir, 'users.json');
  fs.writeFileSync(usersFile, JSON.stringify({ users: [{ username: 'owner', name: 'Owner', apps: '*', admin: true, password: await auth.hashPassword('a long test password') }] }));

  const { server } = createApp({ config, usersFile, secret: 'k'.repeat(40), monitor: upMonitor, env: NO_ENV });
  await listen(server);
  t.after(() => closeAll([server]));
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (p, cookie, fields, extra = {}) =>
    fetch(base + p, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', cookie, ...extra }, body: new URLSearchParams(fields) });
  const signIn = async (username, pass) => {
    const res = await post('/signin', '', [['username', username], ['password', pass]]);
    return res.status === 303 ? res.headers.get('set-cookie').split(';')[0] : null;
  };
  const saved = () => JSON.parse(fs.readFileSync(usersFile, 'utf8')).users;

  const owner = await signIn('owner', 'a long test password');
  let res = await post('/admin/add', owner, [['username', 'Guest'], ['name', 'Guest'], ['password', 'another password'], ['app', 'watcher']]);
  assert.equal(res.headers.get('location'), '/admin?m=added&who=guest');
  assert.deepEqual(saved().find((user) => user.username === 'guest').apps, ['watcher']);
  const guest = await signIn('guest', 'another password');
  assert.ok(guest);
  assert.equal((await post('/admin/add', guest, [['username', 'sneaky'], ['password', 'x']])).status, 403);
  assert.equal((await post('/admin/add', owner, [['username', 'x'], ['password', 'y']], { 'sec-fetch-site': 'same-site' })).status, 403);
  // Plain http:// on a LAN address: no Sec-Fetch-Site, only Origin, which the page's referrer policy must leave real.
  assert.equal((await fetch(base + '/signin')).headers.get('referrer-policy'), 'same-origin');
  const signInFrom = (origin) => post('/signin', '', [['username', 'owner'], ['password', 'a long test password']], { origin });
  assert.equal((await signInFrom(base)).status, 303);
  assert.equal((await signInFrom('null')).status, 403);
  assert.equal((await signInFrom('http://elsewhere.example')).status, 403);
  assert.equal((await post('/admin/add', owner, [['username', 'ghost'], ['password', 'y'], ['app', 'nope']])).status, 400);
  assert.match(await (await fetch(base + '/admin', { headers: { cookie: owner } })).text(), /signs in once at Home SOC/);

  res = await post('/admin/people/guest', owner, [['action', 'remove'], ['confirm', '1']]);
  assert.equal(res.headers.get('location'), '/admin?m=removed&who=guest');
  assert.equal(await signIn('guest', 'another password'), null);
  assert.equal((await post('/admin/people/owner', owner, [['action', 'remove'], ['confirm', '1']])).status, 400, 'nobody removes themselves');
});

test('the user script: the first person added is an admin with every tool, and list shows them', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'homesoc-script-'));
  try {
    const run = (...args) => execFileSync(process.execPath, [path.join(__dirname, '..', 'scripts', 'user.js'), ...args], { env: { ...process.env, HOMESOC_DATA_DIR: dir }, encoding: 'utf8' });
    assert.equal(run('list').trim(), 'No people yet.');
    assert.match(run('add', 'Sam', '--name', 'Sam', '--generate'), /Password \(shown only this once.*\): [A-Za-z0-9_-]{20}\nAdded sam \(admin\)\./);
    assert.match(run('add', 'kid', '--apps', 'dns', '--generate'), /Added kid\./);
    assert.equal(run('list').trim(), 'sam\tSam\tall tools\tadmin\nkid\tkid\tdns');
    assert.throws(() => run('add', 'other', '--apps', 'nope', '--generate'), /Not in config\/apps\.json: nope/);
    assert.equal(fs.statSync(path.join(dir, 'users.json')).isFile(), true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

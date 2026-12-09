'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { DATA_DIR, USERS_FILE, loadApps, getUsers, findUser, appsFor, groupsFor } = require('./src/config');
const { createPeople, PeopleError, USERNAME, cleanUsername, checkPassword, cleanApps } = require('./src/people');
const { adminPage, personPage, messageFor } = require('./src/pages/admin');
const auth = require('./src/auth');
const { createGate } = require('./src/gate');
const { createMonitor } = require('./src/status');
const { createEventLog } = require('./src/events');
const { signinPage } = require('./src/pages/signin');
const { homePage, statusPayload } = require('./src/pages/home');
const { notFoundPage, noAccessPage, noAppsPage, unreachablePage, errorPage } = require('./src/pages/system');

const PUBLIC_DIR = path.join(__dirname, 'public');
const TYPES = {
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};
const SECURITY_HEADERS = {
  'X-Robots-Tag': 'noindex, nofollow',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  // Not no-referrer: over plain http:// on a LAN address browsers send no Sec-Fetch-Site, and with no-referrer
  // every form post says "Origin: null", so sameOrigin() would refuse the site's own sign-in form.
  // same-origin still sends nothing to other sites.
  'Referrer-Policy': 'same-origin',
};

function createApp({
  config = loadApps(),
  usersFile = USERS_FILE,
  users = () => getUsers(usersFile),
  people = createPeople({ file: usersFile }),
  secret = auth.loadSecret(DATA_DIR),
  monitor,
  env = process.env,
  events = createEventLog(env.HOMESOC_EVENTS_FILE || ''),
} = {}) {
  const sessions = auth.createSessions({ secret });
  const limiter = auth.createLimiter();
  const status =
    monitor ||
    createMonitor({ apps: config.apps, intervalMs: config.site.statusIntervalSeconds * 1000, timeoutMs: config.site.statusTimeoutMs });
  const site = config.site.name;

  const isSecure = (req) => req.headers['x-forwarded-proto'] === 'https' || env.HOMESOC_SECURE_COOKIES === '1';
  const clientIp = (req) =>
    (env.HOMESOC_TRUST_PROXY === '1' && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || '';

  function send(res, statusCode, body, headers = {}) {
    res.writeHead(statusCode, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
    res.end(body);
  }
  const redirect = (res, location, headers = {}) => send(res, 303, '', { Location: location, ...headers });
  const json = (res, statusCode, data) => send(res, statusCode, JSON.stringify(data), { 'Content-Type': 'application/json; charset=utf-8' });

  function serveStatic(req, res, pathname, versioned) {
    const file = path.normalize(path.join(PUBLIC_DIR, decodeURIComponent(pathname.slice('/assets/'.length))));
    const type = TYPES[path.extname(file)];
    if (!file.startsWith(PUBLIC_DIR + path.sep) || !type) return send(res, 404, 'Not found', { 'Content-Type': 'text/plain; charset=utf-8' });
    fs.readFile(file, (error, data) => {
      if (error) return send(res, 404, 'Not found', { 'Content-Type': 'text/plain; charset=utf-8' });
      // Addresses with ?v= change on every start, so production can keep those for a long time.
      // Files pulled in without a version (the stylesheets' own imports) are always re-checked.
      const longLived = versioned && env.NODE_ENV === 'production';
      send(res, 200, data, { 'Content-Type': type, 'Cache-Control': longLived ? 'public, max-age=604800, immutable' : 'no-cache' });
    });
  }

  function readForm(req) {
    return new Promise((resolve, reject) => {
      let size = 0;
      const chunks = [];
      req.on('data', (chunk) => {
        size += chunk.length;
        if (size > 10_000) {
          reject(new Error('form too large'));
          req.destroy();
        } else chunks.push(chunk);
      });
      // URLSearchParams, so a field sent more than once (the app checkboxes) keeps every value.
      req.on('end', () => resolve(new URLSearchParams(Buffer.concat(chunks).toString('utf8'))));
      req.on('error', reject);
    });
  }

  /** A form post must come from this site's own pages. */
  function sameOrigin(req) {
    const fetchSite = req.headers['sec-fetch-site'];
    if (fetchSite) return fetchSite === 'same-origin' || fetchSite === 'none';
    const origin = req.headers.origin;
    if (!origin) return true;
    try {
      return new URL(origin).host === req.headers.host;
    } catch {
      return false;
    }
  }

  /** Who is asking. `expired` is true when a genuine cookie has run out. */
  function whoIs(req) {
    const session = sessions.read(auth.parseCookies(req.headers.cookie)[auth.SESSION_COOKIE]);
    if (!session) return { user: null, expired: false };
    const user = findUser(session.username, users());
    if (!user || auth.fingerprint(user.password) !== session.fingerprint) return { user: null, expired: false };
    if (session.expired) return { user: null, expired: true };
    return { user, expired: false, stale: session.stale };
  }

  /**
   * Where to go after signing in. Only addresses on the front door's own host name are
   * followed (any port, since every tool has its own), so the link can't send anyone elsewhere.
   */
  const home = new URL(config.site.publicUrl);
  // Signing in may end on a tool's own port, and browsers check a form's redirect against form-action.
  const csp = `default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' ${home.protocol}//${home.hostname}:*`;
  function safeNext(value) {
    if (typeof value !== 'string' || value === '') return '';
    try {
      const url = new URL(value);
      if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.hostname !== home.hostname || url.username || url.password) return '';
      return url.href;
    } catch {
      return '';
    }
  }

  async function signIn(req, res) {
    if (!sameOrigin(req)) return send(res, 403, 'Forbidden', { 'Content-Type': 'text/plain; charset=utf-8' });
    const form = await readForm(req);
    const username = String(form.get('username') || '').trim();
    const password = String(form.get('password') || '');
    const next = safeNext(form.get('next'));
    const missing = { username: username === '', password: password === '' };
    if (missing.username || missing.password) return send(res, 400, signinPage({ username, missing, next, site }));

    const key = `${clientIp(req)}|${username.toLowerCase()}`;
    if (limiter.blocked(key)) return send(res, 429, signinPage({ username, error: 'throttled', next, site }));

    const user = findUser(username, users());
    const ok = await auth.verifyPassword(password, user ? user.password : auth.DUMMY_HASH);
    if (!user || !ok) {
      limiter.fail(key);
      // One line per failure in the log, and one event for the SOC assistant.
      const typed = username.toLowerCase().slice(0, 32).replace(/[^a-z0-9._@-]/g, '?');
      console.warn(`[home-soc] sign-in failed for "${typed}" from ${clientIp(req)}`);
      events.append({ kind: 'signin-failed', user: typed, ip: clientIp(req) });
      return send(res, 401, signinPage({ username, error: limiter.blocked(key) ? 'throttled' : 'wrong', next, site }));
    }
    limiter.clear(key);
    redirect(res, next || '/', { 'Set-Cookie': auth.sessionCookie(sessions.issue(user), { secure: isSecure(req), maxAgeMs: sessions.ttlMs }) });
  }

  // ---------- people (admins only) ----------

  const forbidden = (res) => send(res, 403, 'Forbidden', { 'Content-Type': 'text/plain; charset=utf-8' });
  const newPassword = () => crypto.randomBytes(15).toString('base64url');
  const chosenApps = (form) => (form.get('all') ? '*' : cleanApps(form.getAll('app'), config.apps.map((app) => app.id)));
  const done = (res, key, who, headers) => redirect(res, `/admin?m=${key}&who=${encodeURIComponent(who)}`, headers);

  /** The typed password, checked, or a new one when the field was left empty. */
  function passwordFrom(form) {
    const typed = String(form.get('password') || '');
    if (typed === '') return { password: newPassword(), generated: true };
    checkPassword(typed);
    return { password: typed, generated: false };
  }

  async function addPerson(req, res, user) {
    if (!sameOrigin(req)) return forbidden(res);
    const form = await readForm(req);
    const draft = {
      username: String(form.get('username') || '').trim(),
      name: String(form.get('name') || '').trim(),
      apps: form.get('all') ? '*' : form.getAll('app'),
      admin: form.get('admin') === '1',
    };
    const username = cleanUsername(draft.username);
    let chosen;
    try {
      chosen = passwordFrom(form);
      await people.add({ username, name: draft.name, password: await auth.hashPassword(chosen.password), apps: chosenApps(form), admin: draft.admin });
    } catch (error) {
      if (!(error instanceof PeopleError)) throw error;
      return send(res, 400, adminPage({ user, people: users(), apps: config.apps, error: error.message, draft }));
    }
    if (chosen.generated) {
      return send(res, 200, adminPage({ user, people: users(), apps: config.apps, message: messageFor('added', username), generated: { username, password: chosen.password } }));
    }
    done(res, 'added', username);
  }

  async function changePerson(req, res, user, person) {
    if (!sameOrigin(req)) return forbidden(res);
    const form = await readForm(req);
    const self = person.username === user.username;
    try {
      switch (form.get('action')) {
        case 'save':
          // Nobody can take away their own admin, so the admin page always has someone who can open it.
          await people.update(person.username, { name: String(form.get('name') ?? person.name), apps: chosenApps(form), admin: self ? undefined : form.get('admin') === '1' });
          return done(res, 'saved', person.username);
        case 'password': {
          const chosen = passwordFrom(form);
          const hash = await auth.hashPassword(chosen.password);
          await people.setPassword(person.username, hash);
          // A new password signs that person out everywhere; when it's you, this browser stays signed in.
          const headers = self ? { 'Set-Cookie': auth.sessionCookie(sessions.issue({ username: user.username, password: hash }), { secure: isSecure(req), maxAgeMs: sessions.ttlMs }) } : {};
          if (chosen.generated) return send(res, 200, personPage({ user, person, apps: config.apps, generated: chosen.password }), headers);
          return done(res, self ? 'yours' : 'password', person.username, headers);
        }
        case 'remove':
          if (self) throw new PeopleError("You can't remove yourself. Another admin can.");
          if (form.get('confirm') !== '1') throw new PeopleError(`Tick "Yes, remove ${person.username}" to confirm.`);
          await people.remove(person.username);
          return done(res, 'removed', person.username);
        default:
          return send(res, 400, 'Bad request', { 'Content-Type': 'text/plain; charset=utf-8' });
      }
    } catch (error) {
      if (!(error instanceof PeopleError)) throw error;
      return send(res, 400, personPage({ user, person, apps: config.apps, error: error.message }));
    }
  }

  function admin(req, res, user, url) {
    const pathname = url.pathname;
    if (!user.admin) return send(res, 403, noAccessPage(user));
    if (pathname === '/admin' && req.method === 'GET') {
      const who = url.searchParams.get('who') || '';
      const message = USERNAME.test(who) ? messageFor(url.searchParams.get('m'), who) : '';
      return send(res, 200, adminPage({ user, people: users(), apps: config.apps, message }));
    }
    if (pathname === '/admin/add' && req.method === 'POST') return addPerson(req, res, user);
    const match = /^\/admin\/people\/([a-z0-9._-]{1,32})$/.exec(pathname);
    const person = match && findUser(match[1], users());
    if (person && req.method === 'GET') return send(res, 200, personPage({ user, person, apps: config.apps }));
    if (person && req.method === 'POST') return changePerson(req, res, user, person);
    return send(res, 404, notFoundPage(user));
  }

  async function handle(req, res) {
    const url = new URL(req.url, 'http://home-soc.local');
    const pathname = url.pathname;
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(name, value);
    res.setHeader('Content-Security-Policy', csp);

    if (pathname.startsWith('/assets/')) return serveStatic(req, res, pathname, url.searchParams.has('v'));
    if (pathname === '/robots.txt') return send(res, 200, 'User-agent: *\nDisallow: /\n', { 'Content-Type': 'text/plain; charset=utf-8' });
    if (pathname === '/healthz') return send(res, 200, 'ok', { 'Content-Type': 'text/plain; charset=utf-8' });

    const { user, expired, stale } = whoIs(req);

    if (pathname === '/signin') {
      if (req.method === 'POST') return signIn(req, res);
      const next = safeNext(url.searchParams.get('next'));
      if (user) return redirect(res, next || '/');
      return send(res, 200, signinPage({ note: url.searchParams.get('m') || '', next, site }));
    }

    if (!user) {
      if (pathname.startsWith('/api/')) return json(res, 401, { error: 'signed-out' });
      return redirect(res, expired ? '/signin?m=expired' : '/signin', expired ? { 'Set-Cookie': auth.clearCookie({ secure: isSecure(req) }) } : {});
    }

    // Keep an active person signed in: renew the cookie once it is past half its life.
    if (stale) res.setHeader('Set-Cookie', auth.sessionCookie(sessions.issue(user), { secure: isSecure(req), maxAgeMs: sessions.ttlMs }));

    if (pathname === '/signout' && req.method === 'POST') {
      if (!sameOrigin(req)) return send(res, 403, 'Forbidden', { 'Content-Type': 'text/plain; charset=utf-8' });
      return redirect(res, '/signin?m=signedout', { 'Set-Cookie': auth.clearCookie({ secure: isSecure(req) }) });
    }

    const groups = groupsFor(user, config);

    if (pathname === '/') {
      if (groups.length === 0) return send(res, 200, noAppsPage(user));
      return send(res, 200, homePage({ user, groups, stateOf: status.get, site }));
    }

    if (pathname === '/admin' || pathname.startsWith('/admin/')) return admin(req, res, user, url);

    if (pathname === '/no-access') return send(res, 403, noAccessPage(user));
    if (pathname.startsWith('/unreachable/')) {
      const app = appsFor(user, config.apps).find((one) => one.id === pathname.slice('/unreachable/'.length));
      if (app) return send(res, 502, unreachablePage(user, app));
    }

    if (pathname === '/api/status') return json(res, 200, statusPayload({ groups, stateOf: status.get }));

    send(res, 404, notFoundPage(user));
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch((error) => {
      console.error(`[home-soc] ${req.method} ${req.url} failed:`, error);
      if (res.headersSent) return res.end();
      const { user } = whoIs(req);
      send(res, 500, errorPage(user, new URL(req.url, 'http://home-soc.local').pathname));
    });
  });

  const renew = (req, user) => auth.sessionCookie(sessions.issue(user), { secure: isSecure(req), maxAgeMs: sessions.ttlMs });
  const gates = config.apps
    .filter((app) => app.gate)
    .map((app) => createGate({ app, config, whoIs, renew, publicUrl: config.site.publicUrl, env }));

  return { server, status, gates };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 8080);
  const { server, status, gates } = createApp();
  status.start();
  // HOST limits which address the site answers on; unset means every address.
  const host = process.env.HOST || undefined;
  for (const gate of gates) {
    gate.server.listen(gate.port, host, () => console.log(`[home-soc] gate for ${gate.app.id} listening on port ${gate.port}, passing to ${gate.app.gate.upstream}`));
  }
  server.listen(port, host, () => {
    console.log(`[home-soc] front door listening on port ${port}`);
    if (getUsers().length === 0) console.warn('[home-soc] Nobody can sign in yet. Run ./setup.sh, or: docker compose run --rm frontdoor node scripts/user.js add <username> --admin');
  });
}

module.exports = { createApp };

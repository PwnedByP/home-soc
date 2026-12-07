'use strict';

// The gate: one small proxy per tool. People open a tool on its own port of the box; the gate
// answers there, and only people signed in to the front door, with that tool on their list, get
// through to the tool inside the Docker network. The session cookie is shared because every tool
// lives on the same host name (only the port differs), and browsers send a cookie to every port.

const http = require('node:http');
const net = require('node:net');

const auth = require('./auth');
const { appsFor } = require('./config');

// Headers that describe one hop, never passed through (RFC 9110 section 7.6.1).
const HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'proxy-authorization', 'proxy-authenticate']);
// Headers only the gate may set: anything a visitor sends under these names is dropped.
const OURS = ['x-homesoc-user', 'x-homesoc-name', 'x-homesoc-gate-key'];

/** The visitor's cookies minus the front door's own, so tools never see the session. */
function withoutSession(cookieHeader) {
  return String(cookieHeader || '')
    .split(';')
    .map((part) => part.trim())
    .filter((part) => part && !part.startsWith(`${auth.SESSION_COOKIE}=`))
    .join('; ');
}

function forwardHeaders(req, user, basicAuth, gateKey) {
  const headers = {};
  const connectionNamed = new Set(
    String(req.headers.connection || '')
      .toLowerCase()
      .split(',')
      .map((name) => name.trim()),
  );
  for (const [name, value] of Object.entries(req.headers)) {
    if (HOP.has(name) || connectionNamed.has(name) || OURS.includes(name)) continue;
    headers[name] = value;
  }
  const cookie = withoutSession(req.headers.cookie);
  if (cookie) headers.cookie = cookie;
  else delete headers.cookie;
  const ip = req.socket.remoteAddress || '';
  headers['x-forwarded-for'] = req.headers['x-forwarded-for'] ? `${req.headers['x-forwarded-for']}, ${ip}` : ip;
  headers['x-forwarded-proto'] = req.headers['x-forwarded-proto'] || 'http';
  if (req.headers.host) headers['x-forwarded-host'] = req.headers['x-forwarded-host'] || req.headers.host;
  if (basicAuth) headers.authorization = basicAuth;
  headers['x-homesoc-user'] = user.username;
  headers['x-homesoc-name'] = encodeURIComponent(user.name);
  if (gateKey) headers['x-homesoc-gate-key'] = gateKey;
  return headers;
}

/** "username:password" from the named variable, as a Basic header; empty (and a log line) when unset. */
function basicAuthFrom(app, env) {
  const name = app.gate.basicAuthEnv;
  if (!name) return '';
  const value = String(env[name] || '').trim();
  if (value.includes(':')) return `Basic ${Buffer.from(value).toString('base64')}`;
  console.error(`[home-soc] gate ${app.id}: ${name} is not set in .env, so ${app.name} will ask for its own sign-in.`);
  return '';
}

/** The key from the named variable. Without it the tool gets no key, so it signs nobody in by X-HomeSOC-User: safe. */
function keyFrom(app, env) {
  const name = app.gate.keyEnv;
  if (!name) return '';
  const value = String(env[name] || '').trim();
  if (!value) console.error(`[home-soc] gate ${app.id}: ${name} is not set in .env, so ${app.name} can't sign people in.`);
  return value;
}

/**
 * @param {object} options
 * @param {object} options.app        the app from apps.json, with app.gate = { listen, upstream, basicAuthEnv, keyEnv }
 * @param {object} options.config     the whole apps config (for appsFor)
 * @param {function} options.whoIs    (req) => { user, expired, stale }, the front door's own check
 * @param {function} options.renew    (req, user) => Set-Cookie value, used when a session is past half its life
 * @param {string} options.publicUrl  where people reach the front door; the gate's own pages live there
 * @param {object} [options.env]      where the secrets named in apps.json are read from
 */
function createGate({ app, config, whoIs, renew, publicUrl, env = process.env }) {
  const upstream = new URL(app.gate.upstream);
  const upstreamPort = Number(upstream.port) || 80;
  const basicAuth = basicAuthFrom(app, env);
  const gateKey = keyFrom(app, env);

  const wantsPage = (req) => req.method === 'GET' && String(req.headers.accept || '').includes('text/html');

  /**
   * A refusal. A browser opening a page is sent to the front door, which explains;
   * anything else (scripts, live connections) gets a short plain answer.
   */
  function refuse(req, reply, status, page, text) {
    if (wantsPage(req)) reply(303, { Location: `${publicUrl}${page}`, 'Cache-Control': 'no-store' }, '');
    else reply(status, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }, text);
  }

  /** Decides who may pass. Returns the person, or null after answering the request itself. */
  function admit(req, reply) {
    const { user, stale } = whoIs(req);
    if (!user) {
      // The tool's own address, not the Host header, so the way back can't be steered elsewhere.
      const here = new URL(req.url, app.url || publicUrl).href;
      refuse(req, reply, 401, `/signin?next=${encodeURIComponent(here)}`, 'Sign in to Home SOC first.');
      return null;
    }
    if (!appsFor(user, config.apps).some((one) => one.id === app.id)) {
      refuse(req, reply, 403, '/no-access', "This tool isn't assigned to your account.");
      return null;
    }
    return { user, renewCookie: stale ? renew(req, user) : '' };
  }

  const server = http.createServer((req, res) => {
    const passed = admit(req, (status, headers, body) => {
      res.writeHead(status, headers);
      res.end(body);
    });
    if (!passed) return;

    const outgoing = http.request(
      { host: upstream.hostname, port: upstreamPort, method: req.method, path: req.url, headers: forwardHeaders(req, passed.user, basicAuth, gateKey) },
      (answer) => {
        const headers = {};
        for (const [name, value] of Object.entries(answer.headers)) if (!HOP.has(name)) headers[name] = value;
        // A page with no caching rule of its own is otherwise kept by the browser for a guessed while,
        // so an update stays hidden until a hard reload. Ask the browser to check each time.
        if (String(answer.headers['content-type'] || '').startsWith('text/html') && !answer.headers['cache-control']) headers['cache-control'] = 'no-cache';
        if (passed.renewCookie) headers['set-cookie'] = [].concat(headers['set-cookie'] || [], passed.renewCookie);
        res.writeHead(answer.statusCode, answer.statusMessage, headers);
        answer.pipe(res);
      },
    );
    outgoing.on('error', (error) => {
      console.error(`[home-soc] gate ${app.id}: ${req.method} ${req.url} failed: ${error.message}`);
      if (res.headersSent) return res.destroy();
      refuse(req, (status, headers, body) => {
        res.writeHead(status, headers);
        res.end(body);
      }, 502, `/unreachable/${app.id}`, `${app.name} isn't answering.`);
    });
    res.on('close', () => {
      if (!res.writableFinished) outgoing.destroy();
    });
    req.pipe(outgoing);
  });

  // Live connections (websockets): checked the same way, then joined end to end.
  server.on('upgrade', (req, socket, head) => {
    socket.on('error', () => socket.destroy());
    const passed = admit(req, (status, headers, body) => {
      const lines = [`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}`, ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`), `Content-Length: ${Buffer.byteLength(body)}`, 'Connection: close'];
      socket.end(`${lines.join('\r\n')}\r\n\r\n${body}`);
    });
    if (!passed) return;

    const headers = forwardHeaders(req, passed.user, basicAuth, gateKey);
    headers.connection = 'Upgrade';
    headers.upgrade = req.headers.upgrade;
    const target = net.connect(upstreamPort, upstream.hostname, () => {
      const lines = [`${req.method} ${req.url} HTTP/1.1`];
      for (const [name, value] of Object.entries(headers)) for (const one of [].concat(value)) lines.push(`${name}: ${one}`);
      target.write(`${lines.join('\r\n')}\r\n\r\n`);
      if (head && head.length) target.write(head);
      target.pipe(socket);
      socket.pipe(target);
    });
    target.on('error', () => socket.destroy());
    socket.on('close', () => target.destroy());
  });

  return { server, app, port: app.gate.listen };
}

module.exports = { createGate, withoutSession };

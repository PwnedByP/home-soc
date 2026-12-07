'use strict';

// Sign-in lives behind this one file. To move to an identity service later,
// replace verifyPassword and the session helpers; nothing else knows how people are checked.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };
const SESSION_COOKIE = 'homesoc_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function scrypt(password, salt, params) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, params.keylen, { N: params.N, r: params.r, p: params.p }, (error, key) => (error ? reject(error) : resolve(key)));
  });
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(String(password), salt, SCRYPT);
  return ['scrypt', SCRYPT.N, SCRYPT.r, SCRYPT.p, salt.toString('base64'), key.toString('base64')].join('$');
}

// Checked when the username is unknown, so a wrong name takes as long as a wrong password.
const DUMMY_HASH = ['scrypt', SCRYPT.N, SCRYPT.r, SCRYPT.p, Buffer.alloc(16).toString('base64'), Buffer.alloc(SCRYPT.keylen).toString('base64')].join('$');

async function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const params = { N: Number(parts[1]), r: Number(parts[2]), p: Number(parts[3]), keylen: 0 };
  const salt = Buffer.from(parts[4], 'base64');
  const expected = Buffer.from(parts[5], 'base64');
  params.keylen = expected.length;
  if (!params.N || !params.r || !params.p || !params.keylen) return false;
  try {
    const actual = await scrypt(String(password), salt, params);
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

/** The secret that signs session cookies: from the environment, or generated once and kept in the data folder. */
function loadSecret(dataDir) {
  if (process.env.HOMESOC_SESSION_SECRET) return process.env.HOMESOC_SESSION_SECRET;
  const file = path.join(dataDir, 'session-secret');
  try {
    const existing = fs.readFileSync(file, 'utf8').trim();
    if (existing.length >= 32) return existing;
  } catch {
    // not created yet
  }
  const secret = crypto.randomBytes(48).toString('base64url');
  fs.mkdirSync(dataDir, { recursive: true });
  fs.writeFileSync(file, secret + '\n', { mode: 0o600 });
  return secret;
}

function fingerprint(passwordHash) {
  return crypto.createHash('sha256').update(String(passwordHash)).digest('base64url').slice(0, 12);
}

/**
 * Signed, stateless sessions. The cookie carries the username, an expiry and a
 * fingerprint of the password hash, so changing a password signs that person out everywhere.
 */
function createSessions({ secret, ttlMs = SESSION_TTL_MS, now = Date.now }) {
  const sign = (payload) => crypto.createHmac('sha256', secret).update(payload).digest('base64url');

  function issue(user) {
    const payload = Buffer.from(JSON.stringify({ u: user.username, v: fingerprint(user.password), exp: now() + ttlMs })).toString('base64url');
    return `${payload}.${sign(payload)}`;
  }

  /** Returns { username, fingerprint, expired, stale } or null when the cookie is missing or forged. */
  function read(value) {
    if (typeof value !== 'string' || !value.includes('.')) return null;
    const [payload, signature] = value.split('.');
    const expected = sign(payload);
    const given = Buffer.from(String(signature));
    const wanted = Buffer.from(expected);
    if (given.length !== wanted.length || !crypto.timingSafeEqual(given, wanted)) return null;
    let data;
    try {
      data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    } catch {
      return null;
    }
    if (!data || typeof data.u !== 'string' || typeof data.exp !== 'number') return null;
    const left = data.exp - now();
    return { username: data.u, fingerprint: data.v, expired: left <= 0, stale: left < ttlMs / 2 };
  }

  return { issue, read, ttlMs };
}

function parseCookies(header) {
  const cookies = {};
  for (const part of String(header || '').split(';')) {
    const index = part.indexOf('=');
    if (index > 0) cookies[part.slice(0, index).trim()] = part.slice(index + 1).trim();
  }
  return cookies;
}

function sessionCookie(value, { secure, maxAgeMs }) {
  const parts = [`${SESSION_COOKIE}=${value}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${Math.floor(maxAgeMs / 1000)}`];
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

function clearCookie({ secure }) {
  return sessionCookie('', { secure, maxAgeMs: 0 });
}

/** Counts failed sign-ins per key. After `max` failures inside the window, the key is held until the window ends. */
function createLimiter({ max = 5, windowMs = 5 * 60 * 1000, now = Date.now } = {}) {
  const failures = new Map();
  const current = (key) => {
    const entry = failures.get(key);
    if (!entry) return null;
    if (now() - entry.first > windowMs) {
      failures.delete(key);
      return null;
    }
    return entry;
  };
  return {
    blocked: (key) => (current(key)?.count || 0) >= max,
    fail(key) {
      const entry = current(key);
      if (entry) entry.count += 1;
      else failures.set(key, { count: 1, first: now() });
    },
    clear: (key) => failures.delete(key),
  };
}

module.exports = { SESSION_COOKIE, SESSION_TTL_MS, DUMMY_HASH, hashPassword, verifyPassword, loadSecret, fingerprint, createSessions, parseCookies, sessionCookie, clearCookie, createLimiter };

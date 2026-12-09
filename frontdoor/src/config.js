'use strict';

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const CONFIG_DIR = process.env.HOMESOC_CONFIG_DIR || path.join(ROOT, 'config');
const DATA_DIR = process.env.HOMESOC_DATA_DIR || path.join(ROOT, 'data');
// People live with the data (a Docker volume), so the app list can ship inside the image.
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const APPS_FILE = path.join(CONFIG_DIR, 'apps.json');

const ENV_NAME = /^[A-Z][A-Z0-9_]{0,63}$/;

/** Only http and https addresses are ever turned into links or status checks. */
function webAddress(value) {
  if (typeof value !== 'string' || value.trim() === '') return '';
  try {
    const url = new URL(value.trim());
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.href : '';
  } catch {
    return '';
  }
}

/**
 * A tool reached through the front door: { listen: port the gate answers on, upstream: where the tool really answers }.
 * basicAuthEnv names an environment variable holding "username:password" for a tool with its own password prompt;
 * keyEnv names one holding a key sent as X-HomeSOC-Gate-Key, so a tool that trusts X-HomeSOC-User can tell the gate apart.
 * publicPortEnv names one holding the port people open, when Docker publishes the gate on another port than it listens on.
 */
function gateFor(app, env) {
  if (!app.gate) return null;
  const listen = Number(app.gate.listen);
  if (!Number.isInteger(listen) || listen < 1024 || listen > 65535) throw new Error(`apps.json: app "${app.id}" has a gate port that is not a number from 1024 to 65535.`);
  const upstream = webAddress(app.gate.upstream);
  if (!upstream || !upstream.startsWith('http:')) throw new Error(`apps.json: app "${app.id}" needs a gate upstream like "http://adguard:80".`);
  const basicAuthEnv = app.gate.basicAuthEnv ? String(app.gate.basicAuthEnv) : '';
  if (basicAuthEnv && !ENV_NAME.test(basicAuthEnv)) throw new Error(`apps.json: app "${app.id}" gate basicAuthEnv must be a variable name like "ADGUARD_GATE_AUTH".`);
  const keyEnv = app.gate.keyEnv ? String(app.gate.keyEnv) : '';
  if (keyEnv && !ENV_NAME.test(keyEnv)) throw new Error(`apps.json: app "${app.id}" gate keyEnv must be a variable name like "SOC_GATE_KEY".`);
  const publicPortEnv = app.gate.publicPortEnv ? String(app.gate.publicPortEnv) : '';
  if (publicPortEnv && !ENV_NAME.test(publicPortEnv)) throw new Error(`apps.json: app "${app.id}" gate publicPortEnv must be a variable name like "HOMESOC_SOC_PORT".`);
  let publicPort = listen;
  const chosen = publicPortEnv ? String(env[publicPortEnv] || '').trim() : '';
  if (chosen) {
    publicPort = Number(chosen);
    if (!Number.isInteger(publicPort) || publicPort < 1 || publicPort > 65535) throw new Error(`${publicPortEnv} in .env must be a port number, not "${chosen}".`);
  }
  return { listen, publicPort, upstream, basicAuthEnv, keyEnv };
}

/** The address people open for a gated tool: the front door's own address, on the gate's port. */
function gateUrl(publicUrl, listen) {
  const url = new URL(publicUrl);
  url.port = String(listen);
  url.pathname = '/';
  return url.href;
}

function normaliseApps(raw, env = process.env) {
  const site = raw.site || {};
  // HOMESOC_PUBLIC_URL (from .env, written by setup.sh) wins over the file, so the image's app list fits any box.
  const publicUrl = (webAddress(env.HOMESOC_PUBLIC_URL) || webAddress(site.publicUrl) || 'http://localhost:8080/').replace(/\/$/, '');
  const groups = Array.isArray(raw.groups) ? raw.groups : [];
  const groupIds = new Set(groups.map((group) => group.id));
  const seen = new Set();
  const apps = (Array.isArray(raw.apps) ? raw.apps : []).map((app) => {
    if (!app.id || !/^[a-z0-9-]+$/.test(app.id)) throw new Error(`apps.json: "${app.id}" is not a valid app id (use a-z, 0-9 and -).`);
    if (seen.has(app.id)) throw new Error(`apps.json: the app id "${app.id}" is used twice.`);
    if (!groupIds.has(app.group)) throw new Error(`apps.json: app "${app.id}" names the group "${app.group}", which is not in "groups".`);
    seen.add(app.id);
    const gate = gateFor(app, env);
    const url = webAddress(app.url) || (gate ? gateUrl(publicUrl, gate.publicPort) : '');
    return {
      id: app.id,
      name: String(app.name || app.id),
      group: app.group,
      description: String(app.description || ''),
      url,
      // A gated tool is checked directly, inside the Docker network, not through its own gate.
      statusUrl: webAddress(app.statusUrl) || (gate ? gate.upstream : url),
      gate,
    };
  });
  const result = {
    site: {
      name: String(site.name || 'Home SOC'),
      // Where people reach the front door. Tools send signed-out visitors to its sign-in page.
      publicUrl,
      statusIntervalSeconds: Math.max(5, Number(site.statusIntervalSeconds) || 30),
      statusTimeoutMs: Math.max(500, Number(site.statusTimeoutMs) || 5000),
    },
    groups: groups.map((group) => ({ id: group.id, name: String(group.name || group.id) })),
    apps,
  };
  const ports = new Set();
  for (const app of result.apps) {
    if (!app.gate) continue;
    if (ports.has(app.gate.listen)) throw new Error(`apps.json: the gate port ${app.gate.listen} is used twice.`);
    ports.add(app.gate.listen);
  }
  return result;
}

function loadApps(file = APPS_FILE, env = process.env) {
  return normaliseApps(JSON.parse(fs.readFileSync(file, 'utf8')), env);
}

function normaliseUsers(raw) {
  const list = (Array.isArray(raw.users) ? raw.users : []).filter((user) => user && typeof user.username === 'string' && typeof user.password === 'string');
  // Admins can add and remove people. Until anyone is marked "admin": true, whoever has every app is one
  // (the same rule as src/people.js).
  const anyMarked = list.some((user) => user.admin === true);
  return list.map((user) => ({
    username: user.username.trim().toLowerCase(),
    name: String(user.name || user.username),
    apps: user.apps === '*' ? '*' : Array.isArray(user.apps) ? user.apps.map(String) : [],
    admin: anyMarked ? user.admin === true : user.apps === '*',
    password: user.password,
  }));
}

let usersCache = { stamp: '', users: [] };

/** People are re-read when users.json changes, so adding someone needs no restart. */
function getUsers(file = USERS_FILE) {
  let stat;
  try {
    stat = fs.statSync(file);
  } catch {
    usersCache = { stamp: '', users: [] };
    return usersCache.users;
  }
  // The admin page saves by renaming a new file into place, so the inode changes on every save.
  const stamp = `${stat.ino}:${stat.size}:${stat.mtimeMs}`;
  if (stamp !== usersCache.stamp) {
    usersCache = { stamp, users: normaliseUsers(JSON.parse(fs.readFileSync(file, 'utf8'))) };
  }
  return usersCache.users;
}

function findUser(username, users = getUsers()) {
  const wanted = String(username || '').trim().toLowerCase();
  return users.find((user) => user.username === wanted) || null;
}

/** The apps one person may see, in config order. */
function appsFor(user, apps) {
  if (!user) return [];
  if (user.apps === '*') return apps;
  const allowed = new Set(user.apps);
  return apps.filter((app) => allowed.has(app.id));
}

/** Groups with at least one app this person may see. */
function groupsFor(user, config) {
  const mine = appsFor(user, config.apps);
  return config.groups
    .map((group) => ({ ...group, apps: mine.filter((app) => app.group === group.id) }))
    .filter((group) => group.apps.length > 0);
}

module.exports = { ROOT, CONFIG_DIR, DATA_DIR, USERS_FILE, APPS_FILE, webAddress, gateUrl, normaliseApps, normaliseUsers, loadApps, getUsers, findUser, appsFor, groupsFor };

'use strict';

// Changes to config/users.json, shared by the admin page and scripts/user.js.
// Every write goes to a temporary file first and is then renamed over the real one,
// so a crash never leaves a half-written users.json. Writes run one at a time.

const fs = require('node:fs');
const path = require('node:path');
const { USERS_FILE } = require('./config');

const USERNAME = /^[a-z0-9._-]{1,32}$/;
// No length rule: any password works. (The admin page makes one when the field is left empty.)
const MIN_PASSWORD = 1;

class PeopleError extends Error {}

function cleanUsername(value) {
  return String(value || '').trim().toLowerCase();
}

function checkUsername(username) {
  if (!USERNAME.test(username)) throw new PeopleError('Use 1 to 32 characters: a-z, 0-9, dot, dash or underscore.');
}

function checkPassword(password) {
  if (String(password || '').length < MIN_PASSWORD) throw new PeopleError('Type a password.');
}

/** "*" for every app, or only the ids that exist in apps.json. */
function cleanApps(apps, knownIds) {
  if (apps === '*') return '*';
  const known = new Set(knownIds);
  const ids = [...new Set((Array.isArray(apps) ? apps : []).map(String))];
  const unknown = ids.filter((id) => !known.has(id));
  if (unknown.length) throw new PeopleError(`Not in config/apps.json: ${unknown.join(', ')}.`);
  return ids;
}

/**
 * Who counts as an admin. Someone marked "admin": true is one. Until anyone is marked,
 * people with every app ("apps": "*") are, so an older users.json never locks its owner out.
 */
function isAdmin(user, all) {
  if (!user) return false;
  const anyMarked = all.some((one) => one.admin === true);
  return anyMarked ? user.admin === true : user.apps === '*';
}

function createPeople({ file = USERS_FILE } = {}) {
  let queue = Promise.resolve();

  function read() {
    try {
      const data = JSON.parse(fs.readFileSync(file, 'utf8'));
      return Array.isArray(data.users) ? data.users : [];
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }
  }

  function write(users) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const temp = `${file}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(temp, JSON.stringify({ users }, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(temp, file);
  }

  /** Run one change: read, let `fn` edit the list, write. Changes never overlap. */
  function change(fn) {
    const run = queue.then(() => {
      const users = read();
      const result = fn(users);
      write(users);
      return result;
    });
    queue = run.catch(() => {});
    return run;
  }

  const find = (users, username) => {
    const user = users.find((one) => cleanUsername(one.username) === cleanUsername(username));
    if (!user) throw new PeopleError(`Nobody is called "${username}".`);
    return user;
  };

  /** The first time anyone is marked admin, whoever was admin by having every app is marked too. */
  function markImplicitAdmins(users) {
    if (users.some((one) => one.admin === true)) return;
    for (const one of users) if (isAdmin(one, users)) one.admin = true;
  }

  /** Keeps at least one admin, so nobody can lock the admin page. */
  function keepAnAdmin(users) {
    if (users.length && !users.some((one) => isAdmin(one, users))) throw new PeopleError('Home SOC needs at least one admin.');
  }

  return {
    list: () => read(),

    add({ username, name, password, apps, admin }) {
      const clean = cleanUsername(username);
      checkUsername(clean);
      return change((users) => {
        if (users.some((one) => cleanUsername(one.username) === clean)) throw new PeopleError(`"${clean}" already exists.`);
        markImplicitAdmins(users);
        users.push({ username: clean, name: String(name || '').trim() || clean, apps, ...(admin ? { admin: true } : {}), password });
      });
    },

    update(username, { name, apps, admin }) {
      return change((users) => {
        const user = find(users, username);
        markImplicitAdmins(users);
        if (name !== undefined) user.name = String(name).trim() || user.username;
        if (apps !== undefined) user.apps = apps;
        if (admin !== undefined) {
          if (admin) user.admin = true;
          else delete user.admin;
        }
        keepAnAdmin(users);
      });
    },

    setPassword(username, password) {
      return change((users) => {
        find(users, username).password = password;
      });
    },

    remove(username) {
      return change((users) => {
        const user = find(users, username);
        users.splice(users.indexOf(user), 1);
        keepAnAdmin(users);
      });
    },
  };
}

module.exports = { PeopleError, MIN_PASSWORD, USERNAME, cleanUsername, checkUsername, checkPassword, cleanApps, isAdmin, createPeople };

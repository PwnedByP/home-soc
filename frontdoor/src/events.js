'use strict';

// Security events for the SOC assistant: one JSON line per event in a file on a volume they share.
// Only what the SOC needs (when, what, which username was typed, from where): never a password or a cookie.

const fs = require('node:fs');
const path = require('node:path');

const MAX_BYTES = 5 * 1024 * 1024;

function createEventLog(file) {
  let warned = false;
  function append(event) {
    if (!file) return;
    const line = JSON.stringify({ time: new Date().toISOString(), ...event }) + '\n';
    try {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      try {
        if (fs.statSync(file).size + line.length > MAX_BYTES) fs.renameSync(file, `${file}.1`);
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
      // Readable by the SOC assistant, which runs as another user; it holds no secrets.
      fs.appendFileSync(file, line, { mode: 0o644 });
    } catch (error) {
      if (!warned) console.error(`[home-soc] can't write security events to ${file} (${error.code || error.message}); the SOC assistant won't see sign-in failures.`);
      warned = true;
    }
  }
  return { append, file };
}

module.exports = { createEventLog, MAX_BYTES };

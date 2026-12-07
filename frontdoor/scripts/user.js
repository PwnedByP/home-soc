'use strict';

// Manage the people who can sign in. Passwords are typed at a hidden prompt (or generated),
// and only their scrypt hash is stored, in the data volume's users.json.
//
// In the bundle, run it inside the container:
//   docker compose run --rm frontdoor node scripts/user.js add <username> [--name "Name"] [--apps all|id,id] [--admin] [--generate]
//   docker compose run --rm frontdoor node scripts/user.js passwd <username> [--generate]
//   docker compose run --rm frontdoor node scripts/user.js apps <username> all|id,id
//   docker compose run --rm frontdoor node scripts/user.js remove <username>
//   docker compose run --rm frontdoor node scripts/user.js list

const crypto = require('node:crypto');
const readline = require('node:readline');
const { loadApps } = require('../src/config');
const { hashPassword } = require('../src/auth');
const { createPeople, cleanUsername, checkUsername, cleanApps } = require('../src/people');

function parseArgs(argv) {
  const flags = {};
  const positional = [];
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--name' || arg === '--apps') flags[arg.slice(2)] = argv[(index += 1)];
    else if (arg.startsWith('--')) flags[arg.slice(2)] = true;
    else positional.push(arg);
  }
  return { flags, positional };
}

function parseApps(value) {
  if (!value || value === 'all' || value === '*') return '*';
  const known = loadApps().apps.map((app) => app.id);
  return cleanApps(value.split(',').map((id) => id.trim()).filter(Boolean), known);
}

/** Ask for a password without echoing it. */
function askHidden(question) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) return reject(new Error('No terminal to type a password into. Run this in a terminal, or pass --generate.'));
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    rl._writeToOutput = (text) => {
      if (text.includes(question)) rl.output.write(question);
    };
    rl.question(question, (answer) => {
      rl.output.write('\n');
      rl.close();
      resolve(answer);
    });
  });
}

async function choosePassword(flags) {
  if (flags.generate) {
    const password = crypto.randomBytes(15).toString('base64url');
    console.log(`Password (shown only this once, keep it somewhere safe): ${password}`);
    return password;
  }
  const first = await askHidden('New password: ');
  if (first.length === 0) throw new Error('Type a password, or use --generate.');
  const second = await askHidden('Type it again: ');
  if (first !== second) throw new Error('The two passwords are not the same.');
  return first;
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  const { flags, positional } = parseArgs(rest);
  const people = createPeople();
  const users = people.list();

  if (command === 'list') {
    if (users.length === 0) return console.log('No people yet.');
    for (const user of users) console.log(`${user.username}\t${user.name}\t${user.apps === '*' ? 'all tools' : (user.apps || []).join(',') || 'no tools'}${user.admin ? '\tadmin' : ''}`);
    return;
  }

  const username = cleanUsername(positional[0]);
  checkUsername(username);

  if (command === 'add') {
    const apps = parseApps(flags.apps);
    // The very first person is always an admin, or nobody could open the People page.
    const admin = Boolean(flags.admin) || users.length === 0;
    const password = await hashPassword(await choosePassword(flags));
    await people.add({ username, name: flags.name || username, password, apps, admin });
    return console.log(`Added ${username}${admin ? ' (admin)' : ''}.`);
  }
  if (command === 'passwd') {
    const password = await hashPassword(await choosePassword(flags));
    await people.setPassword(username, password);
    return console.log(`Password changed for ${username}. They are signed out everywhere.`);
  }
  if (command === 'apps') {
    await people.update(username, { apps: parseApps(positional[1]) });
    return console.log(`Tools updated for ${username}.`);
  }
  if (command === 'remove') {
    await people.remove(username);
    return console.log(`Removed ${username}.`);
  }
  throw new Error('Commands: add, passwd, apps, remove, list.');
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});

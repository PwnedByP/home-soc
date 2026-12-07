'use strict';

// The admin pages: everyone who can sign in, adding someone, and changing or removing one person.

const { esc, layout, topbar } = require('../html');

const MESSAGES = {
  added: (who) => `Added ${who}.`,
  saved: (who) => `Saved ${who}.`,
  password: (who) => `New password set for ${who}. They are signed out everywhere until they use it.`,
  removed: (who) => `Removed ${who}. They are signed out everywhere.`,
  yours: () => 'Your password is changed. Your other devices are signed out.',
};

function messageFor(key, who) {
  const make = MESSAGES[key];
  return make && who ? make(who) : '';
}

function appNames(person, apps) {
  if (person.apps === '*') return 'Every tool';
  const names = apps.filter((app) => person.apps.includes(app.id)).map((app) => app.name);
  return names.length ? names.join(', ') : 'No tools';
}

/** The app checkboxes. `chosen` is "*" or a list of ids. */
function appChoices(apps, chosen, idPrefix) {
  const all = chosen === '*';
  const picked = new Set(all ? [] : chosen);
  return `<fieldset class="checks">
  <legend>Tools</legend>
  <label class="check check--all"><input type="checkbox" name="all" value="1"${all ? ' checked' : ''}> Every tool, including ones added later</label>
  <div class="checks__list">
    ${apps
      .map(
        (app) => `<label class="check" for="${idPrefix}-${esc(app.id)}"><input type="checkbox" id="${idPrefix}-${esc(app.id)}" name="app" value="${esc(app.id)}"${all || picked.has(app.id) ? ' checked' : ''}> <span>${esc(app.name)}${app.gate ? '' : ' <span class="check__note">(outside the gate: this only shows its card)</span>'}</span></label>`,
      )
      .join('\n    ')}
  </div>
</fieldset>`;
}

function tags(person, user) {
  const list = [person.admin ? 'admin' : '', person.username === user.username ? 'you' : ''].filter(Boolean);
  return list.map((tag) => `<span class="tag">${tag}</span>`).join('');
}

/**
 * Everyone who can sign in, and a form to add someone.
 * `draft` keeps what was typed when adding failed; `generated` is a new password, shown once.
 */
function adminPage({ user, people, apps, message = '', error = '', draft = null, generated = null }) {
  const form = draft || { username: '', name: '', apps: [], admin: false };
  const body = `${topbar(user)}
<main class="admin container" id="main">
  <h1>People</h1>
  <p class="admin__lead">Everyone here signs in once at Home SOC and can open the tools ticked for them.</p>
  ${message ? `<p class="notice" role="status">${esc(message)}</p>` : ''}
  ${
    generated
      ? `<div class="notice notice--key" role="status">
    <p>The password for <strong>${esc(generated.username)}</strong> is shown only this once. Send it to them yourself.</p>
    <p class="secret"><code>${esc(generated.password)}</code></p>
  </div>`
      : ''
  }
  <div class="admin__cols">
    <section class="admin__people" aria-labelledby="people-title">
      <h2 id="people-title">${people.length === 1 ? '1 person' : `${people.length} people`}</h2>
      <ul class="people">
        ${people
          .map(
            (person) => `<li class="person">
          <div class="person__who">
            <span class="person__name">${esc(person.name)}</span>
            <span class="person__user"><code>${esc(person.username)}</code>${tags(person, user)}</span>
          </div>
          <p class="person__apps">${esc(appNames(person, apps))}</p>
          <a class="btn btn--quiet btn--sm" href="/admin/people/${encodeURIComponent(person.username)}" aria-label="Change ${esc(person.name)}">Change</a>
        </li>`,
          )
          .join('\n        ')}
      </ul>
    </section>

    <section class="admin__add" aria-labelledby="add-title">
      <h2 id="add-title">Add someone</h2>
      <form class="form" method="post" action="/admin/add" novalidate>
        ${error ? `<p class="form__error" role="alert">${esc(error)}</p>` : ''}
        <div class="field">
          <label for="add-username">Username</label>
          <input id="add-username" name="username" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" required maxlength="32" value="${esc(form.username)}">
          <p class="field__hint">What they type to sign in: a-z, 0-9, dot, dash or underscore.</p>
        </div>
        <div class="field">
          <label for="add-name">Name</label>
          <input id="add-name" name="name" type="text" autocomplete="off" maxlength="60" value="${esc(form.name)}">
        </div>
        <div class="field">
          <label for="add-password">Password</label>
          <input id="add-password" name="password" type="password" autocomplete="new-password">
          <p class="field__hint">Leave it empty and Home SOC makes one.</p>
        </div>
        ${appChoices(apps, form.apps, 'add')}
        <label class="check"><input type="checkbox" name="admin" value="1"${form.admin ? ' checked' : ''}> <span>Admin: can add and remove people</span></label>
        <button class="btn" type="submit">Add</button>
      </form>
    </section>
  </div>
</main>`;
  return layout({ title: 'People · Home SOC', body, bodyClass: 'page-admin' });
}

/** One person: name, apps and admin; a new password; removing them. */
function personPage({ user, person, apps, error = '', generated = null }) {
  const self = person.username === user.username;
  const action = `/admin/people/${encodeURIComponent(person.username)}`;
  const body = `${topbar(user)}
<main class="admin admin--one container" id="main">
  <p class="admin__back"><a href="/admin">All people</a></p>
  <h1>${esc(person.name)}</h1>
  <p class="admin__lead">Signs in as <code>${esc(person.username)}</code>.${self ? ' This is you.' : ''}</p>
  ${error ? `<p class="form__error" role="alert">${esc(error)}</p>` : ''}
  ${
    generated
      ? `<div class="notice notice--key" role="status">
    <p>The new password is shown only this once. Send it to ${esc(person.name)} yourself.</p>
    <p class="secret"><code>${esc(generated)}</code></p>
  </div>`
      : ''
  }

  <section class="admin__block" aria-labelledby="details-title">
    <h2 id="details-title">Name and tools</h2>
    <form class="form" method="post" action="${action}">
      <input type="hidden" name="action" value="save">
      <div class="field">
        <label for="edit-name">Name</label>
        <input id="edit-name" name="name" type="text" autocomplete="off" maxlength="60" value="${esc(person.name)}">
      </div>
      ${appChoices(apps, person.apps, 'edit')}
      ${
        self
          ? '<p class="field__hint">You stay an admin. Another admin can change that.</p>'
          : `<label class="check"><input type="checkbox" name="admin" value="1"${person.admin ? ' checked' : ''}> <span>Admin: can add and remove people</span></label>`
      }
      <button class="btn" type="submit">Save</button>
    </form>
  </section>

  <section class="admin__block" aria-labelledby="password-title">
    <h2 id="password-title">New password</h2>
    <p class="admin__note">${self ? 'You stay signed in here. Your other devices sign out.' : 'Signs them out everywhere until they use the new one.'}</p>
    <form class="form" method="post" action="${action}" novalidate>
      <input type="hidden" name="action" value="password">
      <div class="field">
        <label for="new-password">New password</label>
        <input id="new-password" name="password" type="password" autocomplete="new-password">
        <p class="field__hint">Leave it empty and Home SOC makes one.</p>
      </div>
      <button class="btn btn--line" type="submit">Set password</button>
    </form>
  </section>

  ${
    self
      ? ''
      : `<section class="admin__block admin__block--danger" aria-labelledby="remove-title">
    <h2 id="remove-title">Remove ${esc(person.name)}</h2>
    <p class="admin__note">They can no longer sign in, and lose every tool straight away.</p>
    <form class="form" method="post" action="${action}">
      <input type="hidden" name="action" value="remove">
      <label class="check"><input type="checkbox" name="confirm" value="1" required> <span>Yes, remove ${esc(person.username)}</span></label>
      <button class="btn btn--danger" type="submit">Remove</button>
    </form>
  </section>`
  }
</main>`;
  return layout({ title: `${person.name} · People · Home SOC`, body, bodyClass: 'page-admin' });
}

module.exports = { adminPage, personPage, messageFor };

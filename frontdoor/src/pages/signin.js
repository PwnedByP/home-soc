'use strict';

const { esc, layout } = require('../html');

const NOTES = {
  signedout: "You've signed out.",
  expired: 'You were signed out after a while away. Sign in again.',
};

const ERRORS = {
  wrong: "That username or password isn't right.",
  throttled: 'Too many attempts. Wait a few minutes and try again.',
};

/**
 * @param {object} state
 * @param {string} [state.note]      key of NOTES, shown above the form
 * @param {string} [state.error]     key of ERRORS, shown above the form
 * @param {string} [state.username]  what the person typed, kept after a failed try
 * @param {{username?: boolean, password?: boolean}} [state.missing]
 * @param {string} [state.next]      a checked address on this site to return to after signing in
 */
function signinPage({ note = '', error = '', username = '', missing = {}, next = '', site = 'Home SOC' } = {}) {
  const noteText = NOTES[note] || '';
  const errorText = ERRORS[error] || '';
  const body = `<main class="gate" id="main">
  <h1 class="gate__name wordmark">${esc(site)}</h1>
  <p class="gate__line">Private. Sign in to continue.</p>
  ${noteText ? `<p class="notice" role="status">${esc(noteText)}</p>` : ''}
  <form class="form" method="post" action="/signin" novalidate>
    ${next ? `<input type="hidden" name="next" value="${esc(next)}">` : ''}
    ${errorText ? `<p class="form__error" role="alert">${esc(errorText)}</p>` : ''}
    <div class="field">
      <label for="username">Username</label>
      <input id="username" name="username" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" required value="${esc(username)}"${missing.username ? ' aria-invalid="true" aria-describedby="username-error"' : ''}>
      ${missing.username ? '<p class="field__error" id="username-error">Enter your username.</p>' : ''}
    </div>
    <div class="field">
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required${missing.password ? ' aria-invalid="true" aria-describedby="password-error"' : ''}>
      ${missing.password ? '<p class="field__error" id="password-error">Enter your password.</p>' : ''}
    </div>
    <button class="btn btn--wide" type="submit">Sign in</button>
  </form>
  <p class="gate__help">No account, or forgotten your password? Ask whoever runs this box.</p>
</main>`;
  return layout({ title: `Sign in · ${site}`, body, bodyClass: 'page-gate' });
}

module.exports = { signinPage };

'use strict';

const { esc, layout, topbar } = require('../html');

function systemPage({ user, title, heading, text, action }) {
  const body = `${user ? topbar(user) : ''}
<main class="sys" id="main">
  <h1>${esc(heading)}</h1>
  <p>${esc(text)}</p>
  ${action}
</main>`;
  return layout({ title, body, bodyClass: 'page-sys' });
}

const backHome = '<a class="btn btn--line" href="/">Back to Home SOC</a>';

const notFoundPage = (user) =>
  systemPage({ user, title: 'Page not found · Home SOC', heading: "That page doesn't exist.", text: 'The link may be old or mistyped.', action: backHome });

const noAccessPage = (user) =>
  systemPage({
    user,
    title: 'No access · Home SOC',
    heading: "You don't have access to this.",
    text: "It isn't assigned to your account. Ask whoever runs this box if you need it.",
    action: backHome,
  });

const noAppsPage = (user) =>
  systemPage({
    user,
    title: 'Home SOC',
    heading: 'No tools yet.',
    text: 'Nothing has been assigned to your account. Ask whoever runs this box.',
    action: '<form method="post" action="/signout"><button class="btn btn--line" type="submit">Sign out</button></form>',
  });

const unreachablePage = (user, app) =>
  systemPage({
    user,
    title: `${app.name} isn't answering · Home SOC`,
    heading: `${app.name} isn't answering.`,
    text: 'It may be restarting or stopped. If you just installed Home SOC, this tool may not be set up yet. Try again in a minute.',
    action: `<a class="btn btn--line" href="${esc(app.url || '/')}">Try again</a> <a class="btn btn--quiet" href="/">Back to Home SOC</a>`,
  });

const errorPage = (user, path) =>
  systemPage({
    user,
    title: 'Something went wrong · Home SOC',
    heading: 'Something went wrong.',
    text: 'The problem is on this box, not with you. Try again in a moment.',
    action: `<a class="btn btn--line" href="${esc(path || '/')}">Try again</a>`,
  });

module.exports = { notFoundPage, noAccessPage, noAppsPage, unreachablePage, errorPage };

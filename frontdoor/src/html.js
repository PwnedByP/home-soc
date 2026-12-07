'use strict';

const ASSET_VERSION = Date.now().toString(36);

function esc(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

const asset = (file) => `/assets/${file}?v=${ASSET_VERSION}`;

function initials(name) {
  const letters = String(name || '')
    .trim()
    .split(/\s+/)
    .map((word) => word[0] || '')
    .join('');
  return (letters.slice(0, 2) || '?').toUpperCase();
}

function avatar(user) {
  return `<span class="avatar" aria-hidden="true">${esc(initials(user.name))}</span>`;
}

function topbar(user) {
  return `<header class="bar">
  <div class="container bar__in">
    <a class="wordmark" href="/">Home SOC</a>
    <div class="account">
      ${user.admin ? '<a class="btn btn--quiet btn--sm" href="/admin">People</a>' : ''}
      ${avatar(user)}
      <span class="account__who">Signed in as ${esc(user.username)}</span>
      <form method="post" action="/signout"><button class="btn btn--quiet btn--sm" type="submit">Sign out</button></form>
    </div>
  </div>
</header>`;
}

/** The page shell. Every page is noindex: the site is private. */
function layout({ title, body, bodyClass = '' }) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="dark">
<title>${esc(title)}</title>
<link rel="stylesheet" href="${asset('css/site.css')}">
<script src="${asset('js/boot.js')}"></script>
</head>
<body${bodyClass ? ` class="${esc(bodyClass)}"` : ''}>
<a class="skip" href="#main">Skip to content</a>
${body}
<script src="${asset('js/frontdoor.js')}" defer></script>
</body>
</html>
`;
}

module.exports = { esc, asset, initials, avatar, topbar, layout };

(function () {
  'use strict';

  /* Live status on the front door: the sentence under the greeting and each card. */

  var line = document.getElementById('status-line');
  if (!line) return;

  var refresh = function () {
    fetch('/api/status', { headers: { accept: 'application/json' }, cache: 'no-store' })
      .then(function (response) {
        if (response.status === 401) {
          // Come back here after signing in again.
          window.location.assign('/signin?m=expired&next=' + encodeURIComponent(window.location.href));
          return null;
        }
        return response.ok ? response.json() : null;
      })
      .then(function (data) {
        if (!data) return;
        if (line.textContent !== data.line) line.textContent = data.line;
        document.querySelectorAll('[data-app]').forEach(function (card) {
          var app = data.apps[card.dataset.app];
          if (!app) return;
          card.dataset.state = app.state;
          card.querySelector('[data-state-label]').textContent = app.label;
          var note = card.querySelector('[data-note]');
          note.textContent = app.note;
          note.hidden = app.note === '';
        });
      })
      .catch(function () {
        /* The box itself is unreachable; keep the last known state on screen. */
      });
  };
  // Soon after load, to replace "Checking", then on the same rhythm as the server's own checks.
  setTimeout(refresh, 4000);
  setInterval(function () {
    if (!document.hidden) refresh();
  }, 30000);
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) refresh();
  });
})();

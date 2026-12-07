'use strict';

const { esc, layout, topbar } = require('../html');
const { summaryLine } = require('../status');

const STATE_LABELS = { up: 'Up', down: 'Down', checking: 'Checking', unknown: 'Unknown' };

/** What the main button on a card does, or null when the tool has nowhere to go yet. */
function actionFor(app) {
  if (app.url) return { href: app.url, label: 'Open', spoken: `Open ${app.name}` };
  return null;
}

/** The extra line on a card, for this state. Empty when there is nothing to add. */
function noteFor(app, state) {
  if (!actionFor(app)) return 'Address not set yet.';
  if (state === 'down') return 'Not responding. It may still be starting, or not be set up yet.';
  if (state === 'unknown') return "Couldn't check this tool's status.";
  return '';
}

function card(app, state) {
  const action = actionFor(app);
  const note = noteFor(app, state);
  return `<li class="card" data-app="${esc(app.id)}" data-state="${esc(state)}">
        <div class="card__head">
          <h3>${esc(app.name)}</h3>
          <p class="state"><span class="state__mark" aria-hidden="true"></span><span class="state__label" data-state-label>${STATE_LABELS[state]}</span></p>
        </div>
        <p class="card__desc">${esc(app.description)}</p>
        <p class="card__note" data-note${note ? '' : ' hidden'}>${esc(note)}</p>
        <div class="card__actions">
          ${action ? `<a class="btn btn--line" href="${esc(action.href)}" aria-label="${esc(action.spoken)}">${esc(action.label)}</a>` : ''}
        </div>
      </li>`;
}

function homePage({ user, groups, stateOf, site = 'Home SOC' }) {
  const states = groups.flatMap((group) => group.apps.map((app) => stateOf(app.id)));
  const body = `${topbar(user)}
<main class="door container" id="main">
  <section class="hello">
    <div class="hello__text">
      <h1>Welcome back, ${esc(user.name)}.</h1>
      <p class="hello__status" id="status-line" role="status">${esc(summaryLine(states))}</p>
    </div>
  </section>
  <div class="groups">
${groups
  .map(
    (group) => `  <section class="group" aria-labelledby="group-${esc(group.id)}">
    <h2 id="group-${esc(group.id)}">${esc(group.name)}</h2>
    <ul class="cards">
      ${group.apps.map((app) => card(app, stateOf(app.id))).join('\n      ')}
    </ul>
  </section>`,
  )
  .join('\n')}
  </div>
</main>`;
  return layout({ title: site, body });
}

/** What /api/status returns: the same words the page was rendered with, so the two never disagree. */
function statusPayload({ groups, stateOf }) {
  const apps = {};
  const states = [];
  for (const group of groups) {
    for (const app of group.apps) {
      const state = stateOf(app.id);
      states.push(state);
      apps[app.id] = { state, label: STATE_LABELS[state], note: noteFor(app, state) };
    }
  }
  return { line: summaryLine(states), apps };
}

module.exports = { homePage, statusPayload, actionFor, noteFor, STATE_LABELS };

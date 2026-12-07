'use strict';

// Live status. The site's own server asks each app's address on a timer.
// Any answer counts as up, including a sign-in challenge (an app answers 401
// to a visitor who isn't signed in to it). No answer is down. An app with no
// address to ask, or an address that can't be asked at all, is unknown.

async function check(url, timeoutMs, fetchImpl = fetch) {
  if (!url) return 'unknown';
  try {
    const response = await fetchImpl(url, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(timeoutMs), headers: { 'user-agent': 'home-soc-status' } });
    if (response.body && typeof response.body.cancel === 'function') response.body.cancel().catch(() => {});
    return 'up';
  } catch (error) {
    // A malformed address is a failed check, not a failed app.
    if (error instanceof TypeError && /invalid url|parse url/i.test(String(error.message))) return 'unknown';
    return 'down';
  }
}

function createMonitor({ apps, intervalMs, timeoutMs, fetchImpl = fetch }) {
  const states = new Map(apps.map((app) => [app.id, app.statusUrl ? 'checking' : 'unknown']));
  let timer = null;

  async function sweep() {
    await Promise.all(
      apps.map(async (app) => {
        states.set(app.id, await check(app.statusUrl, timeoutMs, fetchImpl));
      }),
    );
  }

  return {
    sweep,
    start() {
      sweep();
      timer = setInterval(sweep, intervalMs);
      timer.unref();
    },
    stop() {
      if (timer) clearInterval(timer);
    },
    get: (id) => states.get(id) || 'unknown',
  };
}

/** The sentence under the greeting. Counts every app the person can see; unknown is not up. */
function summaryLine(states) {
  const total = states.length;
  if (total === 0) return '';
  if (states.some((state) => state === 'checking')) return 'Checking your tools.';
  if (states.every((state) => state === 'unknown')) return "Couldn't check the tools' status. The links still work.";
  const up = states.filter((state) => state === 'up').length;
  if (total === 1) return up === 1 ? 'Your tool is up.' : 'Your tool is down.';
  return up === total ? `All ${total} tools up.` : `${up} of ${total} tools up.`;
}

module.exports = { check, createMonitor, summaryLine };

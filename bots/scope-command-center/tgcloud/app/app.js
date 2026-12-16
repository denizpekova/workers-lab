const tg = window.Telegram?.WebApp;
const $ = (id) => document.getElementById(id);

// Everything from the server is data: it is written with textContent, never as HTML.
function fill(list, rows, empty) {
  list.replaceChildren();
  if (!rows.length) {
    const li = document.createElement('li');
    li.className = 'muted';
    li.textContent = empty;
    list.append(li);
    return;
  }
  for (const [main, tag] of rows) {
    const li = document.createElement('li');
    const code = document.createElement('code');
    code.textContent = main;
    const span = document.createElement('span');
    span.className = 'tag';
    span.textContent = tag;
    li.append(code, span);
    list.append(li);
  }
}

const call = (name, input) =>
  new Promise((resolve, reject) => tg.Serverless.call(name, input, (err, result) => (err ? reject(err) : resolve(result))));

const day = (sec) => new Date(sec * 1000).toISOString().slice(0, 10);

// Loads can overlap (the page loads, then a check reloads it); only the newest one may paint, so a slow old answer
// never overwrites newer data.
let latest = 0;
async function load() {
  const mine = ++latest;
  try {
    const o = await call('overview', {});
    if (mine !== latest) return;
    $('engagement').textContent = o.engagement
      ? `${o.engagement.name} — ${o.engagement.status}`
      : 'No open engagement: the scope is empty and every target is refused.';
    fill($('scope'), o.scope.map((s) => [s.value, `${s.mode} · ${s.kind}${s.label === 'lab' ? ' · lab' : ''}`]), 'The scope is empty.');
    const now = Math.floor(Date.now() / 1000);
    fill(
      $('milestones'),
      o.milestones.map((m) => [m.title, m.status === 'done' ? 'done' : `${day(m.dueAt)}${m.dueAt < now ? ' · overdue' : ''}`]),
      'No milestones.',
    );
    if (o.milestonesTotal > o.milestones.length) {
      const li = document.createElement('li');
      li.className = 'muted';
      li.textContent = `${o.milestonesTotal - o.milestones.length} more: send /milestone list 2 to the bot.`;
      $('milestones').append(li);
    }
    const c = o.last24h.checks;
    $('last24h').textContent =
      `${c['in-scope']} in-scope, ${c['out-of-scope']} out-of-scope, ${c['no-scope-configured']} no-scope checks · ` +
      `${o.last24h.scopeChanges} changes · ${o.last24h.overdue} overdue`;
  } catch (err) {
    if (mine !== latest) return;
    $('engagement').textContent = err.message === 'Admins only.' ? 'This page is for the engagement admins.' : 'Could not load the overview.';
  }
}

if (tg?.initData) {
  tg.ready();
  load();
  $('check-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const out = $('verdict');
    const button = ev.target.querySelector('button');
    button.disabled = true;
    try {
      const r = await call('check', { target: $('target').value });
      out.textContent = `${r.decision}: ${r.target}`;
      out.className = r.decision === 'in-scope' ? 'ok' : 'no';
      load();
    } catch (err) {
      out.textContent = err.message;
      out.className = 'no';
    } finally {
      button.disabled = false;
    }
  });
}

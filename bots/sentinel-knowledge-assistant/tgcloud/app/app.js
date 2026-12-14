const tg = window.Telegram?.WebApp;
const status = document.getElementById('status');
const results = document.getElementById('results');
const MESSAGES = {
  length: 'The question must be 3 to 300 characters.',
  rate_limited: 'Too many searches. Wait a minute.',
  blocked: 'That looks like an attempt to change my instructions, so I did not search.',
};

function show(items) {
  results.replaceChildren();
  for (const item of items) {
    const box = document.createElement('div');
    box.className = 'hit';
    const text = document.createElement('div');
    text.textContent = item.text; // text, never HTML
    const src = document.createElement('div');
    src.className = 'src';
    src.textContent = item.source;
    box.append(text, src);
    results.append(box);
  }
}

if (tg?.initData) {
  tg.ready();
  status.textContent = 'Ask a question about the curated security pages.';
  document.getElementById('form').addEventListener('submit', (e) => {
    e.preventDefault();
    // Calls tgcloud/endpoints/search.js; the init data is sent and verified for you.
    tg.Serverless.call('search', { q: document.getElementById('q').value }, (err, res) => {
      results.replaceChildren();
      if (err) return void (status.textContent = 'The search failed. Try again.');
      if (res.error) return void (status.textContent = MESSAGES[res.error] ?? 'Could not search.');
      status.textContent = res.results.length ? '' : 'I do not know: no section of the curated sources covers this.';
      show(res.results);
    });
  });
}

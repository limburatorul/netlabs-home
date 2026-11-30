// The page any device at home can open (/ask): what was blocked for it lately, and a button to ask for it.
// Every text from the server goes in as text, never HTML.
'use strict';
const $ = id => document.getElementById(id);

async function call(method, body) {
  const r = await fetch('/api/v1/ask', {
    method, headers: { 'X-Requested-With': 'netlabs-home', ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await r.json().catch(() => null);
  if (r.status === 429) throw new Error(t('Too many requests. Wait a minute.'));
  if (!r.ok) throw new Error(data?.error || t('The server answered {0}.', r.status));
  return data;
}

async function load() {
  $('error').textContent = '';
  try {
    const d = await call('GET');
    $('device').textContent = d.device;
    $('none').hidden = d.blocked.length > 0;
    $('blocked').replaceChildren(...d.blocked.map(b => {
      const li = document.createElement('li');
      const text = document.createElement('span');
      const name = document.createElement('b'); name.textContent = b.name;
      const why = document.createElement('small'); why.textContent = t(b.reason);
      text.append(name, why);
      const ask = document.createElement('button');
      ask.textContent = b.asked ? t('Asked') : t('Ask for it');
      ask.disabled = b.asked;
      ask.className = b.asked ? '' : 'primary';
      ask.setAttribute('aria-label', b.asked ? t('{0}: asked, waiting for an answer', b.name) : t('Ask for {0}', b.name));
      ask.addEventListener('click', async () => {
        try { await call('POST', { name: b.name }); load(); } catch (x) { $('error').textContent = t(x.message); }
      });
      li.append(text, ask);
      return li;
    }));
  } catch (x) { $('error').textContent = t(x.message); }
}

$('again').addEventListener('click', load);
langReady.then(() => { translatePage(document.body); load(); });

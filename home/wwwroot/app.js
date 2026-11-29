// Net Labs Home's interface: setup, sign-in, and the pages. Every change carries the header the server requires of
// the interface (a page of another site can't send it), and every text from the server goes in as text, never HTML.
'use strict';
const $ = id => document.getElementById(id);

async function call(method, path, body) {
  const r = await fetch('/api/v1' + path, {
    method, credentials: 'same-origin',
    headers: { 'X-Requested-With': 'netlabs-home', ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try { data = await r.json(); } catch { /* an empty answer */ }
  if (r.status === 401) { showLogin(); throw new Error('Signed out.'); }
  if (r.status === 429) throw new Error('Too many tries. Wait a minute, then try again.');
  if (!r.ok) throw new Error(data?.error || `The server answered ${r.status}.`);
  return data;
}

function say(id, text) { $(id).textContent = text || ''; }

function showGate(form) {
  $('app').hidden = true;
  $('gate').hidden = false;
  $('setup').hidden = form !== 'setup';
  $('login').hidden = form !== 'login';
  (form === 'setup' ? ($('code-row').hidden ? $('setup-password') : $('code')) : $('login-password')).focus();
}
function showLogin() { showGate('login'); }

async function start() {
  const s = await call('GET', '/setup');
  if (s.needsSetup) { $('code-row').hidden = s.local; showGate('setup'); return; }
  try { await call('GET', '/status'); } catch { return; }   // 401 shows the sign-in
  showApp();
}

$('setup').addEventListener('submit', async e => {
  e.preventDefault(); say('setup-error');
  try { await call('POST', '/setup', { code: $('code').value, password: $('setup-password').value }); showApp(); }
  catch (x) { say('setup-error', x.message); }
});

$('login').addEventListener('submit', async e => {
  e.preventDefault(); say('login-error');
  try { await call('POST', '/login', { password: $('login-password').value }); $('login-password').value = ''; showApp(); }
  catch (x) { say('login-error', x.message); }
});

$('logout').addEventListener('click', async () => { try { await call('POST', '/logout'); } catch { } showLogin(); });

// ---------------- the pages ----------------

function showApp() {
  $('gate').hidden = true;
  $('app').hidden = false;
  go();
}

function go() {
  const page = (location.hash || '#dashboard').slice(1);
  const known = document.getElementById('page-' + page) ? page : 'dashboard';
  for (const s of document.querySelectorAll('.pages > section')) s.hidden = s.id !== 'page-' + known;
  for (const a of document.querySelectorAll('.sidebar a')) {
    if (a.dataset.page === known) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
  document.title = `${$('page-' + known).dataset.title} · Net Labs Home`;
  ({ dashboard: loadDashboard, filters: loadLists, log: loadLog, clients: loadClients, settings: loadKeys })[known]?.()
    ?.catch(x => console.warn(x.message));
}
window.addEventListener('hashchange', () => { if (!$('app').hidden) go(); });

const num = n => Number(n).toLocaleString();
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; };
const when = t => t ? new Date(t).toLocaleString() : 'never';

// ---------------- Dashboard ----------------

let days = 1;
for (const b of document.querySelectorAll('.segments button')) {
  b.addEventListener('click', () => {
    days = Number(b.dataset.days);
    for (const o of document.querySelectorAll('.segments button')) o.setAttribute('aria-checked', String(o === b));
    loadDashboard();
  });
}

function bars(id, items) {
  const max = Math.max(1, ...items.map(i => i.count));
  $(id).replaceChildren(...items.slice(0, 10).map(i => {
    const li = el('li');
    li.style.setProperty('--w', `${(i.count / max) * 100}%`);
    li.append(el('span', i.name), el('span', num(i.count)));
    return li;
  }));
}

async function loadDashboard() {
  const [s, d] = await Promise.all([call('GET', '/status'), call('GET', '/summary?days=' + days)]);
  say('version', s.version);
  say('since', new Date(s.started).toLocaleString());
  say('upstream', s.dns.upstreams.map(u => u.down ? `${u.address} (not answering)` : u.address).join(', '));
  const c = s.dns.cache, asked = c ? c.hits + c.misses : 0;
  say('cache', c ? (asked ? `${(100 * c.hits / asked).toFixed(0)}% of answers · ${num(c.entries)} names kept` : `${num(c.entries)} names kept`) : 'off');
  say('listening', s.dns.listening.join(', ') || 'nothing');
  $('dns-state').classList.toggle('bad', !s.dns.running || s.dns.paused);
  say('dns-state', !s.dns.running ? (s.dns.error || 'Starting…')
    : s.dns.paused ? (s.dns.pausedUntil ? `Blocking is paused until ${new Date(s.dns.pausedUntil).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}.` : 'Blocking is paused until you turn it back on.')
    : `Filtering. ${s.dns.fetching ? 'Downloading the filter lists…' : ''}`);
  $('pause').hidden = $('pause-for').hidden = s.dns.paused;
  $('resume').hidden = !s.dns.paused;
  say('t-queries', num(d.queries));
  say('t-blocked', num(d.blocked));
  say('t-share', d.queries ? `${(100 * d.blocked / d.queries).toFixed(1)}% of all` : '');
  say('t-ms', `${d.averageMs} ms`);
  say('t-rules', num(s.dns.rules));
  bars('top-blocked', d.topBlocked);
  bars('top-queried', d.topQueried);
  bars('by-list', d.byList);
}

$('pause').addEventListener('click', async () => {
  const minutes = $('pause-for').value;
  try { await call('POST', '/pause', { minutes: minutes ? Number(minutes) : null }); await loadDashboard(); $('resume').focus(); }
  catch (x) { say('dns-state', x.message); }
});
$('resume').addEventListener('click', async () => {
  try { await call('POST', '/resume'); await loadDashboard(); $('pause').focus(); } catch (x) { say('dns-state', x.message); }
});

// ---------------- Filters ----------------

async function loadLists() {
  const r = await call('GET', '/lists');
  say('lists-state', r.fetching ? 'Downloading the filter lists…' : '');
  $('lists').replaceChildren(...r.lists.map(l => {
    const tr = el('tr');
    const on = el('input'); on.type = 'checkbox'; on.checked = l.enabled; on.setAttribute('aria-label', `Use ${l.name}`);
    on.addEventListener('change', async () => {
      try { await call('PUT', '/lists/enabled', { source: l.source, enabled: on.checked }); loadLists(); }
      catch (x) { on.checked = !on.checked; say('lists-state', x.message); }
    });
    const name = el('td', null, 'name'); name.append(el('span', l.name), el('small', l.source));
    const upd = el('td', l.error ? 'Not updated' : l.updated ? when(l.updated) : 'Not downloaded yet', l.error ? 'bad' : null);
    if (l.error) upd.title = l.error;
    const remove = el('button', 'Remove'); remove.setAttribute('aria-label', `Remove ${l.name}`);
    remove.addEventListener('click', async () => {
      if (!confirm(`Remove "${l.name}"?`)) return;
      try { await call('DELETE', '/lists?source=' + encodeURIComponent(l.source)); loadLists(); } catch (x) { say('lists-state', x.message); }
    });
    const tdOn = el('td'); tdOn.append(on);
    const tdRm = el('td'); tdRm.append(remove);
    tr.append(tdOn, name, el('td', l.enabled && l.updated ? num(l.rules) : '', 'num'), upd, tdRm);
    return tr;
  }));
  if (document.activeElement !== $('rules')) $('rules').value = r.customRules;
  const rec = await call('GET', '/records');
  if (document.activeElement !== $('records')) $('records').value = rec.text;
  const s = await call('GET', '/status');
  if (document.activeElement !== $('upstream-servers')) $('upstream-servers').value = s.dns.upstreams.map(u => u.address).join('\n');
}

$('add-form').addEventListener('submit', async e => {
  e.preventDefault(); say('add-error'); say('add-ok');
  const sources = $('add-sources').value.split(/[\s,]+/).map(s => s.trim()).filter(s => s && !s.startsWith('#') && !s.startsWith('!'));
  if (!sources.length) { say('add-error', 'Paste one or more list addresses.'); return; }
  say('add-ok', sources.length === 1 ? 'Getting the list…' : `Getting ${sources.length} lists…`);
  try {
    const r = await call('POST', '/lists', { sources });
    say('add-ok', r.added.length ? `Added: ${r.added.join(', ')}.` : '');
    say('add-error', r.problems.join('\n'));
    $('add-sources').value = r.problems.filter(p => p.startsWith("Couldn't")).map(p => p.split(' ')[2].replace(/:$/, '')).join('\n');
    loadLists();
  } catch (x) { say('add-ok'); say('add-error', x.message); }
});

$('update-all').addEventListener('click', async () => {
  say('lists-state', 'Downloading the filter lists…');
  try { await call('POST', '/lists/update'); say('lists-state', 'Updated.'); loadLists(); } catch (x) { say('lists-state', x.message); }
});

$('rules-form').addEventListener('submit', async e => {
  e.preventDefault(); say('rules-error'); say('rules-ok');
  try { const r = await call('PUT', '/rules', { text: $('rules').value }); say('rules-ok', `Saved. ${num(r.rules)} rules in use.`); }
  catch (x) { say('rules-error', x.message); }
});

$('upstream-form').addEventListener('submit', async e => {
  e.preventDefault(); say('upstream-error'); say('upstream-ok');
  const servers = $('upstream-servers').value.split('\n').map(s => s.trim()).filter(Boolean);
  try { await call('PUT', '/upstreams', { servers }); say('upstream-ok', 'Saved. The answers kept so far are forgotten.'); }
  catch (x) { say('upstream-error', x.message); }
});

$('records-form').addEventListener('submit', async e => {
  e.preventDefault(); say('records-error'); say('records-ok');
  try { const r = await call('PUT', '/records', { text: $('records').value }); say('records-ok', `Saved. ${num(r.names)} names answered here.`); }
  catch (x) { say('records-error', x.message); }
});

// ---------------- Query log ----------------

let logClient = '', logClientName = '';
async function loadLog() {
  const q = new URLSearchParams({ limit: '300' });
  if ($('log-search').value.trim()) q.set('search', $('log-search').value.trim());
  if ($('log-blocked').checked) q.set('blocked', 'true');
  if (logClient) q.set('client', logClient);
  $('log-client').hidden = !logClient;
  if (logClient) {
    const clear = el('button', '×'); clear.setAttribute('aria-label', 'Show every device');
    clear.addEventListener('click', () => { logClient = logClientName = ''; loadLog(); });
    $('log-client').replaceChildren(el('span', 'Device ' + (logClientName || logClient)), clear);
  }
  const [rows, s] = await Promise.all([call('GET', '/log?' + q), call('GET', '/status')]);
  if (document.activeElement !== $('log-days')) $('log-days').value = String(s.dns.logDays);
  $('log').replaceChildren(...rows.map(r => {
    const tr = el('tr', null, r.blockedBy ? 'blocked-row' : null);
    const status = r.blockedBy ? `Blocked · ${r.blockedBy}` : r.noAnswer ? 'No answer from upstream'
      : r.local ? 'Allowed · local record' : r.cached ? 'Allowed · from the cache' : 'Allowed';
    const act = el('button', r.blockedBy ? 'Allow' : 'Block');
    act.setAttribute('aria-label', `${r.blockedBy ? 'Allow' : 'Block'} ${r.name}`);
    act.addEventListener('click', () => addRule(r.blockedBy ? `@@||${r.name}^` : `||${r.name}^`));
    const tdAct = el('td'); tdAct.append(act);
    const device = el('td', r.device || r.client || '', 'name');
    if (r.device) device.title = r.client;
    const today = new Date(r.time).toDateString() === new Date().toDateString();
    tr.append(el('td', today ? new Date(r.time).toLocaleTimeString() : new Date(r.time).toLocaleString()), device, el('td', r.name, 'name'),
      el('td', r.type), el('td', status), el('td', r.ms, 'num'), tdAct);
    return tr;
  }));
  if (!rows.length) { const tr = el('tr'); const td = el('td', 'Nothing yet.'); td.colSpan = 7; tr.append(td); $('log').replaceChildren(tr); }
}

// Block or Allow from the log: the rule goes into the custom rules, as in Net Labs' query log.
async function addRule(rule) {
  try {
    const r = await call('GET', '/lists');
    const text = r.customRules.split(/\r?\n/).includes(rule) ? r.customRules : (r.customRules.trimEnd() + '\n' + rule).trim();
    await call('PUT', '/rules', { text });
    alert(`${rule} is in the custom rules now, for every device.`);
  } catch (x) { alert(x.message); }
}

let searchTimer;
$('log-search').addEventListener('input', () => { clearTimeout(searchTimer); searchTimer = setTimeout(loadLog, 250); });
$('log-blocked').addEventListener('change', loadLog);
$('log-refresh').addEventListener('click', loadLog);
$('log-days').addEventListener('change', async () => {
  say('log-error');
  try { await call('PUT', '/log/days', { days: Number($('log-days').value) }); } catch (x) { say('log-error', x.message); }
});
$('log-clear').addEventListener('click', async () => {
  if (!confirm('Clear the query log of every device, in memory and on disk? The dashboard keeps its numbers.')) return;
  say('log-error');
  try { await call('DELETE', '/log'); loadLog(); } catch (x) { say('log-error', x.message); }
});

// ---------------- Clients ----------------

async function loadClients() {
  const rows = await call('GET', '/clients');
  $('clients').replaceChildren(...rows.map(c => {
    const tr = el('tr');
    const label = c.name || c.address;
    const pick = el('button', label, 'link-like');
    pick.setAttribute('aria-label', `Show the queries of ${label}`);
    pick.addEventListener('click', () => { logClient = c.address; logClientName = c.name || ''; location.hash = '#log'; });
    const td = el('td', null, 'name'); td.append(pick);
    const rename = el('button', 'Name');
    rename.setAttribute('aria-label', `Name ${label}`);
    rename.addEventListener('click', async () => {
      const name = prompt(`A name for ${c.address}${c.host ? ` (on the network: ${c.host})` : ''}. Leave it empty for the network's name.`, c.name || '');
      if (name === null) return;
      try { await call('PUT', '/clients/name', { address: c.address, name }); loadClients(); } catch (x) { alert(x.message); }
    });
    const tdRename = el('td'); tdRename.append(rename);
    tr.append(td, el('td', c.address), el('td', num(c.queries), 'num'), el('td', num(c.blocked), 'num'), el('td', when(c.last)), tdRename);
    return tr;
  }));
  if (!rows.length) { const tr = el('tr'); const td = el('td', 'No device has asked yet.'); td.colSpan = 6; tr.append(td); $('clients').replaceChildren(tr); }
}

$('password-form').addEventListener('submit', async e => {
  e.preventDefault(); say('pw-error'); say('pw-ok');
  try {
    await call('POST', '/password', { current: $('pw-current').value, new: $('pw-new').value });
    $('pw-current').value = $('pw-new').value = '';
    say('pw-ok', 'Changed. Other devices signed in with the old password are signed out.');
  } catch (x) { say('pw-error', x.message); }
});

async function loadKeys() {
  const keys = await call('GET', '/keys');
  const ul = $('keys');
  ul.replaceChildren(...keys.map(k => {
    const li = document.createElement('li');
    const text = document.createElement('span');
    text.textContent = k.name + ' ';
    const when = document.createElement('small');
    when.textContent = 'made ' + new Date(k.created).toLocaleDateString();
    text.append(when);
    const remove = document.createElement('button');
    remove.textContent = 'Remove';
    remove.setAttribute('aria-label', `Remove the key ${k.name}`);
    remove.addEventListener('click', async () => {
      if (!confirm(`Remove the key "${k.name}"? Net Labs on that PC can't manage this filter after.`)) return;
      try { await call('DELETE', '/keys/' + encodeURIComponent(k.name)); loadKeys(); } catch (x) { say('key-error', x.message); }
    });
    li.append(text, remove);
    return li;
  }));
}

$('key-form').addEventListener('submit', async e => {
  e.preventDefault(); say('key-error');
  try {
    const k = await call('POST', '/keys', { name: $('key-name').value });
    $('key-name').value = '';
    $('key-value').textContent = k.key;
    $('key-new').hidden = false;
    loadKeys();
  } catch (x) { say('key-error', x.message); }
});

// ---------------- Backup ----------------

$('restore').addEventListener('click', () => $('restore-file').click());
$('restore-file').addEventListener('change', async () => {
  const file = $('restore-file').files[0];
  $('restore-file').value = '';
  say('restore-error'); say('restore-ok');
  if (!file) return;
  let backup;
  try { backup = JSON.parse(await file.text()); } catch { say('restore-error', `${file.name} isn't a Net Labs Home backup.`); return; }
  if (!confirm(`Put the settings of ${file.name} in place of these? The lists, rules, records, upstream servers and device names here are replaced.`)) return;
  try { await call('POST', '/restore', backup); say('restore-ok', 'Restored. Lists not on this server yet are being downloaded.'); }
  catch (x) { say('restore-error', x.message); }
});

start().catch(x => { document.body.textContent = 'Net Labs Home: ' + x.message; });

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
  $(form === 'setup' ? 'setup-password' : 'login-password').focus();
}
function showLogin() { showGate('login'); }

async function start() {
  const s = await call('GET', '/setup');
  if (s.needsSetup) { showGate('setup'); return; }
  try { await call('GET', '/status'); } catch { return; }   // 401 shows the sign-in
  showApp();
}

$('setup').addEventListener('submit', async e => {
  e.preventDefault(); say('setup-error');
  try { await call('POST', '/setup', { password: $('setup-password').value }); showApp(); }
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
  ({ dashboard: loadDashboard, filters: loadLists, services: loadPolicy, log: loadLog, clients: loadClients, settings: loadSettings })[known]?.()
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

// A list of names with their counts, each over a bar as long as its count; with a total, its share of it too.
function bars(id, items, total, unit) {
  const max = Math.max(1, ...items.map(i => i.count));
  $(id).replaceChildren(...items.slice(0, 10).map(i => {
    const li = el('li');
    li.style.setProperty('--w', `${(i.count / max) * 100}%`);
    const value = el('span', unit ? `${i.count} ${unit}` : num(i.count));
    if (total) value.append(el('small', `${(100 * i.count / total).toFixed(i.count / total < 0.1 ? 1 : 0)}%`));
    li.append(el('span', i.name), value);
    if (i.title) li.title = i.title;
    return li;
  }));
}

// A tile's curve: the series as a filled line, in the tile's colour. Nothing drawn for fewer than two points.
function spark(id, series) {
  const svg = $(id), ns = 'http://www.w3.org/2000/svg', max = Math.max(...series, 0);
  svg.replaceChildren();
  if (series.length < 2 || max <= 0) return;
  const pts = series.map((v, i) => [(i / (series.length - 1)) * 100, 28 - (v / max) * 26]);
  const line = 'M' + pts.map(p => `${p[0].toFixed(2)},${p[1].toFixed(2)}`).join(' L');
  const area = document.createElementNS(ns, 'path'); area.setAttribute('d', `${line} L100,30 L0,30 Z`); area.setAttribute('class', 'spark-area');
  const top = document.createElementNS(ns, 'path'); top.setAttribute('d', line); top.setAttribute('class', 'spark-line');
  svg.append(area, top);
}

// Queries over time: a column for each hour or day, the allowed part under the blocked one; what a column holds is
// said on hover, and the whole of it in the chart's label for a screen reader.
function chart(d) {
  const allowed = d.querySeries.map((q, i) => Math.max(0, q - d.blockedSeries[i])), max = Math.max(1, ...d.querySeries);
  const start = new Date(d.from), step = d.hourly ? 3600e3 : 86400e3;
  const label = i => { const t = new Date(start.getTime() + i * step); return d.hourly ? t.toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' }) : t.toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' }); };
  const tip = el('div', null, 'chart-tip'); tip.hidden = true;
  const cols = d.querySeries.map((q, i) => {
    const col = el('div', null, 'col');
    const b = el('i', null, 'b'), a = el('i', null, 'a');
    b.style.height = `${(d.blockedSeries[i] / max) * 100}%`; a.style.height = `${(allowed[i] / max) * 100}%`;
    if (d.blockedSeries[i] > 0) col.append(b);
    if (allowed[i] > 0) col.append(a);
    col.addEventListener('mouseenter', () => {
      tip.replaceChildren(el('b', label(i)), el('span', `Allowed ${num(allowed[i])}`, 'key c-green'), el('span', `Blocked ${num(d.blockedSeries[i])}`, 'key c-red'));
      tip.hidden = false;
      tip.style.left = `${Math.min(Math.max(col.offsetLeft + col.offsetWidth / 2, 90), $('chart').clientWidth - 90)}px`;
    });
    return col;
  });
  $('chart').classList.toggle('dense', cols.length > 60);
  $('chart').replaceChildren(el('span', `${num(max)} ${d.hourly ? 'an hour' : 'a day'}`, 'chart-max'), ...cols, tip);
  $('chart').onmouseleave = () => { tip.hidden = true; };
  $('chart').setAttribute('aria-label', `Queries ${d.hourly ? 'by the hour' : 'by the day'} since ${label(0)}: ${num(d.queries)} in all, ${num(d.blocked)} of them blocked; the busiest ${d.hourly ? 'hour' : 'day'} had ${num(max)}.`);
  const n = cols.length;
  $('chart-axis').replaceChildren(...(n > 2 ? [0, Math.floor((n - 1) / 2), n - 1] : n ? [0] : []).map(i => el('span', label(i))));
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
  $('pause-split').hidden = s.dns.paused;
  $('resume').hidden = !s.dns.paused;
  say('t-queries', num(d.queries));
  say('t-allowed', `${num(d.queries - d.blocked)} allowed`);
  say('t-blocked', num(d.blocked));
  say('t-share', d.queries ? `1 in ${Math.max(1, Math.round(d.queries / Math.max(1, d.blocked)))} queries` : '');
  say('t-percent', d.queries ? `${(100 * d.blocked / d.queries).toFixed(1)}%` : '0%');
  say('t-rules', `${num(s.dns.rules)} rules in use`);
  say('t-ms', `${d.averageMs} ms`);
  say('t-cache', d.queries ? `${(100 * d.cached / d.queries).toFixed(0)}% from the cache` : '');   // of the period, as the table below
  spark('s-queries', d.querySeries);
  spark('s-blocked', d.blockedSeries);
  spark('s-percent', d.querySeries.map((q, i) => q ? 100 * d.blockedSeries[i] / q : 0));
  spark('s-ms', d.msSeries);
  chart(d);
  say('g-queries', num(d.queries));
  say('g-lists', num(Math.max(0, d.blocked - d.services - d.offline)));
  say('g-services', num(d.services));
  say('g-offline', num(d.offline));
  say('g-safe', num(d.safeSearch));
  say('g-cached', d.queries ? `${num(d.cached)} · ${(100 * d.cached / d.queries).toFixed(0)}%` : '0');
  say('g-ms', `${d.averageMs} ms`);
  bars('top-devices', d.devices.map(x => ({ name: x.name ? `${x.name} (${x.address})` : x.address, count: x.count, title: `${num(x.blocked)} blocked` })), d.queries);
  bars('top-queried', d.topQueried, d.queries);
  bars('top-blocked', d.topBlocked, d.blocked);
  bars('by-list', d.byList, d.blocked);
  const answers = d.upstreams.reduce((n, u) => n + u.count, 0);
  bars('top-upstreams', d.upstreams.map(u => ({ name: u.address, count: u.count })), answers);
  bars('upstream-ms', [...d.upstreams].sort((a, b) => a.averageMs - b.averageMs).map(u => ({ name: u.address, count: u.averageMs })), 0, 'ms');
}

// Pause blocking: the button pauses until turned back on; the arrow beside it opens the menu of how long.
async function pause(minutes) {
  closePauseMenu();
  try { await call('POST', '/pause', { minutes }); await loadDashboard(); $('resume').focus(); }
  catch (x) { say('dns-state', x.message); }
}
function closePauseMenu() { $('pause-menu').hidden = true; $('pause-more').setAttribute('aria-expanded', 'false'); }
$('pause').addEventListener('click', () => pause(null));
$('pause-more').addEventListener('click', () => {
  const open = $('pause-menu').hidden;
  $('pause-menu').hidden = !open;
  $('pause-more').setAttribute('aria-expanded', String(open));
  if (open) $('pause-menu').firstElementChild.focus();
});
for (const item of $('pause-menu').children) item.addEventListener('click', () => pause(item.dataset.minutes ? Number(item.dataset.minutes) : null));
// The menu's keys: the arrows move, Escape closes and gives the arrow button the focus back; a click elsewhere closes.
$('pause-menu').addEventListener('keydown', e => {
  const items = [...$('pause-menu').children], at = items.indexOf(document.activeElement);
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); items[(at + (e.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length].focus(); }
  else if (e.key === 'Home' || e.key === 'End') { e.preventDefault(); items[e.key === 'Home' ? 0 : items.length - 1].focus(); }
  else if (e.key === 'Escape') { closePauseMenu(); $('pause-more').focus(); }
});
document.addEventListener('pointerdown', e => { if (!$('pause-split').contains(e.target)) closePauseMenu(); });
$('pause-split').addEventListener('focusout', e => { if (!$('pause-split').contains(e.relatedTarget)) closePauseMenu(); });
$('resume').addEventListener('click', async () => {
  try { await call('POST', '/resume'); await loadDashboard(); $('pause').focus(); } catch (x) { say('dns-state', x.message); }
});
$('refresh').addEventListener('click', () => loadDashboard().catch(x => say('dns-state', x.message)));

// ---------------- Filters ----------------

// The page's four parts, one shown at a time.
for (const tab of document.querySelectorAll('[role=tab]')) {
  tab.addEventListener('click', () => {
    for (const t of document.querySelectorAll('[role=tab]')) {
      t.setAttribute('aria-selected', String(t === tab));
      $('panel-' + t.dataset.tab).hidden = t !== tab;
    }
  });
}

$('check-form').addEventListener('submit', async e => {
  e.preventDefault(); say('check-error'); say('check-result');
  try {
    const q = new URLSearchParams({ name: $('check-name').value.trim() });
    if ($('check-device').value) q.set('device', $('check-device').value);
    const r = await call('GET', '/check?' + q);
    $('check-result').className = 'verdict ' + (r.blocked ? 'no' : 'yes');
    say('check-result', `${r.name}: ${r.why}`);
  } catch (x) { say('check-error', x.message); }
});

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
  const devices = await call('GET', '/clients');
  const picked = $('check-device').value;
  $('check-device').replaceChildren(option('', 'Asked by any device of the home'), ...devices.map(c => option(c.address, `Asked by ${c.name || c.address}`)));
  $('check-device').value = devices.some(c => c.address === picked) ? picked : '';
  const fw = await call('GET', '/forwards');
  if (document.activeElement !== $('forwards')) $('forwards').value = fw.text;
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

$('forwards-form').addEventListener('submit', async e => {
  e.preventDefault(); say('forwards-error'); say('forwards-ok');
  try { await call('PUT', '/forwards', { text: $('forwards').value }); say('forwards-ok', 'Saved.'); }
  catch (x) { say('forwards-error', x.message); }
});

$('records-form').addEventListener('submit', async e => {
  e.preventDefault(); say('records-error'); say('records-ok');
  try { const r = await call('PUT', '/records', { text: $('records').value }); say('records-ok', `Saved. ${num(r.names)} names answered here.`); }
  catch (x) { say('records-error', x.message); }
});

// ---------------- Blocked services, safe search, hours, profiles ----------------

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'], DAY_NAMES = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

// A list of "hours" rules under a label: each two times and the days, with Remove; Add hours starts one.
function hoursList(host, label, from, to) {
  const rows = el('div');
  const add = el('button', 'Add hours'); add.type = 'button'; add.setAttribute('aria-label', `${label}: add hours`);
  const head = el('div', null, 'row hours-head'); head.append(el('b', label), add);
  host.replaceChildren(head, rows);
  const row = h => {
    const a = el('input'); a.type = 'time'; a.value = h.from; a.setAttribute('aria-label', `${label}: from`);
    const b = el('input'); b.type = 'time'; b.value = h.to; b.setAttribute('aria-label', `${label}: to`);
    const days = DAYS.map((d, i) => { const c = el('input'); c.type = 'checkbox'; c.checked = h.days.includes(i); c.setAttribute('aria-label', DAY_NAMES[i]); const l = el('label', null, 'day'); l.append(c, el('span', d)); return [c, l]; });
    const remove = el('button', 'Remove'); remove.type = 'button'; remove.setAttribute('aria-label', `${label}: remove these hours`);
    const r = el('div', null, 'row hours'); r.append(el('span', 'from'), a, el('span', 'to'), b, ...days.map(d => d[1]), remove);
    r.read = () => ({ from: a.value, to: b.value, days: days.flatMap((d, i) => d[0].checked ? [i] : []) });
    for (const i of [a, b, ...days.map(d => d[0])]) i.addEventListener('change', savePolicy);
    remove.addEventListener('click', () => { r.remove(); savePolicy(); });
    return r;
  };
  add.addEventListener('click', () => { rows.append(row({ from, to, days: [0, 1, 2, 3, 4, 5, 6] })); savePolicy(); });
  return { get: () => [...rows.children].map(r => r.read()), set: list => rows.replaceChildren(...list.map(row)) };
}

let policyFor = '', logos = null;   // the services' logos (icons.json), read once
const hoursOffline = hoursList($('hours-offline'), 'No internet at these hours', '22:00', '07:00');
const hoursServices = hoursList($('hours-services'), 'Block the services only at these hours (always, when there are none)', '16:00', '19:00');
const option = (value, text) => { const o = el('option', text); o.value = value; return o; };

async function loadPolicy() {
  const [groups, p, clients, kinds] = await Promise.all([call('GET', '/services'), call('GET', '/profiles'), call('GET', '/clients'), call('GET', '/categories')]);
  logos ??= await fetch('/icons.json').then(r => r.json()).then(j => j.icons).catch(() => ({}));
  const profile = p.profiles.find(x => x.id === policyFor);
  if (!profile) policyFor = '';
  const policy = profile ? profile.policy : p.home;
  $('policy-for').replaceChildren(option('', 'The whole home'), ...p.profiles.map(x => option(x.id, x.name)), option('+', 'New profile…'));
  $('policy-for').value = policyFor;

  // The profile: its name, and the devices in it (those that asked, and those kept in it that haven't yet).
  $('profile-card').hidden = !profile;
  if (profile) {
    say('profile-name', profile.name);
    $('policy-lists').checked = policy.lists;
    const names = new Map(p.profiles.map(x => [x.id, x.name]));
    const rows = clients.map(c => ({ key: c.mac || c.address, send: c.address, label: c.name ? `${c.name} (${c.address})` : c.address, profile: c.profile }));
    for (const key of profile.devices) if (!rows.some(r => r.key === key || r.send === key)) rows.push({ key, send: key, label: key, profile: profile.id });
    $('profile-devices').replaceChildren(...rows.map(r => {
      const i = el('input'); i.type = 'checkbox'; i.checked = r.profile === profile.id;
      i.addEventListener('change', async () => {
        try { await call('PUT', '/clients/profile', { device: r.send, profile: i.checked ? profile.id : null }); } catch (x) { say('policy-error', x.message); }
        loadPolicy();
      });
      const l = el('label', null, 'svc'); l.append(el('span', r.label + (r.profile && r.profile !== profile.id ? ` · now in ${names.get(r.profile) || 'another profile'}` : '')), i);
      return l;
    }));
    if (!rows.length) $('profile-devices').replaceChildren(el('span', 'No device has asked yet.', 'muted'));
  }

  $('policy-safe').checked = policy.safeSearch;
  $('policy-categories').replaceChildren(...kinds.map(k => {
    const i = el('input'); i.type = 'checkbox'; i.dataset.category = k.id; i.checked = (policy.categories || []).includes(k.id);
    i.addEventListener('change', savePolicy);
    const l = el('label', null, 'check'); l.append(i, el('span', `Block ${k.name.toLowerCase()} (a list kept up to date for it)`));
    return l;
  }));
  hoursOffline.set(policy.offline);
  hoursServices.set(policy.serviceHours);
  const lifted = policy.liftedUntil && new Date(policy.liftedUntil) > new Date();
  say('lift-state', lifted ? `The blocks are lifted until ${new Date(policy.liftedUntil).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}.` : '');
  $('lift').hidden = $('lift-for').hidden = lifted;
  $('unlift').hidden = !lifted;

  $('services').replaceChildren(...groups.map(g => {
    const card = el('div', null, 'card');
    const head = el('div', null, 'head'); head.append(el('h3', g.name));
    const row = el('div', null, 'row');
    for (const [text, value] of [['Block all', true], ['Unblock all', false]]) {
      const b = el('button', text); b.type = 'button'; b.setAttribute('aria-label', `${text}: ${g.name}`);
      b.addEventListener('click', () => { for (const i of card.querySelectorAll('input')) i.checked = value; savePolicy(); });
      row.append(b);
    }
    head.append(row);
    const grid = el('div', null, 'svc-grid');
    grid.append(...g.services.map(s => {
      const i = el('input'); i.type = 'checkbox'; i.className = 'switch'; i.dataset.id = s.id; i.checked = policy.services.includes(s.id);
      i.addEventListener('change', savePolicy);
      const sign = el('i', s.name.replace(/[^\p{L}\p{N}]/gu, '').slice(0, 1).toUpperCase() || '•', 'sign'); sign.setAttribute('aria-hidden', 'true');
      sign.style.setProperty('--h', String([...s.id].reduce((h, ch) => (h * 31 + ch.charCodeAt(0)) % 360, 7)));
      if (logos[s.id]) {
        // its logo, white or dark on the brand's colour, whichever reads
        const ns = 'http://www.w3.org/2000/svg', svg = document.createElementNS(ns, 'svg'), path = document.createElementNS(ns, 'path');
        svg.setAttribute('viewBox', '0 0 24 24'); path.setAttribute('d', logos[s.id].d); svg.append(path);
        const [r, g, b] = [1, 3, 5].map(k => parseInt(logos[s.id].c.slice(k, k + 2), 16));
        sign.textContent = ''; sign.className = 'sign logo' + (0.299 * r + 0.587 * g + 0.114 * b > 160 ? ' light' : '');
        sign.style.setProperty('--b', logos[s.id].c); sign.append(svg);
      }
      const l = el('label', null, 'svc'); l.append(sign, el('span', s.name), i);
      if (!s.domains) return l;
      // one of the home's own: its domains under its name, and a way to take it away
      l.children[1].append(el('small', s.domains.join(', ')));
      const remove = el('button', 'Remove'); remove.type = 'button'; remove.setAttribute('aria-label', `Remove the service ${s.name}`);
      remove.addEventListener('click', async e => {
        e.preventDefault();
        if (!confirm(`Remove "${s.name}"? It is unblocked everywhere.`)) return;
        try { await call('DELETE', '/services/' + encodeURIComponent(s.id)); } catch (x) { say('policy-error', x.message); }
        loadPolicy();
      });
      l.append(remove);
      return l;
    }));
    card.append(head, grid);
    return card;
  }));
}

async function savePolicy() {
  const policy = {
    lists: !policyFor || $('policy-lists').checked, safeSearch: $('policy-safe').checked,
    services: [...$('services').querySelectorAll('input:checked')].map(i => i.dataset.id),
    serviceHours: hoursServices.get(), offline: hoursOffline.get(),
    categories: [...$('policy-categories').querySelectorAll('input:checked')].map(i => i.dataset.category),
  };
  let problem = '';
  try { await call('PUT', '/policy', { profile: policyFor || null, policy }); } catch (x) { problem = x.message; }
  await loadPolicy();
  say('policy-error', problem);
}

// One more thing on this page, then the page again; what goes wrong is said above it.
async function policyDo(work) {
  let problem = '';
  try { await work(); } catch (x) { problem = x.message; }
  await loadPolicy();
  say('policy-error', problem);
}

$('policy-for').addEventListener('change', () => policyDo(async () => {
  if ($('policy-for').value !== '+') { policyFor = $('policy-for').value; return; }
  const name = prompt('A name for the profile, like Kids or Guests:');
  if (name) policyFor = (await call('POST', '/profiles', { name })).id;
}));
$('profile-rename').addEventListener('click', () => policyDo(async () => {
  const name = prompt('The profile\'s name:', $('profile-name').textContent);
  if (name) await call('PUT', '/profiles/' + encodeURIComponent(policyFor), { name });
}));
$('profile-delete').addEventListener('click', () => policyDo(async () => {
  if (confirm(`Delete the profile "${$('profile-name').textContent}"? Its devices follow the home's settings again.`)) await call('DELETE', '/profiles/' + encodeURIComponent(policyFor));
}));
for (const id of ['policy-lists', 'policy-safe']) $(id).addEventListener('change', savePolicy);
for (const [id, value] of [['svc-all', true], ['svc-none', false]])
  $(id).addEventListener('click', () => { for (const i of $('services').querySelectorAll('input')) i.checked = value; savePolicy(); });
$('lift').addEventListener('click', () => policyDo(() => call('POST', '/policy/lift', { profile: policyFor || null, minutes: Number($('lift-for').value) })));
$('unlift').addEventListener('click', () => policyDo(() => call('POST', '/policy/lift', { profile: policyFor || null, minutes: null })));
$('own-form').addEventListener('submit', async e => {
  e.preventDefault(); say('own-error');
  try { await call('POST', '/services', { name: $('own-name').value, domains: $('own-domains').value }); $('own-name').value = $('own-domains').value = ''; loadPolicy(); }
  catch (x) { say('own-error', x.message); }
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
      : r.note ? `Allowed · ${r.note}` : r.local ? 'Allowed · local record' : r.cached ? 'Allowed · from the cache' : 'Allowed';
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
  const [rows, p] = await Promise.all([call('GET', '/clients'), call('GET', '/profiles')]);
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
    const rules = el('select');
    rules.append(option('', "The home's"), ...p.profiles.map(x => option(x.id, x.name)));
    rules.value = c.profile || '';
    rules.setAttribute('aria-label', `Profile of ${label}`);
    rules.addEventListener('change', async () => {
      try { await call('PUT', '/clients/profile', { device: c.address, profile: rules.value || null }); } catch (x) { alert(x.message); }
      loadClients();
    });
    const tdRules = el('td'); tdRules.append(rules);
    tr.append(td, el('td', c.address), el('td', num(c.queries), 'num'), el('td', num(c.blocked), 'num'), el('td', when(c.last)), tdRename, tdRules);
    return tr;
  }));
  if (!rows.length) { const tr = el('tr'); const td = el('td', 'No device has asked yet.'); td.colSpan = 7; tr.append(td); $('clients').replaceChildren(tr); }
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

const loadSettings = () => Promise.all([loadKeys(), loadEncrypted(), loadDhcp()]);

// ---------------- Encrypted DNS ----------------

async function loadEncrypted() {
  const [e, p] = await Promise.all([call('GET', '/encrypted'), call('GET', '/profiles')]);
  const profileNames = new Map(p.profiles.map(x => [x.id, x.name]));
  $('away-profile').replaceChildren(option('', "The home's settings"), ...p.profiles.map(x => option(x.id, `${x.name}'s settings`)));
  $('enc-on').checked = e.enabled;
  if (document.activeElement !== $('enc-cert')) $('enc-cert').value = e.certificate;
  if (document.activeElement !== $('enc-key')) $('enc-key').value = e.key;
  say('enc-key-note', e.keySet && !e.key ? 'A key is kept. It is never shown again: leave this empty to keep it, or paste another.' : '');
  $('enc-tls').value = e.tlsPort; $('enc-https').value = e.httpsPort;
  const name = (e.names[0] || '').replace(/^\*\./, ''), port = e.httpsPort === 443 ? '' : ':' + e.httpsPort;
  $('enc-state').classList.toggle('bad', e.enabled && !e.running);
  say('enc-state', !e.enabled ? '' : !e.running ? (e.error || 'Not running.')
    : `Running for ${e.names.join(', ')}; the certificate ends on ${new Date(e.expires).toLocaleDateString()}. Android's Private DNS: ${name}${e.tlsPort === 853 ? '' : ' (only on port 853)'}. Browsers: https://${name}${port}/dns-query`);
  $('away-card').hidden = !e.running;
  $('away').replaceChildren(...e.away.map(d => {
    const li = el('li');
    const text = el('span'); text.append(el('b', d.name + (d.profile ? ` · ${profileNames.get(d.profile) || 'a profile'}` : '')), el('small', `https://${name}${port}/dns-query/${d.token}`), el('small', `DNS over TLS: ${d.token}.${name}`));
    const remove = el('button', 'Remove'); remove.type = 'button'; remove.setAttribute('aria-label', `Remove the device ${d.name}`);
    remove.addEventListener('click', async () => {
      if (!confirm(`Remove "${d.name}"? Its address stops answering.`)) return;
      try { await call('DELETE', '/encrypted/away/' + encodeURIComponent(d.name)); loadEncrypted(); } catch (x) { say('away-error', x.message); }
    });
    li.append(text, remove);
    return li;
  }));
}

$('enc-form').addEventListener('submit', async e => {
  e.preventDefault(); say('enc-error'); say('enc-ok');
  try {
    await call('PUT', '/encrypted', { enabled: $('enc-on').checked, certificate: $('enc-cert').value, key: $('enc-key').value, tlsPort: Number($('enc-tls').value), httpsPort: Number($('enc-https').value) });
    $('enc-key').value = '';
    say('enc-ok', 'Saved.');
  } catch (x) { say('enc-error', x.message); }
  loadEncrypted();
});

$('away-form').addEventListener('submit', async e => {
  e.preventDefault(); say('away-error');
  try { await call('POST', '/encrypted/away', { name: $('away-name').value, profile: $('away-profile').value || null }); $('away-name').value = ''; loadEncrypted(); }
  catch (x) { say('away-error', x.message); }
});

// ---------------- DHCP ----------------

async function loadDhcp() {
  const d = await call('GET', '/dhcp');
  $('dhcp-on').checked = d.enabled;
  for (const [id, value] of [['dhcp-from', d.from], ['dhcp-to', d.to], ['dhcp-router', d.router], ['dhcp-fixed', d.fixed]])
    if (document.activeElement !== $(id)) $(id).value = value;
  $('dhcp-hours').value = String(d.leaseHours);
  $('dhcp-state').classList.toggle('bad', d.enabled && !d.running);
  say('dhcp-state', d.running ? `Running on ${d.server}'s network; devices are sent to the router ${d.routerInUse} and ask this filter for names.` : d.enabled ? (d.error || 'Not running.') : '');
  $('dhcp-table').hidden = !d.leases.length;
  $('dhcp-leases').replaceChildren(...d.leases.map(l => {
    const tr = el('tr');
    tr.append(el('td', l.address), el('td', l.host || '', 'name'), el('td', l.mac), el('td', when(l.expires)));
    return tr;
  }));
}

$('dhcp-form').addEventListener('submit', async e => {
  e.preventDefault(); say('dhcp-error'); say('dhcp-ok');
  if ($('dhcp-on').checked) say('dhcp-ok', 'Looking for another DHCP server on the network…');
  try {
    await call('PUT', '/dhcp', { enabled: $('dhcp-on').checked, from: $('dhcp-from').value.trim(), to: $('dhcp-to').value.trim(), router: $('dhcp-router').value.trim(),
      leaseHours: Number($('dhcp-hours').value), fixed: $('dhcp-fixed').value });
    say('dhcp-ok', 'Saved.');
  } catch (x) { say('dhcp-ok'); say('dhcp-error', x.message); }
  loadDhcp();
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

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
  if (!r.ok) throw new Error(data?.error || t('The server answered {0}.', r.status));
  return data;
}

function say(id, text) { $(id).textContent = text ? t(text) : ''; }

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
  $('login-code-row').hidden = !s.twoStep; $('login-code').required = s.twoStep;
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
  try { await call('POST', '/login', { password: $('login-password').value, code: $('login-code').value }); $('login-password').value = $('login-code').value = ''; showApp(); }
  catch (x) { say('login-error', x.message); }
});

$('logout').addEventListener('click', async () => { try { await call('POST', '/logout'); } catch { } showLogin(); });

// ---------------- the pages ----------------

function showApp() {
  $('gate').hidden = true;
  $('app').hidden = false;
  go();
  call('GET', '/status').then(showSystem).catch(x => console.warn(x.message));   // the sidebar at once, on any page
}

function go() {
  const page = (location.hash || '#dashboard').slice(1);
  const known = document.getElementById('page-' + page) ? page : 'dashboard';
  for (const s of document.querySelectorAll('.pages > section')) s.hidden = s.id !== 'page-' + known;
  for (const a of document.querySelectorAll('.sidebar a')) {
    if (a.dataset.page === known) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
  document.title = t('{0} · Net Labs Home', $('page-' + known).dataset.title);
  ({ dashboard: loadDashboard, filters: loadLists, services: loadPolicy, scripts: loadScripts, log: loadLog, clients: loadClients, settings: loadSettings })[known]?.()
    ?.catch(x => console.warn(x.message));
}
window.addEventListener('hashchange', () => { if (!$('app').hidden) go(); });

const num = n => Number(n).toLocaleString(document.documentElement.lang);
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text != null) e.textContent = typeof text === 'string' ? t(text) : text; if (cls) e.className = cls; return e; };
const when = t => t ? new Date(t).toLocaleString(document.documentElement.lang) : 'never';

// A short note at the bottom about what just happened, as Net Labs' window has, where the browser's own dialog made
// one press OK. A newer note replaces it. It leaves after six seconds, but not while the pointer or the keyboard is on
// it; one that says something failed stays until it is closed.
let noteTimer, noteFailed = false, noteFrom = null;
function note(text, failed = false) {
  noteFailed = failed;
  $('note-went').textContent = failed ? '' : text;
  $('note-failed').textContent = failed ? text : '';
  $('note').classList.toggle('bad', failed);
  $('note').hidden = false;
  noteWait();
}
function noteWait() {
  clearTimeout(noteTimer);
  if (!noteFailed && !$('note').matches(':hover, :focus-within')) noteTimer = setTimeout(noteClose, 6000);
}
function noteClose() {
  clearTimeout(noteTimer);
  const had = $('note').contains(document.activeElement);
  $('note').hidden = true;
  if (had && noteFrom?.isConnected) noteFrom.focus();   // the keyboard goes back to where it came from, not to the page's top
}
$('note').addEventListener('mouseenter', noteWait);
$('note').addEventListener('mouseleave', noteWait);
$('note').addEventListener('focusin', e => { if (!$('note').contains(e.relatedTarget)) noteFrom = e.relatedTarget; noteWait(); });
$('note').addEventListener('focusout', noteWait);
$('note').addEventListener('keydown', e => { if (e.key === 'Escape') noteClose(); });
$('note-close').addEventListener('click', noteClose);

// ---------------- Dashboard ----------------

let days = 1;
for (const b of document.querySelectorAll('[role=radiogroup] button')) {
  b.addEventListener('click', () => {
    days = Number(b.dataset.days);
    for (const o of document.querySelectorAll('[role=radiogroup] button')) o.setAttribute('aria-checked', String(o === b));
    loadDashboard();
  });
}

// A list of names with their counts, each over a thin bar as long as its count; with a total, its share of it too.
function bars(id, items, total, unit) {
  const max = Math.max(1, ...items.map(i => i.count));
  $(id).replaceChildren(...items.slice(0, 10).map(i => {
    const li = el('li');
    li.style.setProperty('--f', String(i.count / max));
    const value = el('span', unit ? `${i.count} ${unit}` : num(i.count));
    if (total) value.append(el('small', `${(100 * i.count / total).toFixed(i.count / total < 0.1 ? 1 : 0)}%`));
    // a name that leads somewhere (a device: its queries in the log) is a button, so the keyboard reaches it too
    let name = el('span', i.name);
    if (i.pick) { name = el('button', null, 'link pick'); name.textContent = i.name; name.addEventListener('click', i.pick); }
    li.append(name, value);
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
  const label = i => { const t = new Date(start.getTime() + i * step); return d.hourly ? t.toLocaleString(document.documentElement.lang, { weekday: 'short', hour: '2-digit', minute: '2-digit' }) : t.toLocaleDateString(document.documentElement.lang, { weekday: 'short', day: 'numeric', month: 'short' }); };
  const tip = el('div', null, 'chart-tip'); tip.hidden = true;
  const cols = d.querySeries.map((q, i) => {
    const col = el('div', null, 'col');
    const b = el('i', null, 'b'), a = el('i', null, 'a');
    b.style.height = `${(d.blockedSeries[i] / max) * 100}%`; a.style.height = `${(allowed[i] / max) * 100}%`;
    if (d.blockedSeries[i] > 0) col.append(b);
    if (allowed[i] > 0) col.append(a);
    col.addEventListener('mouseenter', () => {
      tip.replaceChildren(el('b', label(i)), el('span', t('Allowed {0}', num(allowed[i])), 'key c-green'), el('span', t('Blocked {0}', num(d.blockedSeries[i])), 'key c-red'));
      tip.hidden = false;
      tip.style.left = `${Math.min(Math.max(col.offsetLeft + col.offsetWidth / 2, 90), $('chart').clientWidth - 90)}px`;
    });
    return col;
  });
  $('chart').classList.toggle('dense', cols.length > 60);
  $('chart').replaceChildren(el('span', d.hourly ? t('{0} an hour', num(max)) : t('{0} a day', num(max)), 'chart-max'), ...cols, tip);
  $('chart').onmouseleave = () => { tip.hidden = true; };
  $('chart').setAttribute('aria-label', t('Queries {0} since {1}: {2} in all, {3} of them blocked; the busiest {4} had {5}.', d.hourly ? t('by the hour') : t('by the day'), label(0), num(d.queries), num(d.blocked), d.hourly ? 'hour' : 'day', num(max)));
  const n = cols.length;
  $('chart-axis').replaceChildren(...(n > 2 ? [0, Math.floor((n - 1) / 2), n - 1] : n ? [0] : []).map(i => el('span', label(i))));
}

async function loadDashboard() {
  const [s, d, wanted] = await Promise.all([call('GET', '/status'), call('GET', '/summary?days=' + days), call('GET', '/requests')]);
  $('seg-90').hidden = d.keeps !== 90;
  $('requests-card').hidden = !wanted.length;
  $('requests').replaceChildren(...wanted.map(r => {
    const li = el('li');
    const text = el('span'); text.append(el('b', t('{0} asks for {1}', r.device || r.address, r.name)), el('small', `${r.reason} · ${when(r.time)}`));
    if (r.note) { const note = el('small'); note.textContent = `“${r.note}”`; text.append(note); }   // the device's own words, as they are
    const yes = el('button', r.opens === 'lift' ? 'Yes, for 30 minutes' : 'Yes, allow it', 'primary');
    yes.setAttribute('aria-label', t('{0}: {1} for {2}', yes.textContent, r.name, r.device || r.address));
    yes.addEventListener('click', async () => { try { await call('POST', `/requests/${r.id}/approve`); } catch (x) { say('dns-state', x.message); } loadDashboard(); });
    const no = el('button', 'No'); no.setAttribute('aria-label', t('No to {0} for {1}', r.name, r.device || r.address));
    no.addEventListener('click', async () => { try { await call('DELETE', `/requests/${r.id}`); } catch (x) { say('dns-state', x.message); } loadDashboard(); });
    const buttons = el('div', null, 'row'); buttons.append(yes, no);
    li.append(text, buttons);
    return li;
  }));
  showSystem(s);
  say('version', s.version + (s.latest ? ' · ' + t('{0} is available', s.latest) : ''));
  // A newer version: said at the top, with the command that updates this copy, by how it was installed.
  $('update-card').hidden = !s.latest;
  if (s.latest) {
    say('update-title', t('Net Labs Home {0} is available', s.latest));
    const kind = s.update.kind;
    say('update-how', kind === 'package' ? t('This one is {0}. To update now, on the server (it also updates by itself once a day):', s.version)
      : kind === 'arch' ? t("This one is {0}. It comes with the system's updates, on the server:", s.version)
      : kind === 'docker' ? t('This one is {0}. On the Docker host, in the folder of compose.yaml:', s.version)
      : t('This one is {0}. Get the new one from its page and install it over this one:', s.version));
    say('update-command', s.update.command || '');
    $('update-command').hidden = !s.update.command;
    $('update-page').hidden = !!s.update.command;
  }
  say('since', new Date(s.started).toLocaleString(document.documentElement.lang));
  say('upstream', s.dns.upstreams.map(u => u.down ? t('{0} (not answering)', u.address) : u.address).join(', '));
  const c = s.dns.cache, asked = c ? c.hits + c.misses : 0;
  say('cache', c ? (asked ? t('{0}% of answers · {1} names kept', (100 * c.hits / asked).toFixed(0), num(c.entries)) : t('{0} names kept', num(c.entries))) : 'off');
  say('listening', s.dns.listening.join(', ') || 'nothing');
  $('dns-state').classList.toggle('bad', !s.dns.running || s.dns.paused);
  say('dns-state', !s.dns.running ? (s.dns.error || 'Starting…')
    : s.dns.paused ? (s.dns.pausedUntil ? t('Blocking is paused until {0}.', new Date(s.dns.pausedUntil).toLocaleTimeString(document.documentElement.lang, { hour: '2-digit', minute: '2-digit' })) : 'Blocking is paused until you turn it back on.')
    : t('Filtering. {0}', s.dns.fetching ? t('Downloading the filter lists…') : ''));
  $('pause-split').hidden = s.dns.paused;
  $('resume').hidden = !s.dns.paused;
  say('t-queries', num(d.queries));
  say('t-allowed', t('{0} allowed', num(d.queries - d.blocked)));
  say('t-blocked', num(d.blocked));
  say('t-share', d.queries ? t('1 in {0} queries', Math.max(1, Math.round(d.queries / Math.max(1, d.blocked)))) : '');
  say('t-percent', d.queries ? `${(100 * d.blocked / d.queries).toFixed(1)}%` : '0%');
  say('t-rules', t('{0} rules in use', num(s.dns.rules)));
  say('t-ms', t('{0} ms', d.averageMs));
  say('t-cache', d.queries ? t('{0}% from the cache', (100 * d.cached / d.queries).toFixed(0)) : '');   // of the period, as the table below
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
  say('g-ms', t('{0} ms', d.averageMs));
  bars('top-devices', d.devices.map(x => ({ name: x.name ? `${x.name} (${x.address})` : x.address, count: x.count, title: t('{0} blocked', num(x.blocked)), pick: () => showDevice(x.address, x.name) })), d.queries);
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
// ---------------- the sidebar's system facts, and the refresh every 5 seconds ----------------

// As in Pi-hole's sidebar: whether it filters, the load (red above the cores' count), the memory in use, the warmest
// sensor (red from 70 °C) and how long the machine has been up. What the system doesn't give stays hidden.
function showSystem(s) {
  const st = $('sys-status');
  st.className = 'dot ' + (!s.dns.running || s.dns.paused ? 'off' : 'on');
  st.textContent = !s.dns.running ? t('Not answering') : s.dns.paused ? t('Paused') : t('Filtering');
  const x = s.system, row = (id, value, hot) => {
    $(id + '-row').hidden = value == null;
    if (value != null) { $(id).textContent = value; $(id).classList.toggle('hot', !!hot); }
  };
  row('sys-load', x?.load ? x.load.map(v => v.toFixed(2)).join('  ') : null, x?.load && x.load[0] > x.cores);
  row('sys-memory', x?.memoryTotal ? `${(100 * x.memoryUsed / x.memoryTotal).toFixed(0)}% · ${(x.memoryUsed / 2 ** 30).toFixed(1)} / ${(x.memoryTotal / 2 ** 30).toFixed(1)} GB` : null, x?.memoryTotal && x.memoryUsed / x.memoryTotal > 0.9);
  row('sys-temp', x?.temperature != null ? `${x.temperature.toFixed(0)} °C` : null, x?.temperature >= 70);
  const up = x?.uptime, d = Math.floor(up / 86400), h = Math.floor(up % 86400 / 3600), m = Math.floor(up % 3600 / 60);
  row('sys-up', up != null ? (d ? t('{0} d {1} h', d, h) : h ? t('{0} h {1} min', h, m) : t('{0} min', m)) : null);
  $('sys-version').textContent = s.version;   // on every page: whether an update went in is seen at a glance
}

// Every 5 seconds, as Pi-hole does: the dashboard when it is open (its numbers, lists and chart), else only the
// sidebar. Not while the tab is hidden, not while the pause menu is open or a request's button has the focus (it
// would be rebuilt under the pointer), and never two at once.
let refreshing = false;
setInterval(async () => {
  if (refreshing || document.hidden || $('app').hidden || !$('pause-menu').hidden || $('requests').contains(document.activeElement)) return;
  refreshing = true;
  try { if (!$('page-dashboard').hidden) await loadDashboard(); else showSystem(await call('GET', '/status')); }
  catch (x) { console.warn(x.message); }
  finally { refreshing = false; }
}, 5000);

// ---------------- Filters ----------------

// A page's parts (Filters, Settings), one shown at a time; each list of tabs switches only its own. The arrow keys,
// Home and End move between the tabs, and only the chosen one is in the Tab order.
for (const list of document.querySelectorAll('[role=tablist]')) {
  const tabs = [...list.querySelectorAll('[role=tab]')];
  const pick = tab => {
    for (const t of tabs) {
      t.setAttribute('aria-selected', String(t === tab));
      t.tabIndex = t === tab ? 0 : -1;
      $('panel-' + t.dataset.tab).hidden = t !== tab;
    }
  };
  pick(tabs.find(t => t.getAttribute('aria-selected') === 'true') || tabs[0]);
  list.addEventListener('click', e => { const tab = e.target.closest('[role=tab]'); if (tab) pick(tab); });
  list.addEventListener('keydown', e => {
    const i = tabs.indexOf(document.activeElement);
    const to = { ArrowRight: i + 1, ArrowDown: i + 1, ArrowLeft: i - 1, ArrowUp: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (i < 0 || to === undefined) return;
    e.preventDefault();
    const tab = tabs[(to + tabs.length) % tabs.length];
    pick(tab); tab.focus();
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
    const on = el('input'); on.type = 'checkbox'; on.checked = l.enabled; on.setAttribute('aria-label', t('Use {0}', l.name));
    on.addEventListener('change', async () => {
      try { await call('PUT', '/lists/enabled', { source: l.source, enabled: on.checked }); loadLists(); }
      catch (x) { on.checked = !on.checked; say('lists-state', x.message); }
    });
    const name = el('td', null, 'name'); name.append(el('span', l.name), el('small', l.source));
    const upd = el('td', l.error ? 'Not updated' : l.updated ? when(l.updated) : 'Not downloaded yet', l.error ? 'bad' : null);
    if (l.error) upd.title = l.error;
    const remove = el('button', 'Remove'); remove.setAttribute('aria-label', t('Remove {0}', l.name));
    remove.addEventListener('click', async () => {
      if (!confirm(t('Remove "{0}"?', l.name))) return;
      try { await call('DELETE', '/lists?source=' + encodeURIComponent(l.source)); loadLists(); } catch (x) { say('lists-state', x.message); }
    });
    const tdOn = el('td'); tdOn.append(on);
    const tdRm = el('td'); tdRm.append(remove);
    const scope = el('select'); scope.append(option('', 'Everyone'), option('1', 'The profiles that pick it'));
    scope.value = l.profilesOnly ? '1' : ''; scope.setAttribute('aria-label', t('Who {0} is for', l.name));
    scope.addEventListener('change', async () => {
      try { await call('PUT', '/lists/scope', { source: l.source, profilesOnly: scope.value === '1' }); } catch (x) { say('lists-state', x.message); }
      loadLists();
    });
    const tdScope = el('td'); tdScope.append(scope);
    tr.append(tdOn, name, el('td', l.enabled && l.updated ? num(l.rules) : '', 'num'), upd, tdScope, tdRm);
    return tr;
  }));
  const ready = await call('GET', '/lists/ready');
  const have = new Set(r.lists.map(l => l.source));
  $('ready-list').replaceChildren(option('', 'A ready-made list…'), ...ready.filter(l => !have.has(l.source)).map(l => option(l.source, l.name)));
  if (document.activeElement !== $('rules')) $('rules').value = r.customRules;
  showHidden(r.customRules);
  const rec = await call('GET', '/records');
  if (document.activeElement !== $('records')) $('records').value = rec.text;
  const devices = await call('GET', '/clients');
  const picked = $('check-device').value;
  $('check-device').replaceChildren(option('', 'Asked by any device of the home'), ...devices.map(c => option(c.address, t('Asked by {0}', c.name || c.address))));
  $('check-device').value = devices.some(c => c.address === picked) ? picked : '';
  const o = await call('GET', '/options');
  $('opt-race').checked = o.race; $('opt-stale').checked = o.serveStale; $('opt-block').value = String(o.blockMode);
  $('opt-lookalike').checked = o.lookAlikes; $('opt-rebinding').checked = o.rebinding; $('opt-version').checked = o.versionCheck;
  if (document.activeElement !== $('opt-fallback')) $('opt-fallback').value = o.fallback.join('\n');
  const fw = await call('GET', '/forwards');
  if (document.activeElement !== $('forwards')) $('forwards').value = fw.text;
  const s = await call('GET', '/status');
  if (document.activeElement !== $('upstream-servers')) $('upstream-servers').value = s.dns.upstreams.map(u => u.address).join('\n');
  say('upstream-state', s.dns.upstreams.some(u => u.address === 'recursive') ? s.dns.recursiveProblem || '' : '');
  say('opt-block-state', s.dns.page || '');
}

$('add-form').addEventListener('submit', async e => {
  e.preventDefault(); say('add-error'); say('add-ok');
  const sources = $('add-sources').value.split(/[\s,]+/).map(s => s.trim()).filter(s => s && !s.startsWith('#') && !s.startsWith('!'));
  if (!sources.length) { say('add-error', 'Paste one or more list addresses.'); return; }
  say('add-ok', sources.length === 1 ? 'Getting the list…' : t('Getting {0} lists…', sources.length));
  try {
    const r = await call('POST', '/lists', { sources });
    say('add-ok', r.added.length ? t('Added: {0}.', r.added.join(', ')) : '');
    say('add-error', r.problems.join('\n'));
    $('add-sources').value = r.problems.filter(p => p.startsWith("Couldn't")).map(p => p.split(' ')[2].replace(/:$/, '')).join('\n');
    loadLists();
  } catch (x) { say('add-ok'); say('add-error', x.message); }
});

$('ready-add').addEventListener('click', async () => {
  if (!$('ready-list').value) return;
  say('add-error'); say('add-ok', 'Getting the list…');
  try { const r = await call('POST', '/lists', { sources: [$('ready-list').value] }); say('add-ok', r.added.length ? t('Added: {0}.', r.added.join(', ')) : ''); say('add-error', r.problems.join('\n')); loadLists(); }
  catch (x) { say('add-ok'); say('add-error', x.message); }
});

$('update-all').addEventListener('click', async () => {
  say('lists-state', 'Downloading the filter lists…');
  try { await call('POST', '/lists/update'); say('lists-state', 'Updated.'); loadLists(); } catch (x) { say('lists-state', x.message); }
});

// The browsers' rules (host##selector, and #@#, #?#, #$#) among the custom rules, by site, each with Remove. DNS skips them;
// Net Labs' extension reads them from here and hides those parts of pages. Not host##+js(…): that one starts a scriptlet.
const COSMETIC = /^([^#\s]*)(##(?!\+js\()|#@#|#\?#|#\$#)(.+)$/;
function showHidden(text) {
  const bySite = new Map();
  for (const line of text.split(/\r?\n/).map(l => l.trim())) {
    const m = COSMETIC.exec(line);
    if (!m) continue;
    const site = m[1] || t('Every site');
    if (!bySite.has(site)) bySite.set(site, []);
    bySite.get(site).push({ line, selector: m[3], kind: m[2] });
  }
  $('hidden-empty').hidden = bySite.size > 0;
  $('hidden-sites').replaceChildren(...[...bySite].sort((a, b) => a[0].localeCompare(b[0])).map(([site, rules]) => {
    const box = el('div', null, 'hidden-site');
    const list = el('ul');
    for (const r of rules) {
      const li = el('li');
      const code = el('code', r.kind === '##' ? r.selector : r.kind + r.selector);
      const rm = el('button', 'Remove', 'link');
      rm.setAttribute('aria-label', t('Stop hiding {0} on {1}', r.selector, site));
      rm.addEventListener('click', async () => {
        try {
          const now = (await call('GET', '/lists')).customRules;
          await call('PUT', '/rules', { text: now.split(/\r?\n/).filter(l => l.trim() !== r.line).join('\n') });
        } catch (x) { say('rules-error', x.message); }
        loadLists();
      });
      li.append(code, rm);
      list.append(li);
    }
    box.append(el('h4', site), list);
    return box;
  }));
}

$('rules-form').addEventListener('submit', async e => {
  e.preventDefault(); say('rules-error'); say('rules-ok');
  try { const r = await call('PUT', '/rules', { text: $('rules').value }); say('rules-ok', t('Saved. {0} rules in use.', num(r.rules))); }
  catch (x) { say('rules-error', x.message); }
});

$('upstream-form').addEventListener('submit', async e => {
  e.preventDefault(); say('upstream-error'); say('upstream-ok');
  const servers = $('upstream-servers').value.split('\n').map(s => s.trim()).filter(Boolean);
  try { await call('PUT', '/upstreams', { servers }); say('upstream-ok', 'Saved. The answers kept so far are forgotten.'); }
  catch (x) { say('upstream-error', x.message); }
});

$('options-form').addEventListener('submit', async e => {
  e.preventDefault(); say('options-error'); say('options-ok');
  try {
    await call('PUT', '/options', { race: $('opt-race').checked, serveStale: $('opt-stale').checked, blockMode: Number($('opt-block').value),
      fallback: $('opt-fallback').value.split('\n').map(s => s.trim()).filter(Boolean),
      lookAlikes: $('opt-lookalike').checked, rebinding: $('opt-rebinding').checked, versionCheck: $('opt-version').checked });
    say('options-ok', 'Saved.');
  } catch (x) { say('options-error', x.message); }
});

$('forwards-form').addEventListener('submit', async e => {
  e.preventDefault(); say('forwards-error'); say('forwards-ok');
  try { await call('PUT', '/forwards', { text: $('forwards').value }); say('forwards-ok', 'Saved.'); }
  catch (x) { say('forwards-error', x.message); }
});

$('records-form').addEventListener('submit', async e => {
  e.preventDefault(); say('records-error'); say('records-ok');
  try { const r = await call('PUT', '/records', { text: $('records').value }); say('records-ok', t('Saved. {0} names answered here.', num(r.names))); }
  catch (x) { say('records-error', x.message); }
});

// ---------------- Blocked services, safe search, hours, profiles ----------------

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'], DAY_NAMES = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

// A list of "hours" rules under a label: each two times and the days, with Remove; Add hours starts one.
function hoursList(host, label, from, to) {
  const rows = el('div');
  const add = el('button', 'Add hours'); add.type = 'button'; add.setAttribute('aria-label', t('{0}: add hours', label));
  const head = el('div', null, 'row hours-head'); head.append(el('b', label), add);
  host.replaceChildren(head, rows);
  const row = h => {
    const a = el('input'); a.type = 'time'; a.value = h.from; a.setAttribute('aria-label', t('{0}: from', label));
    const b = el('input'); b.type = 'time'; b.value = h.to; b.setAttribute('aria-label', t('{0}: to', label));
    const days = DAYS.map((d, i) => { const c = el('input'); c.type = 'checkbox'; c.checked = h.days.includes(i); c.setAttribute('aria-label', DAY_NAMES[i]); const l = el('label', null, 'day'); l.append(c, el('span', d)); return [c, l]; });
    const remove = el('button', 'Remove'); remove.type = 'button'; remove.setAttribute('aria-label', t('{0}: remove these hours', label));
    const r = el('div', null, 'row hours'); r.append(el('span', 'from'), a, el('span', 'to'), b, ...days.map(d => d[1]), remove);
    r.read = () => ({ from: a.value, to: b.value, days: days.flatMap((d, i) => d[0].checked ? [i] : []) });
    for (const i of [a, b, ...days.map(d => d[0])]) i.addEventListener('change', savePolicy);
    remove.addEventListener('click', () => { r.remove(); savePolicy(); });
    return r;
  };
  add.addEventListener('click', () => { rows.append(row({ from, to, days: [0, 1, 2, 3, 4, 5, 6] })); savePolicy(); });
  return { get: () => [...rows.children].map(r => r.read()), set: list => rows.replaceChildren(...list.map(row)) };
}

// Where a policy starts for an age: its categories, the groups of services blocked whole, safe search, bedtime.
const PRESETS = {
  small: { name: 'Under 8', categories: ['adult', 'gambling', 'dating', 'drugs', 'piracy', 'scams', 'bypass'], groups: ['Social networks', 'Messaging', 'Dating', 'Gambling and betting', 'Shopping', 'Artificial intelligence'], bed: ['20:00', '07:00'] },
  child: { name: '8 to 12', categories: ['adult', 'gambling', 'dating', 'drugs', 'piracy', 'scams', 'bypass'], groups: ['Social networks', 'Dating', 'Gambling and betting'], bed: ['21:00', '07:00'] },
  teen: { name: 'Teen', categories: ['adult', 'gambling', 'drugs', 'scams', 'bypass'], groups: ['Dating', 'Gambling and betting'], bed: ['22:30', '07:00'] },
};
let limits = {};
let policyFor = '', logos = null;   // the services' logos (icons.json), read once
const hoursOffline = hoursList($('hours-offline'), 'No internet at these hours', '22:00', '07:00');
const hoursServices = hoursList($('hours-services'), 'Block the services only at these hours (always, when there are none)', '16:00', '19:00');
const option = (value, text) => { const o = el('option', text); o.value = value; return o; };

async function loadPolicy() {
  const [groups, p, clients, kinds, used] = await Promise.all([call('GET', '/services'), call('GET', '/profiles'), call('GET', '/clients'), call('GET', '/categories'),
    call('GET', '/usage' + (policyFor ? '?profile=' + encodeURIComponent(policyFor) : ''))]);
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
      const l = el('label', null, 'svc'); l.append(el('span', r.label + (r.profile && r.profile !== profile.id ? t(' · now in {0}', names.get(r.profile) || t('another profile')) : '')), i);
      return l;
    }));
    if (!rows.length) $('profile-devices').replaceChildren(el('span', 'No device has asked yet.', 'muted'));
    // the lists kept for the profiles that pick them (Filters: "The profiles that pick it")
    const own = (await call('GET', '/lists')).lists.filter(l => l.profilesOnly);
    $('profile-lists').replaceChildren(...own.map(l => {
      const i = el('input'); i.type = 'checkbox'; i.dataset.source = l.source; i.checked = (policy.ownLists || []).includes(l.source);
      i.addEventListener('change', savePolicy);
      const row = el('label', null, 'check'); row.append(i, el('span', t('Also the list {0}', l.name)));
      return row;
    }));
    if (document.activeElement !== $('profile-upstreams')) $('profile-upstreams').value = (policy.upstreams || []).join('\n');
  }

  $('policy-safe').checked = policy.safeSearch;
  // Daily time for a service: a row each, with what was used today, and a row to add one
  limits = { ...(policy.limits || {}) };
  const names = new Map(groups.flatMap(g => g.services.map(s => [s.id, s.name])));
  const minutes = (value, id) => { const s = el('select'); for (const m of [15, 30, 45, 60, 90, 120, 180, 240]) s.append(option(String(m), m < 60 ? t('{0} minutes a day', m) : (m === 60 ? t('1 hour a day') : t('{0} hours a day', m / 60)))); s.value = String(value); if (id) s.id = id; return s; };
  const rows = Object.entries(limits).map(([id, m]) => {
    const pick = minutes(m); pick.setAttribute('aria-label', t('Daily time for {0}', names.get(id) || id));
    pick.addEventListener('change', () => { limits[id] = Number(pick.value); savePolicy(); });
    const remove = el('button', 'Remove'); remove.type = 'button'; remove.setAttribute('aria-label', t('Remove the daily time for {0}', names.get(id) || id));
    remove.addEventListener('click', () => { delete limits[id]; savePolicy(); });
    const row = el('div', null, 'row hours'); row.append(el('b', names.get(id) || id), pick, el('span', t('{0} min used today', used[id] || 0)), remove);
    return row;
  });
  const which = el('select', null); which.id = 'limit-service'; which.setAttribute('aria-label', t('Service to give a daily time'));
  for (const g of groups) { const og = document.createElement('optgroup'); og.label = g.name; og.append(...g.services.filter(s => !(s.id in limits)).map(s => option(s.id, s.name))); if (og.children.length) which.append(og); }
  const much = minutes(60, 'limit-minutes'); much.setAttribute('aria-label', t('How long a day'));
  const add = el('button', 'Add'); add.type = 'button'; add.addEventListener('click', () => { if (which.value) { limits[which.value] = Number(much.value); savePolicy(); } });
  const adder = el('div', null, 'row hours'); adder.append(which, much, add);
  const head = el('div', null, 'row hours-head'); head.append(el('b', 'Time a day for a service'));
  $('policy-limits').replaceChildren(head, ...rows, adder, el('p', 'Counted from the names a device asks for, so it is an estimate: a few minutes either way. Past its time a service is blocked until midnight.', 'muted small'));
  $('policy-categories').replaceChildren(...kinds.map(k => {
    const i = el('input'); i.type = 'checkbox'; i.dataset.category = k.id; i.checked = (policy.categories || []).includes(k.id);
    i.addEventListener('change', savePolicy);
    const l = el('label', null, 'check'); l.append(i, el('span', t('Block {0}', lang === 'en' ? k.name[0].toLowerCase() + k.name.slice(1) : t(k.name)))); l.title = t('A list kept up to date for it. An allow rule of your own opens a site it has wrong.');
    return l;
  }));
  hoursOffline.set(policy.offline);
  hoursServices.set(policy.serviceHours);
  const lifted = policy.liftedUntil && new Date(policy.liftedUntil) > new Date();
  say('lift-state', lifted ? t('The blocks are lifted until {0}.', new Date(policy.liftedUntil).toLocaleTimeString(document.documentElement.lang, { hour: '2-digit', minute: '2-digit' })) : '');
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
      const remove = el('button', 'Remove'); remove.type = 'button'; remove.setAttribute('aria-label', t('Remove the service {0}', s.name));
      remove.addEventListener('click', async e => {
        e.preventDefault();
        if (!confirm(t('Remove "{0}"? It is unblocked everywhere.', s.name))) return;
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
    limits,
    ownLists: policyFor ? [...$('profile-lists').querySelectorAll('input:checked')].map(i => i.dataset.source) : [],
    upstreams: policyFor ? $('profile-upstreams').value.split(/[\s,]+/).filter(Boolean) : [],
  };
  let problem = '';
  try { await call('PUT', '/policy', { profile: policyFor || null, policy }); } catch (x) { problem = x.message; }
  await loadPolicy();
  say('policy-error', problem);
}

$('profile-upstreams').addEventListener('change', savePolicy);

// One more thing on this page, then the page again; what goes wrong is said above it.
async function policyDo(work) {
  let problem = '';
  try { await work(); } catch (x) { problem = x.message; }
  await loadPolicy();
  say('policy-error', problem);
}

$('policy-for').addEventListener('change', () => policyDo(async () => {
  if ($('policy-for').value !== '+') { policyFor = $('policy-for').value; return; }
  const name = prompt(t('A name for the profile, like Kids or Guests:'));
  if (name) policyFor = (await call('POST', '/profiles', { name })).id;
}));
$('profile-rename').addEventListener('click', () => policyDo(async () => {
  const name = prompt(t('The profile\'s name:'), $('profile-name').textContent);
  if (name) await call('PUT', '/profiles/' + encodeURIComponent(policyFor), { name });
}));
$('profile-delete').addEventListener('click', () => policyDo(async () => {
  if (confirm(t('Delete the profile "{0}"? Its devices follow the home\'s settings again.', $('profile-name').textContent))) await call('DELETE', '/profiles/' + encodeURIComponent(policyFor));
}));
for (const id of ['policy-lists', 'policy-safe']) $(id).addEventListener('change', savePolicy);
for (const b of document.querySelectorAll('[data-preset]')) b.addEventListener('click', () => {
  const preset = PRESETS[b.dataset.preset];
  if (!confirm(t('Set these settings as for "{0}"? The services, categories, safe search and hours without internet here are replaced; you can change any of them after.', preset.name))) return;
  for (const i of $('policy-categories').querySelectorAll('input')) i.checked = preset.categories.includes(i.dataset.category);
  for (const card of $('services').children) { const on = preset.groups.includes(card.querySelector('h3').textContent); for (const i of card.querySelectorAll('input')) i.checked = on; }
  $('policy-safe').checked = true;
  hoursOffline.set([{ from: preset.bed[0], to: preset.bed[1], days: [0, 1, 2, 3, 4, 5, 6] }]);
  savePolicy();
});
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
// One device's queries in the log: from the Dashboard's Top devices, the Clients page, or a row of the log itself.
function showDevice(address, name) {
  logClient = address; logClientName = name || '';
  if (location.hash === '#log') loadLog(); else location.hash = '#log';
}
async function loadLog() {
  const q = new URLSearchParams({ limit: '300' });
  if ($('log-search').value.trim()) q.set('search', $('log-search').value.trim());
  if ($('log-blocked').checked) q.set('blocked', 'true');
  if (logClient) q.set('client', logClient);
  $('log-client').hidden = !logClient;
  if (logClient) {
    const clear = el('button', '×'); clear.setAttribute('aria-label', t('Show every device'));
    clear.addEventListener('click', () => { logClient = logClientName = ''; loadLog(); });
    $('log-client').replaceChildren(el('span', 'Device ' + (logClientName || logClient)), clear);
  }
  const [rows, s] = await Promise.all([call('GET', '/log?' + q), call('GET', '/status')]);
  if (document.activeElement !== $('log-days')) $('log-days').value = String(s.dns.logDays);
  $('log').replaceChildren(...rows.map(r => {
    const tr = el('tr', null, r.blockedBy ? 'blocked-row' : null);
    const status = r.blockedBy ? t('Blocked · {0}', r.blockedBy) : r.noAnswer ? 'No answer from upstream'
      : r.note ? t('Allowed · {0}', r.note) : r.local ? 'Allowed · local record' : r.cached ? 'Allowed · from the cache' : 'Allowed';
    const act = el('button', r.blockedBy ? 'Allow' : 'Block');
    act.setAttribute('aria-label', `${r.blockedBy ? 'Allow' : 'Block'} ${r.name}`);
    act.addEventListener('click', () => addRule(r.blockedBy ? `@@||${r.name}^` : `||${r.name}^`));
    const tdAct = el('td'); tdAct.append(act);
    const device = el('td', null, 'name');
    if (r.client) {
      const who = el('button', null, 'link pick');
      who.textContent = r.device || r.client;
      who.title = t('Only the queries of {0}', r.client);
      who.addEventListener('click', () => showDevice(r.client, r.device));
      device.append(who);
    }
    const today = new Date(r.time).toDateString() === new Date().toDateString();
    tr.append(el('td', today ? new Date(r.time).toLocaleTimeString(document.documentElement.lang) : new Date(r.time).toLocaleString(document.documentElement.lang)), device, el('td', r.name, 'name'),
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
    note(t('{0} is in the custom rules now, for every device.', rule));
  } catch (x) { note(t(x.message), true); }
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
  if (!confirm(t('Clear the query log of every device, in memory and on disk? The dashboard keeps its numbers.'))) return;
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
    pick.setAttribute('aria-label', t('Show the queries of {0}', label));
    pick.addEventListener('click', () => showDevice(c.address, c.name));
    const td = el('td', null, 'name'); td.append(pick);
    const rename = el('button', 'Name');
    rename.setAttribute('aria-label', t('Name {0}', label));
    rename.addEventListener('click', async () => {
      const name = prompt(c.host ? t("A name for {0} (on the network: {1}). Leave it empty for the network's name.", c.address, c.host) : t("A name for {0}. Leave it empty for the network's name.", c.address), c.name || '');
      if (name === null) return;
      try { await call('PUT', '/clients/name', { address: c.address, name }); loadClients(); } catch (x) { note(t(x.message), true); }
    });
    const tdRename = el('td'); tdRename.append(rename);
    const rules = el('select');
    rules.append(option('', "The home's"), ...p.profiles.map(x => option(x.id, x.name)));
    rules.value = c.profile || '';
    rules.setAttribute('aria-label', t('Profile of {0}', label));
    rules.addEventListener('change', async () => {
      try { await call('PUT', '/clients/profile', { device: c.address, profile: rules.value || null }); } catch (x) { note(t(x.message), true); }
      loadClients();
    });
    const tdRules = el('td'); tdRules.append(rules);
    const address = el('td', null, 'name'); address.append(el('span', c.address)); if (c.mac) address.append(el('small', c.mac));
    tr.append(td, address, el('td', c.here ? num(c.queries) : '', 'num'), el('td', c.here ? num(c.blocked) : '', 'num'),
      el('td', c.first ? new Date(c.first).toLocaleDateString(document.documentElement.lang) : ''), el('td', when(c.last)), tdRename, tdRules);
    return tr;
  }));
  if (!rows.length) { const tr = el('tr'); const td = el('td', 'No device has asked yet.'); td.colSpan = 8; tr.append(td); $('clients').replaceChildren(tr); }
}

$('session-days').addEventListener('change', async () => {
  say('session-ok'); say('session-error');
  try { await call('PUT', '/session', { days: Number($('session-days').value) }); say('session-ok', 'Saved.'); }
  catch (x) { say('session-error', x.message); }
});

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
    when.textContent = t('made {0}', new Date(k.created).toLocaleDateString(document.documentElement.lang));
    text.append(when);
    const remove = document.createElement('button');
    remove.textContent = t('Remove');
    remove.setAttribute('aria-label', t('Remove the key {0}', k.name));
    remove.addEventListener('click', async () => {
      if (!confirm(t('Remove the key "{0}"? Net Labs on that PC can\'t manage this filter after.', k.name))) return;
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

const loadSettings = () => Promise.all([loadKeys(), loadEncrypted(), loadDhcp(), loadNotify(), loadAccess(), loadFollow(), loadAcme(), loadIpv6()]);

// ---------------- Page scripts: styles and scripts sent to the home's browsers ----------------

let scriptEdited = null;   // the one in the form, when it is being changed; null: a new one
let scriptProfiles = [];   // {id, name}, the home first

async function loadScripts() {
  const [d, p] = await Promise.all([call('GET', '/scripts'), call('GET', '/profiles')]);
  scriptProfiles = [{ id: 'home', name: t('The home (devices in no profile)') }, ...p.profiles.map(x => ({ id: x.id, name: x.name }))];
  say('scripts-key', d.key);
  $('scripts-empty').hidden = d.scripts.length > 0;
  const whom = s => s.profiles.length ? s.profiles.map(id => scriptProfiles.find(x => x.id === id)?.name ?? id).join(', ') : t('Every device');
  $('scripts').replaceChildren(...d.scripts.map(s => {
    const li = el('li'), text = el('span'), name = el('b'), about = el('small');
    name.textContent = s.name;
    const sites = s.sites ? s.sites.split('\n').join(', ') : t("its own @match lines");
    about.textContent = `${s.kind === 'style' ? t('Style') : t('Script')} · ${sites} · ${whom(s)}`;
    text.append(name, about);
    const on = el('label', null, 'check'), box = el('input');
    box.type = 'checkbox'; box.checked = s.enabled;
    box.setAttribute('aria-label', t('Send {0}', s.name));
    box.addEventListener('change', async () => {
      try { await call('PUT', '/scripts/' + s.id, { ...s, enabled: box.checked }); } catch (x) { say('script-error', x.message); }
      loadScripts();
    });
    on.append(box, ' ', t('Sent'));
    const edit = el('button', 'Change');
    edit.addEventListener('click', () => editScript(s));
    const remove = el('button', 'Remove');
    remove.setAttribute('aria-label', t('Remove {0}', s.name));
    remove.addEventListener('click', async () => {
      if (!confirm(t('Remove "{0}"? The browsers stop running it within minutes.', s.name))) return;
      try { await call('DELETE', '/scripts/' + s.id); } catch (x) { say('script-error', x.message); }
      if (scriptEdited === s.id) editScript(null);
      loadScripts();
    });
    const buttons = el('div', null, 'row'); buttons.append(on, edit, remove);
    li.append(text, buttons);
    return li;
  }));
  if (scriptEdited === null) fillScriptProfiles([]);
}

function fillScriptProfiles(picked) {
  $('script-all').checked = picked.length === 0;
  $('script-profiles').hidden = picked.length === 0;
  $('script-profiles').replaceChildren(...scriptProfiles.map(p => {
    const label = el('label', null, 'check'), box = el('input');
    box.type = 'checkbox'; box.value = p.id; box.checked = picked.includes(p.id);
    label.append(box, ' ', p.name);
    return label;
  }));
}

// The form filled with one to change, or emptied for a new one.
function editScript(s) {
  scriptEdited = s?.id ?? null;
  say('script-error'); say('script-ok');
  say('script-title', s ? 'Change it' : 'Add a style or a script');
  say('script-save', s ? 'Save it' : 'Add it');
  $('script-cancel').hidden = !s;
  $('script-kind').value = s?.kind ?? 'style';
  $('script-name').value = s?.name ?? '';
  $('script-sites').value = s?.sites ?? '';
  $('script-code').value = s?.code ?? '';
  fillScriptProfiles(s?.profiles ?? []);
  if (s) $('script-form').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

$('script-all').addEventListener('change', () => { $('script-profiles').hidden = $('script-all').checked; });
$('script-cancel').addEventListener('click', () => editScript(null));
$('script-form').addEventListener('submit', async e => {
  e.preventDefault(); say('script-error'); say('script-ok');
  const profiles = $('script-all').checked ? [] : [...$('script-profiles').querySelectorAll('input:checked')].map(b => b.value);
  if (!$('script-all').checked && !profiles.length) { say('script-error', 'Pick the profiles it is for, or Every device.'); return; }
  const body = { kind: $('script-kind').value, name: $('script-name').value, sites: $('script-sites').value, code: $('script-code').value, profiles, enabled: true };
  try {
    const was = scriptEdited;
    const r = was ? await call('PUT', '/scripts/' + was, body) : await call('POST', '/scripts', body);
    editScript(null);
    say('script-ok', was ? t('Saved {0}. The browsers take it within minutes.', r.name) : t('Added {0}. The browsers take it within minutes.', r.name));
    loadScripts();
  } catch (x) { say('script-error', x.message); }
});

// ---------------- Let's Encrypt ----------------

let acmeTimer;
async function loadAcme() {
  const a = await call('GET', '/acme');
  for (const [id, v] of [['acme-domain', a.domain], ['acme-email', a.email]]) if (document.activeElement !== $(id)) $(id).value = v;
  $('acme-proof').value = a.proof; $('acme-token-row').hidden = a.proof === 'http';
  say('acme-token-note', a.tokenSet && a.proof !== 'http' ? 'A token is kept. It is never shown again: leave this empty to keep it.' : '');
  $('acme-off').hidden = !a.domain;
  if (a.domain) $('acme').open = true;
  say('acme-state', a.state || (a.domain ? '' : 'Off.'));
  $('acme-state').classList.toggle('bad', !!a.state && a.state.startsWith('No certificate'));
  clearTimeout(acmeTimer);
  if (a.working) acmeTimer = setTimeout(() => { loadAcme(); loadEncrypted(); }, 3000);
}
$('acme-proof').addEventListener('change', () => { $('acme-token-row').hidden = $('acme-proof').value === 'http'; });
async function acmeSave(body) {
  say('acme-error');
  try { await call('PUT', '/acme', body); $('acme-token').value = ''; } catch (x) { say('acme-error', x.message); }
  setTimeout(loadAcme, 500);
}
$('acme-save').addEventListener('click', () => acmeSave({ domain: $('acme-domain').value, email: $('acme-email').value, proof: $('acme-proof').value, token: $('acme-token').value, agree: $('acme-agree').checked }));
$('acme-off').addEventListener('click', () => acmeSave({ domain: '' }));

// ---------------- IPv6 ----------------

async function loadIpv6() {
  const v = await call('GET', '/ipv6');
  $('ipv6-on').checked = v.on; say('ipv6-state', v.state || '');
}
$('ipv6-on').addEventListener('change', async () => {
  say('ipv6-error');
  try { await call('PUT', '/ipv6', { on: $('ipv6-on').checked }); } catch (x) { say('ipv6-error', x.message); }
  loadIpv6();
});

// ---------------- A second server ----------------

async function loadFollow() {
  const f = await call('GET', '/follow');
  if (document.activeElement !== $('fl-url')) $('fl-url').value = f.url;
  say('fl-note', f.keySet ? 'A key is kept. It is never shown again: leave this empty to keep it.' : '');
  $('fl-stop').hidden = !f.url;
  $('fl-state').classList.toggle('bad', !!f.error);
  say('fl-state', !f.url ? 'This server keeps its own settings.' : f.error || (f.at ? t('Following {0}: settings taken at {1}.', f.url, new Date(f.at).toLocaleTimeString(document.documentElement.lang)) : t('Following {0}.', f.url)));
}
async function follow(url, key) {
  say('fl-error');
  try { await call('PUT', '/follow', { url, key }); $('fl-key').value = ''; } catch (x) { say('fl-error', x.message); }
  loadFollow();
}
$('follow-form').addEventListener('submit', e => { e.preventDefault(); follow($('fl-url').value, $('fl-key').value); });
$('fl-stop').addEventListener('click', () => follow('', ''));

// ---------------- Two-step sign-in; who may ask and what is kept ----------------

async function loadAccess() {
  const a = await call('GET', '/access');
  $('ac-allowed').value = a.allowed; $('ac-blocked').value = a.blocked; $('ac-stats').value = String(a.statsDays); $('ac-anon').checked = a.anonymize;
  $('ac-https').value = a.httpsPort;
  say('ac-https-note', '0 for none. It uses the certificate set under Encrypted DNS, and applies when Net Labs Home starts again.'
    + (a.httpsPort ? (a.httpsNow ? ' It is on now.' : ' It is not on now: started before the port was set, or the certificate does not read.') : ''));
  $('session-days').value = String(a.sessionDays);
  say('totp-state', a.twoStep ? 'On: signing in asks for a code too.' : 'Off: the password alone signs in.');
  $('totp-start').hidden = a.twoStep; $('totp-off-form').hidden = !a.twoStep; $('totp-new').hidden = true;
  $('login-code-row').hidden = !a.twoStep; $('login-code').required = a.twoStep;
}

$('access-form').addEventListener('submit', async e => {
  e.preventDefault(); say('ac-error'); say('ac-ok');
  try {
    await call('PUT', '/access', { allowed: $('ac-allowed').value, blocked: $('ac-blocked').value, statsDays: Number($('ac-stats').value), anonymize: $('ac-anon').checked, httpsPort: Number($('ac-https').value) || 0 });
    say('ac-ok', 'Saved.'); loadAccess();
  } catch (x) { say('ac-error', x.message); }
});

$('totp-start').addEventListener('click', async () => {
  say('totp-error');
  try {
    const t = await call('POST', '/totp/start');
    say('totp-secret', t.secret); $('totp-uri').href = t.uri; $('totp-new').hidden = false; $('totp-start').hidden = true; $('totp-code').focus();
  } catch (x) { say('totp-error', x.message); }
});
$('totp-form').addEventListener('submit', async e => {
  e.preventDefault(); say('totp-error');
  try { await call('POST', '/totp/confirm', { code: $('totp-code').value }); $('totp-code').value = ''; loadAccess(); } catch (x) { say('totp-error', x.message); }
});
$('totp-off-form').addEventListener('submit', async e => {
  e.preventDefault(); say('totp-error');
  try { await call('POST', '/totp/off', { password: $('totp-off-password').value }); $('totp-off-password').value = ''; loadAccess(); } catch (x) { say('totp-error', x.message); }
});

// ---------------- Notifications ----------------

async function loadNotify() {
  const [n, p] = await Promise.all([call('GET', '/notify'), call('GET', '/profiles')]);
  for (const [id, value] of [['nt-webhook', n.webhook], ['nt-host', n.smtpHost], ['nt-port', n.smtpPort], ['nt-user', n.smtpUser], ['nt-from', n.from], ['nt-to', n.to]])
    if (document.activeElement !== $(id)) $(id).value = value;
  say('nt-password-note', n.passwordSet ? 'A password is kept. It is never shown again: leave it empty to keep it.' : '');
  $('nt-new').checked = n.newDevices; $('nt-requests').checked = n.requests; $('nt-digest').checked = n.digest;
  $('nt-quarantine').replaceChildren(option('', "no profile: it follows the home's settings"), ...p.profiles.map(x => option(x.id, t('the profile {0}', x.name))));
  $('nt-quarantine').value = n.quarantine || '';
  for (const h of document.querySelectorAll('.here')) h.textContent = location.host;
  if (n.lastError) say('nt-error', 'The last message was not sent. ' + n.lastError);
}

const notifyBody = () => ({ webhook: $('nt-webhook').value, smtpHost: $('nt-host').value, smtpPort: Number($('nt-port').value) || 587, smtpUser: $('nt-user').value, smtpPassword: $('nt-password').value,
  from: $('nt-from').value, to: $('nt-to').value, newDevices: $('nt-new').checked, requests: $('nt-requests').checked, digest: $('nt-digest').checked, quarantine: $('nt-quarantine').value || null });

$('notify-form').addEventListener('submit', async e => {
  e.preventDefault(); say('nt-error'); say('nt-ok');
  try { await call('PUT', '/notify', notifyBody()); $('nt-password').value = ''; say('nt-ok', 'Saved.'); loadNotify(); } catch (x) { say('nt-error', x.message); }
});
$('nt-test').addEventListener('click', async () => {
  say('nt-error'); say('nt-ok', 'Sending…');
  try { await call('PUT', '/notify', notifyBody()); $('nt-password').value = ''; await call('POST', '/notify/test'); say('nt-ok', 'Sent. Look where your word goes.'); }
  catch (x) { say('nt-ok'); say('nt-error', x.message); }
});

// ---------------- Encrypted DNS ----------------

// A QR code of a short text (byte mode, error correction M, versions 1 to 10: up to 213 bytes), as an SVG, after
// ISO/IEC 18004 and Nayuki's reference implementation. For the phone to open its profile without typing the address.
function qr(text) {
  const data = [...new TextEncoder().encode(text)];
  // per version: all codewords, error correction codewords per block, blocks
  const V = [null, [26, 10, 1], [44, 16, 1], [70, 26, 1], [100, 18, 2], [134, 24, 2], [172, 16, 4], [196, 18, 4], [242, 22, 4], [292, 22, 5], [346, 26, 5]];
  const ALIGN = [null, [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];
  let ver = 1;
  for (; ver <= 10; ver++) { const [total, ec, blocks] = V[ver]; if (4 + (ver < 10 ? 8 : 16) + 8 * data.length <= (total - ec * blocks) * 8) break; }
  if (ver > 10) throw new Error('Too long for a QR code here');
  const [total, ecLen, blocks] = V[ver], capacity = total - ecLen * blocks, size = ver * 4 + 17;

  // the bits: mode, length, bytes, terminator, padding
  const bits = [];
  const put = (v, n) => { for (let i = n - 1; i >= 0; i--) bits.push((v >>> i) & 1); };
  put(4, 4); put(data.length, ver < 10 ? 8 : 16); for (const b of data) put(b, 8);
  put(0, Math.min(4, capacity * 8 - bits.length)); while (bits.length % 8) bits.push(0);
  const words = []; for (let i = 0; i < bits.length; i += 8) words.push(bits.slice(i, i + 8).reduce((a, b) => a << 1 | b, 0));
  for (let pad = 0xEC; words.length < capacity; pad ^= 0xEC ^ 0x11) words.push(pad);

  // Reed-Solomon over GF(256), per block, then the blocks interleaved
  const mul = (x, y) => { let z = 0; for (let i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11D); z ^= ((y >>> i) & 1) * x; } return z; };
  const divisor = new Array(ecLen).fill(0); divisor[ecLen - 1] = 1;
  for (let i = 0, root = 1; i < ecLen; i++, root = mul(root, 2))
    for (let j = 0; j < ecLen; j++) { divisor[j] = mul(divisor[j], root); if (j + 1 < ecLen) divisor[j] ^= divisor[j + 1]; }
  const ecOf = block => { const r = new Array(ecLen).fill(0); for (const b of block) { const f = b ^ r.shift(); r.push(0); for (let i = 0; i < ecLen; i++) r[i] ^= mul(divisor[i], f); } return r; };
  const shortLen = Math.floor(total / blocks), shorts = blocks - total % blocks, parts = [];
  for (let i = 0, at = 0; i < blocks; i++) {
    const block = words.slice(at, at += shortLen - ecLen + (i < shorts ? 0 : 1));
    parts.push([...block, ...(i < shorts ? [0] : []), ...ecOf(block)]);   // a short block gets a place holder, skipped below
  }
  const codewords = [];
  for (let i = 0; i <= shortLen; i++) parts.forEach((p, j) => { if (i !== shortLen - ecLen || j >= shorts) if (i < p.length) codewords.push(p[i]); });

  // the fixed patterns
  const dark = [...Array(size)].map(() => new Array(size).fill(false)), fixed = [...Array(size)].map(() => new Array(size).fill(false));
  const set = (x, y, d) => { dark[y][x] = d; fixed[y][x] = true; };
  for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]])
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const x = cx + dx, y = cy + dy, d = Math.max(Math.abs(dx), Math.abs(dy));
      if (x >= 0 && x < size && y >= 0 && y < size) set(x, y, d !== 2 && d !== 4);
    }
  const al = ALIGN[ver], last = al.length - 1;
  al.forEach((x, i) => al.forEach((y, j) => {
    if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) return;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(x + dx, y + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
  }));
  const format = mask => {
    const d = mask;   // level M is 00
    let r = d; for (let i = 0; i < 10; i++) r = (r << 1) ^ ((r >>> 9) * 0x537);
    const b = ((d << 10) | r) ^ 0x5412, bit = i => ((b >>> i) & 1) === 1;
    for (let i = 0; i <= 5; i++) set(8, i, bit(i));
    set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8));
    for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
    set(8, size - 8, true);
  };
  format(0);
  if (ver >= 7) {
    let r = ver; for (let i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1F25);
    const b = (ver << 12) | r;
    for (let i = 0; i < 18; i++) { const d = ((b >>> i) & 1) === 1, a = size - 11 + i % 3, c = Math.floor(i / 3); set(a, c, d); set(c, a, d); }
  }

  // the codewords, two columns at a time, up and down from the right
  for (let right = size - 1, i = 0; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let v = 0; v < size; v++) for (let j = 0; j < 2; j++) {
      const x = right - j, y = ((right + 1) & 2) === 0 ? size - 1 - v : v;
      if (!fixed[y][x] && i < codewords.length * 8) { dark[y][x] = ((codewords[i >>> 3] >>> (7 - (i & 7))) & 1) === 1; i++; }
    }
  }

  // the mask that leaves the fewest look-alikes of the fixed patterns
  const MASKS = [(x, y) => (x + y) % 2, (x, y) => y % 2, x => x % 3, (x, y) => (x + y) % 3, (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2,
    (x, y) => x * y % 2 + x * y % 3, (x, y) => (x * y % 2 + x * y % 3) % 2, (x, y) => ((x + y) % 2 + x * y % 3) % 2];
  const flip = m => { for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) if (!fixed[y][x] && MASKS[m](x, y) === 0) dark[y][x] = !dark[y][x]; };
  const penalty = () => {
    let p = 0, darks = 0;
    const line = get => {
      let run = 1;
      for (let i = 1; i <= size; i++) {
        if (i < size && get(i) === get(i - 1)) run++;
        else { if (run >= 5) p += run - 2; run = 1; }
      }
      for (let i = 0; i + 11 <= size; i++) {
        const s = Array.from({ length: 11 }, (_, k) => get(i + k) ? 1 : 0).join('');
        if (s === '10111010000' || s === '00001011101') p += 40;
      }
    };
    for (let k = 0; k < size; k++) { line(i => dark[k][i]); line(i => dark[i][k]); }
    for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
      if (dark[y][x]) darks++;
      if (x < size - 1 && y < size - 1 && dark[y][x] === dark[y][x + 1] && dark[y][x] === dark[y + 1][x] && dark[y][x] === dark[y + 1][x + 1]) p += 3;
    }
    return p + Math.floor(Math.abs(darks * 20 - size * size * 10) / (size * size)) * 10;
  };
  let best = 0, least = Infinity;
  for (let m = 0; m < 8; m++) { flip(m); format(m); const p = penalty(); if (p < least) { least = p; best = m; } flip(m); }
  flip(best); format(best);

  const ns = 'http://www.w3.org/2000/svg', svg = document.createElementNS(ns, 'svg'), path = document.createElementNS(ns, 'path');
  svg.setAttribute('viewBox', `-4 -4 ${size + 8} ${size + 8}`); svg.setAttribute('class', 'qr'); svg.setAttribute('role', 'img');
  let d = '';
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) if (dark[y][x]) d += `M${x} ${y}h1v1h-1z`;
  path.setAttribute('d', d); svg.append(path);
  qr.matrix = dark; qr.fixed = fixed;   // for the checks
  return svg;
}

// A button that shows, under it, a QR code of the address of an Apple profile, and the link itself.
function appleQr(address, label) {
  const wrap = el('div', null, 'qr-box');
  const b = el('button', 'iPhone, iPad, Mac: QR code'); b.type = 'button'; b.setAttribute('aria-label', t('{0}: show the QR code', label)); b.setAttribute('aria-expanded', 'false');
  const shown = el('div', null, 'qr-shown'); shown.hidden = true;
  b.addEventListener('click', () => {
    if (!shown.childElementCount) {
      const code = qr(address); code.setAttribute('aria-label', t('QR code of {0}', address));
      const link = el('a', address); link.href = address;
      shown.append(code, el('small', 'Scan it with the camera, open the profile, then install it in Settings → General → VPN & Device Management.'), link);
    }
    shown.hidden = !shown.hidden; b.setAttribute('aria-expanded', String(!shown.hidden));
  });
  wrap.append(b, shown);
  return wrap;
}

async function loadEncrypted() {
  const [e, p] = await Promise.all([call('GET', '/encrypted'), call('GET', '/profiles')]);
  const profileNames = new Map(p.profiles.map(x => [x.id, x.name]));
  $('away-profile').replaceChildren(option('', "The home's settings"), ...p.profiles.map(x => option(x.id, t('{0}\'s settings', x.name))));
  $('enc-on').checked = e.enabled;
  if (document.activeElement !== $('enc-cert')) $('enc-cert').value = e.certificate;
  if (document.activeElement !== $('enc-key')) $('enc-key').value = e.key;
  say('enc-key-note', e.keySet && !e.key ? 'A key is kept. It is never shown again: leave this empty to keep it, or paste another.' : '');
  $('enc-tls').value = e.tlsPort; $('enc-https').value = e.httpsPort;
  const name = (e.names[0] || '').replace(/^\*\./, ''), port = e.httpsPort === 443 ? '' : ':' + e.httpsPort;
  $('enc-state').classList.toggle('bad', e.enabled && !e.running);
  say('enc-state', !e.enabled ? '' : !e.running ? (e.error || 'Not running.')
    : t('Running for {0}; the certificate ends on {1}. Android\'s Private DNS: {2}{3}. Browsers: https://{4}{5}/dns-query', e.names.join(', '), new Date(e.expires).toLocaleDateString(document.documentElement.lang), name, e.tlsPort === 853 ? '' : t(' (only on port 853)'), name, port));
  $('enc-apple').replaceChildren(...(e.running ? [appleQr(location.origin + '/apple', "The home's profile")] : []));
  $('away-card').hidden = !e.running;
  $('away').replaceChildren(...e.away.map(d => {
    const li = el('li');
    const text = el('span'); text.append(el('b', d.name + (d.profile ? ` · ${profileNames.get(d.profile) || 'a profile'}` : '')), el('small', `https://${name}${port}/dns-query/${d.token}`), el('small', t('DNS over TLS: {0}.{1}', d.token, name)));
    const remove = el('button', 'Remove'); remove.type = 'button'; remove.setAttribute('aria-label', t('Remove the device {0}', d.name));
    remove.addEventListener('click', async () => {
      if (!confirm(t('Remove "{0}"? Its address stops answering.', d.name))) return;
      try { await call('DELETE', '/encrypted/away/' + encodeURIComponent(d.name)); loadEncrypted(); } catch (x) { say('away-error', x.message); }
    });
    text.append(appleQr(location.origin + '/apple/' + d.token, d.name));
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
  for (const [id, value] of [['dhcp-from', d.from], ['dhcp-to', d.to], ['dhcp-router', d.router], ['dhcp-fixed', d.fixed], ['dhcp-second', d.secondDns || '']])
    if (document.activeElement !== $(id)) $(id).value = value;
  $('dhcp-hours').value = String(d.leaseHours);
  $('dhcp-state').classList.toggle('bad', d.enabled && !d.running);
  say('dhcp-state', d.running ? t('Running on {0}\'s network; devices are sent to the router {1} and ask this filter for names.', d.server, d.routerInUse) : d.enabled ? (d.error || 'Not running.') : '');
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
      leaseHours: Number($('dhcp-hours').value), fixed: $('dhcp-fixed').value, secondDns: $('dhcp-second').value.trim() });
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
  // a backup with the history is a .zip (it starts with PK), sent as it is
  if (new TextDecoder().decode(await file.slice(0, 2).arrayBuffer()) === 'PK') {
    if (!confirm(t('Put the settings and the history of {0} in place of these? The lists, rules, records, upstream servers, device names, query log and statistics here are replaced.', file.name))) return;
    say('restore-ok', 'Restoring…');
    try {
      const r = await fetch('/api/v1/restore/history', { method: 'POST', credentials: 'same-origin', headers: { 'X-Requested-With': 'netlabs-home', 'Content-Type': 'application/zip' }, body: file });
      if (r.status === 401) { showLogin(); throw new Error('Signed out.'); }
      if (!r.ok) throw new Error((await r.json().catch(() => null))?.error || t('The server answered {0}.', r.status));
      say('restore-ok', 'Restored, with the history. Lists not on this server yet are being downloaded.');
    } catch (x) { say('restore-ok'); say('restore-error', x.message); }
    return;
  }
  let backup;
  try { backup = JSON.parse(await file.text()); } catch { say('restore-error', t('{0} isn\'t a Net Labs Home backup.', file.name)); return; }
  if (!confirm(t('Put the settings of {0} in place of these? The lists, rules, records, upstream servers and device names here are replaced.', file.name))) return;
  try { await call('POST', '/restore', backup); say('restore-ok', 'Restored. Lists not on this server yet are being downloaded.'); }
  catch (x) { say('restore-error', x.message); }
});

$('import').addEventListener('click', () => $('import-file').click());
$('import-file').addEventListener('change', async () => {
  const file = $('import-file').files[0];
  $('import-file').value = '';
  say('restore-error'); say('restore-ok'); $('import-said').replaceChildren();
  if (!file) return;
  if (!confirm(t('Add the settings of {0} to the ones here?', file.name))) return;
  try {
    const r = await call('POST', '/import/adguard', { text: await file.text() });
    $('import-said').replaceChildren(...r.said.map(line => el('li', line)));
    say('restore-ok', 'Imported. Lists not on this server yet are being downloaded.');
  } catch (x) { say('restore-error', x.message); }
});

// The language: the browser's, or the one picked here (kept in this browser), the page read again in it.
$('language').replaceChildren(...Object.entries(LANGS).map(([code, name]) => { const o = document.createElement('option'); o.value = code; o.textContent = name; return o; }));
$('language').value = lang;
$('language').addEventListener('change', () => {
  try { localStorage.setItem('lang', $('language').value); } catch { /* storage off: this time only */ }
  location.reload();
});

langReady.then(() => { translatePage(document.body); return start(); }).catch(x => { document.body.textContent = 'Net Labs Home: ' + t(x.message); });

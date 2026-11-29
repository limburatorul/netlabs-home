// Net Labs Home's screenshots for the site, from a running demo (demo.sh), with Chrome and nothing else to install:
//
//   NLH_PASSWORD=<the demo's password> node shots.mjs <out folder> [http://127.0.0.1:3999] [path to chrome]
//
// 1320 x 880 each, as the site's other screenshots; the dark look, and the Dashboard in the light one too.
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const out = process.argv[2], base = process.argv[3] || 'http://127.0.0.1:3999';
const chromePath = process.argv[4] || 'C:/Program Files/Google/Chrome/Application/chrome.exe';
const password = process.env.NLH_PASSWORD;
if (!out || !password) { console.error('usage: NLH_PASSWORD=… node shots.mjs <out folder> [address] [chrome]'); process.exit(1); }
mkdirSync(out, { recursive: true });

const profile = mkdtempSync(join(tmpdir(), 'nlh-shots-'));
const chrome = spawn(chromePath, ['--headless=new', '--remote-debugging-port=9333', `--user-data-dir=${profile}`, '--window-size=1320,880',
  '--hide-scrollbars', '--force-device-scale-factor=1', '--no-first-run', 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));

let target;
for (let i = 0; i < 50 && !target; i++) {
  await sleep(200);
  try { target = (await (await fetch('http://127.0.0.1:9333/json/list')).json()).find(t => t.type === 'page'); } catch { /* not up yet */ }
}
if (!target) { chrome.kill(); throw new Error('Chrome did not start'); }
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise(r => ws.addEventListener('open', r));
let next = 0; const waiting = new Map();
ws.addEventListener('message', e => { const m = JSON.parse(e.data); if (m.id && waiting.has(m.id)) { waiting.get(m.id)(m); waiting.delete(m.id); } });
const send = (method, params = {}) => new Promise(r => { const id = ++next; waiting.set(id, r); ws.send(JSON.stringify({ id, method, params })); });
const run = async js => {
  const r = await send('Runtime.evaluate', { expression: `(async () => { ${js} })()`, awaitPromise: true, returnByValue: true });
  if (r.result?.exceptionDetails) throw new Error(r.result.exceptionDetails.exception?.description || 'the page threw');
  return r.result?.result?.value;
};
const look = scheme => send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: scheme }] });
async function shot(name) {
  await sleep(700);
  const r = await send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(out, name + '.png'), Buffer.from(r.result.data, 'base64'));
  console.log(name);
}
async function page(hash, js = '') {
  await run(`location.hash = ${JSON.stringify(hash)}; window.scrollTo(0, 0);`);
  await sleep(900);
  if (js) await run(js);
}

try {
  await send('Emulation.setDeviceMetricsOverride', { width: 1320, height: 880, deviceScaleFactor: 1, mobile: false });
  await look('dark');
  await send('Page.navigate', { url: base + '/' });
  await sleep(1500);
  const ok = await run(`const r = await fetch('/api/v1/login', { method: 'POST', headers: { 'X-Requested-With': 'netlabs-home', 'Content-Type': 'application/json' }, body: JSON.stringify({ password: ${JSON.stringify(password)} }) }); return r.ok;`);
  if (!ok) throw new Error('could not sign in to the demo');
  await send('Page.reload');   // the same page again, signed in now
  await sleep(2000);

  const week = `document.querySelector('[data-days="7"]').click(); await new Promise(r => setTimeout(r, 900));`;
  await page('#dashboard', week); await shot('home-dashboard');
  await run(`document.querySelector('#page-dashboard .grid2').scrollIntoView({ block: 'start' }); window.scrollBy(0, -24);`); await shot('home-statistics');
  await look('light'); await page('#dashboard', week); await shot('home-dashboard-light'); await look('dark');

  const kids = `for (let i = 0; i < 40 && ![...document.getElementById('policy-for').options].some(o => o.textContent === 'Kids'); i++) await new Promise(r => setTimeout(r, 150));
    const s = document.getElementById('policy-for'); s.value = [...s.options].find(o => o.textContent === 'Kids').value; s.dispatchEvent(new Event('change')); await new Promise(r => setTimeout(r, 1200));`;
  await page('#services', kids); await shot('home-profile');
  await run(`document.getElementById('services').scrollIntoView({ block: 'start' }); window.scrollBy(0, -70);`); await shot('home-services');

  await page('#filters'); await shot('home-filters');
  await page('#filters', `document.getElementById('tab-rules').click(); document.getElementById('check-name').value = 'www.tiktok.com';
    for (let i = 0; i < 40 && document.getElementById('check-device').options.length < 2; i++) await new Promise(r => setTimeout(r, 150));
    const d = document.getElementById('check-device'); d.value = [...d.options].find(o => o.textContent.includes('tablet')).value;
    document.querySelector('#check-form button').click(); await new Promise(r => setTimeout(r, 900));
    document.getElementById('check-form').scrollIntoView({ block: 'end' }); window.scrollBy(0, 30);`);
  await shot('home-rules');

  await page('#log'); await shot('home-log');
  await page('#clients'); await shot('home-clients');
  await page('#settings', `document.getElementById('enc-form').scrollIntoView({ block: 'start' }); window.scrollBy(0, -24);`); await shot('home-settings');
} finally {
  ws.close(); chrome.kill();
  await sleep(500);
  try { rmSync(profile, { recursive: true, force: true }); } catch { /* Chrome still letting go of it */ }
}

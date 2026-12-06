// The English texts of Net Labs Home's pages, the keys of the translations in home/wwwroot/lang/<code>.json:
// the pages' own texts (as the browser splits them: a text between two tags is one), their labels and placeholders,
// the page script's texts, and the server's messages that hold no values. Prints them as JSON; with --check, says
// which keys each translation lacks or has left over.
//   node home/packaging/strings.js > strings.json        node home/packaging/strings.js --check
'use strict';
const fs = require('fs'), path = require('path');
const www = path.join(__dirname, '..', 'wwwroot'), home = path.join(__dirname, '..');
const keys = new Set();
// not a {{value}} the server puts in the page for blocked names: that page's script says those sentences through t()
// nor a command shown to be copied (claude mcp add --transport…) or a bare site name (youtube.com): the same in every language
const add = s => { s = s.replace(/\s+/g, ' ').trim(); if (/[A-Za-z]{2}/.test(s) && !/^(https?:|\/|#|\.)/.test(s) && !/ --\w/.test(s) && !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(s) && !s.includes('{{')) keys.add(s); };
const decode = s => s.replace(/&#(\d+);/g, (_, n) => String.fromCharCode(+n)).replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&');

// the pages: every text between tags, and the attributes the page translates
for (const page of ['index.html', 'ask.html', 'blocked.html']) {
  const html = fs.readFileSync(path.join(www, page), 'utf8').replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>|<!--[\s\S]*?-->/g, '');
  for (const m of html.matchAll(/>([^<]+)</g)) add(decode(m[1]));
  for (const m of html.matchAll(/\s(?:placeholder|aria-label|title|data-title)="([^"]*)"/g)) add(decode(m[1]));
}
// the scripts: what goes through t() (literal keys), and the literal texts given to el(), say(), option()
for (const script of ['app.js', 'ask.js', 'blocked.js']) {
  // without comments: an apostrophe in one would be taken for the start of a string
  const js = fs.readFileSync(path.join(www, script), 'utf8').replace(/^\s*\/\/.*$/gm, '').replace(/\s{2,}\/\/ .*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');
  const literal = String.raw`'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"`;
  const unescape = s => s.replace(/\\(.)/g, '$1');
  for (const m of js.matchAll(new RegExp(String.raw`\bt\((?:${literal})`, 'g'))) add(unescape(m[1] ?? m[2]));
  for (const m of js.matchAll(new RegExp(String.raw`\b(?:el\('\w+'|say\('[\w-]+'|option\([^,()]+)\s*,\s*(?:${literal})`, 'g'))) add(unescape(m[1] ?? m[2]));
  // literals chosen in a ternary or a list and handed on as text: two words or more, starting with a capital
  for (const m of js.matchAll(new RegExp(literal, 'g'))) { const s = unescape(m[1] ?? m[2] ?? ''); if (/^[A-Z][a-z]*\S*(?: \S+)+/.test(s) && !/[=<>{}]|\$\{/.test(s)) add(s); }
}
// the server: messages without values in them (not $"…"), as the page shows them through t()
// (not Mcp.cs and Up.cs: they speak to a model and to a terminal, in English)
// (and PageCode.cs, shared with Net Labs on a PC: what is wrong with a page script, which Home's page shows too; what
// follows its PageCode class is Net Labs' own store, whose messages Home never gives)
for (const file of [...fs.readdirSync(home).filter(f => f.endsWith('.cs') && f !== 'Mcp.cs' && f !== 'Up.cs'), '../src/NetLabs/PageCode.cs']) {
  const cs = fs.readFileSync(path.join(home, file), 'utf8').split('class KeptScript')[0].split('\n').filter(l => !/Console\.Write|^\s*\/\/|\/\/\/|LogicalName/.test(l)).join('\n');
  for (const m of cs.matchAll(/(?<![$@\w])"((?:[^"\\]|\\.)*)"/g)) {
    const s = m[1].replace(/\\"/g, '"');
    if (/^[A-Z][^\s]*(?: [^\s]+){1,}/.test(s) && !/[{}]|^[A-Z]+[_-]|\.(json|pem|txt|cs)\b/.test(s)) add(s);
  }
}
// a few one-word texts the patterns above can't tell from code
for (const w of ['Dashboard', 'Filters', 'Clients', 'Settings', 'Remove', 'Name', 'Rename', 'Save', 'Add', 'Never', 'never', 'Blocked', 'Allowed', 'Asked', 'Refresh', 'On', 'Off'])
  keys.add(w);

const sorted = [...keys].sort((a, b) => a.localeCompare(b, 'en'));
if (process.argv.includes('--check')) {
  for (const file of fs.readdirSync(path.join(www, 'lang')).filter(f => f.endsWith('.json'))) {
    const words = JSON.parse(fs.readFileSync(path.join(www, 'lang', file), 'utf8'));
    const missing = sorted.filter(k => !(k in words)), extra = Object.keys(words).filter(k => k !== '_language' && !keys.has(k));
    const placeholders = Object.entries(words).filter(([k, v]) => k !== '_language' && (k.match(/\{\d+\}/g) || []).sort().join() !== (v.match(/\{\d+\}/g) || []).sort().join()).map(([k]) => k);
    console.log(`${file}: ${missing.length} missing, ${extra.length} left over, ${placeholders.length} with other {n} than the English` + (placeholders.length ? ': ' + placeholders.slice(0, 3).join(' | ') : ''));
  }
} else process.stdout.write(JSON.stringify(sorted, null, 1) + '\n');

// The pages' language: the one picked in Settings, else the browser's, else English. English is the key of every
// text; a text a language doesn't have stays in English. Read before app.js and ask.js, which wait on langReady.
'use strict';
const LANGS = { en: 'English', de: 'Deutsch', es: 'Español', fr: 'Français', it: 'Italiano', ja: '日本語', pl: 'Polski', ru: 'Русский', tr: 'Türkçe', zh: '简体中文', 'zh-Hant': '繁體中文' };

const lang = (() => {
  let picked = null;
  try { picked = localStorage.getItem('lang'); } catch { /* storage off: the browser's language */ }
  if (picked && LANGS[picked]) return picked;
  for (const l of navigator.languages || [navigator.language || 'en']) {
    const x = l.toLowerCase();
    if (x.startsWith('zh')) return /-(tw|hk|mo|hant)/.test(x) ? 'zh-Hant' : 'zh';   // Taiwan, Hong Kong, Macao: traditional
    if (LANGS[x.slice(0, 2)]) return x.slice(0, 2);
  }
  return 'en';
})();
// the text's language for the browser, so Chinese is drawn with Chinese forms, not Japanese ones
document.documentElement.lang = lang === 'zh' ? 'zh-CN' : lang === 'zh-Hant' ? 'zh-TW' : lang;

let words = {};
const langReady = lang === 'en' ? Promise.resolve()
  // beside this script: /lang/ for the interface, /.netlabs-home/lang/ for the page for blocked names
  : fetch(new URL(`lang/${lang}.json`, document.currentScript.src)).then(r => r.ok ? r.json() : {}).then(w => { words = w; }).catch(() => { /* English, then */ });

/** A text in the page's language; {0}, {1}… are the values after it. */
function t(text, ...values) {
  const w = words[text] ?? text;
  return values.length ? w.replace(/\{(\d+)\}/g, (_, i) => String(values[i] ?? '')) : w;
}

/** The page's own texts: each text, and each placeholder, label and title, put in the page's language. */
function translatePage(root) {
  if (lang === 'en') return;
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    const key = n.nodeValue.replace(/\s+/g, ' ').trim();
    if (key && words[key]) n.nodeValue = n.nodeValue.replace(/\S[\s\S]*\S|\S/, words[key]);
  }
  for (const e of root.querySelectorAll('[placeholder], [aria-label], [title], [data-title]'))
    for (const a of ['placeholder', 'aria-label', 'title', 'data-title']) {
      const v = e.getAttribute(a);
      if (v && words[v]) e.setAttribute(a, words[v]);
    }
  if (words[document.title]) document.title = words[document.title];
}

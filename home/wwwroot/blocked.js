// The page for a blocked name, served under that name (Net Labs Home answered it with its own address): why, and a
// button that asks for it as /ask does, through a path of the same origin. Every text from the server goes in as text.
'use strict';
const $ = id => document.getElementById(id);
const meta = name => document.querySelector(`meta[name="netlabs-home-${name}"]`)?.content || '';

$('ask-form').addEventListener('submit', async e => {
  e.preventDefault();
  $('error').textContent = '';
  $('ask').disabled = true;
  try {
    const r = await fetch('/.netlabs-home/ask', {
      method: 'POST', headers: { 'X-Requested-With': 'netlabs-home', 'Content-Type': 'application/json' }, body: JSON.stringify({ note: $('note').value }),
    });
    const data = await r.json().catch(() => null);
    if (r.status === 429) throw new Error(t('Too many requests. Wait a minute.'));
    if (!r.ok) throw new Error(data?.error || t('The server answered {0}.', r.status));
    $('asked').textContent = t("Asked. You'll be able to open it once it's allowed.");
    $('ask').hidden = true; $('note-label').hidden = true; $('again').hidden = false;
    $('again').focus();
  } catch (x) { $('error').textContent = t(x.message); $('ask').disabled = false; }
});
$('again').addEventListener('click', () => location.reload());

langReady.then(() => {
  translatePage(document.body);
  $('title').textContent = t('{0} is blocked by Net Labs Home', meta('blocked'));
  $('reason').textContent = t(meta('reason'));
});

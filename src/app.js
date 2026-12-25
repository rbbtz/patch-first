import { headline, read } from './core.js';
import { $, day, el, num, plural, swarm } from './kit.js';
import { check } from './live.js';

let sample, now, all = false;
const NS = 'http://www.w3.org/2000/svg';
const pct = (c) => (c === null ? 'no estimate' : c >= 0.995 ? '99% or more' : c >= 0.01 ? `${Math.round(c * 100)}%` : 'under 1%');
const SIZE = { CRITICAL: 1.7, HIGH: 1.3, MODERATE: 1, LOW: 0.75 };
const tone = (f) => (f.attacked ? 'hot' : f.when === 'week' ? 'warm' : '');

function show(f, g) {
  for (const x of $('sky').querySelectorAll('.on')) x.classList.remove('on');
  g?.classList.add('on');
  $('one').replaceChildren(
    el('p', {}, el('b', { text: `${f.name} ${f.version}` })),
    el('p', { text: `${f.about.replace(/\.?$/, '.')} ${f.attacked ? `CISA added it to its attack list on ${day(f.since)}.` : `Chance of an attack in the next 30 days: ${pct(f.chance)}.`} ${f.fix ? `Fixed in ${f.fix}.` : 'No fix listed yet.'}` }),
  );
}
function sky() {
  const svg = $('sky'), W = svg.clientWidth || 900, base = W < 600 ? 6 : W < 1100 ? 10 : 13;
  const x = (c) => { const v = Math.max(0.0001, c ?? 0.0001); return base * 2 + ((Math.log10(v) + 4) / 4) * (W - base * 4); };
  const dots = swarm(now.list.map((f) => ({ f, r: base * (SIZE[f.severity] || 0.9), x: x(f.chance) })), 2.5);
  const top = Math.min(...dots.map((d) => d.y - d.r), -40), end = Math.max(...dots.map((d) => d.y + d.r), 40), H = end - top + 62;
  svg.setAttribute('viewBox', `0 ${top - 6} ${W} ${H}`);
  svg.style.height = `${H}px`;
  const marks = [[0.0001, '0.01%'], [0.001, '0.1%'], [0.01, '1%'], [0.1, '10%'], [1, '100%']].filter((_, i) => W > 500 || i % 2 === 0);
  svg.replaceChildren(
    el('line', { x1: 0, x2: W, y1: end + 14, y2: end + 14 }),
    ...marks.map(([c, t], i) => el('text', { x: x(c), y: end + 36, 'text-anchor': i === 0 ? 'start' : i === marks.length - 1 ? 'end' : 'middle', text: t })),
    ...dots.sort((a, b) => a.x - b.x).map((d) => {
      const g = document.createElementNS(NS, 'g');
      g.setAttribute('class', tone(d.f));
      g.setAttribute('tabindex', '0');
      g.setAttribute('role', 'button');
      g.setAttribute('aria-label', `${d.f.name}, ${d.f.attacked ? 'used in attacks' : pct(d.f.chance)}`);
      g.append(el('circle', { cx: d.x, cy: d.y, r: d.r }));
      g.addEventListener('click', () => show(d.f, g));
      g.addEventListener('pointerenter', (e) => { if (e.pointerType === 'mouse') show(d.f, g); });
      g.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); show(d.f, g); } });
      d.g = g;
      return g;
    }),
  );
  const first = dots.find((d) => d.f === now.list[0]);
  if (first) show(first.f, first.g); else $('one').replaceChildren();
}
const GROUPS = [['tonight', 'Patch tonight', 'Attackers have used these. Severity scores do not matter here.'], ['week', 'Patch this week', 'Nobody has confirmed an attack, but the odds are 10% or higher.'], ['release', 'Next release', 'Real holes with low odds. Fix them on your normal schedule.']];
function lists() {
  $('lists').replaceChildren(...GROUPS.flatMap(([key, title, why]) => {
    const l = now.list.filter((f) => f.when === key);
    if (!l.length) return [];
    const cut = key === 'release' && !all ? l.slice(0, 8) : l;
    return [el('section', { class: `panel group ${key}` }, el('div', {}, el('h2', { text: title }), el('p', { text: `${plural(l.length, 'hole')}. ${why}` })), el('div', {}, el('ol', {}, ...cut.map((f) => el('li', {}, el('b', { text: `${f.name} ${f.version}` }), el('span', { class: 'fix', text: f.fix ? `Go to ${f.fix}` : 'No fix listed' }), el('span', { class: 'odds', text: f.attacked ? 'In use' : pct(f.chance) }), el('p', {}, el('span', { text: `${f.about.replace(/\.?$/, '.')} ` }), el('a', { href: `https://osv.dev/vulnerability/${f.id}`, text: f.cve || f.id }))))), cut.length < l.length ? el('button', { class: 'btn', type: 'button', text: `Show all ${l.length}`, onclick: () => { all = true; lists(); } }) : null))];
  }));
}
function draw(r) { now = r; all = false; $('headline').textContent = headline(r.list); sky(); lists(); }
function start() { $('what').textContent = `The sample is ${sample.name}, a popular open data tool, with the versions it shipped. Read on ${day(sample.read)}.`; draw(sample); }

$('form').addEventListener('submit', async (e) => {
  e.preventDefault();
  let list;
  try { list = read($('file').value); } catch { $('say').textContent = 'That JSON has a mistake in it, so it could not be read.'; return; }
  if (!list.length) { $('say').textContent = 'No packages with exact versions found. Lines like requests==2.25.0 work.'; return; }
  const b = $('form').querySelector('.full');
  b.disabled = true;
  try {
    const r = await check(list.slice(0, 3000), (t) => { $('say').textContent = `${t}.`; });
    $('what').textContent = `Checked ${plural(r.packages, 'package')} just now.`;
    $('say').textContent = `Done. ${plural(r.list.length, 'hole')} in ${plural(r.packages, 'package')}.`;
    draw(r);
    $('headline').scrollIntoView({ block: 'center' });
  } catch (err) { $('say').textContent = navigator.onLine ? `The check stopped. ${err.message}. Try again in a minute.` : 'This needs a connection. The sample still works offline.'; }
  b.disabled = false;
});
$('pick').addEventListener('change', async (e) => { const f = e.target.files[0]; if (f) { $('file').value = await f.text(); $('form').requestSubmit(); } });
$('sample').addEventListener('click', () => { $('say').textContent = ''; $('file').value = ''; start(); });
let w = innerWidth;
addEventListener('resize', () => { if (innerWidth !== w) { w = innerWidth; sky(); } });
sample = await (await fetch('data/sample.json')).json();
start();

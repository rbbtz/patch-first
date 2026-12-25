// Asks three public sources: OSV for the holes, FIRST for the odds, CISA for the attacks.
import { cveOf, fixFor, rank } from './core.js';

const OSV = 'https://api.osv.dev/v1', KEV = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json';
const json = async (url, options) => {
  const r = await fetch(url, options);
  if (!r.ok) throw new Error(`${new URL(url).host} answered ${r.status}`);
  return r.json();
};
export async function pool(list, size, work) {
  const out = new Array(list.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(size, list.length) }, async () => { while (next < list.length) { const i = next++; out[i] = await work(list[i], i); } }));
  return out;
}

export async function check(packages, tell = () => {}) {
  tell('Asking OSV about each package');
  const hits = [];
  for (let i = 0; i < packages.length; i += 500) {
    const part = packages.slice(i, i + 500);
    const { results } = await json(`${OSV}/querybatch`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ queries: part.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })) }) });
    results.forEach((r, k) => { for (const v of r.vulns || []) hits.push({ id: v.id, pkg: part[k] }); });
  }
  const ids = [...new Set(hits.map((h) => h.id))];
  let done = 0;
  const details = new Map(await pool(ids, 12, async (id) => { const d = await json(`${OSV}/vulns/${id}`); tell(`Reading ${++done} of ${ids.length} reports`); return [id, d]; }));
  tell('Checking which ones attackers use');
  const cves = [...new Set([...details.values()].map(cveOf).filter(Boolean))];
  const kev = await json(KEV);
  const attacked = new Map(kev.vulnerabilities.map((v) => [v.cveID, v.dateAdded]));
  const chance = new Map();
  for (let i = 0; i < cves.length; i += 80) for (const e of (await json(`https://api.first.org/data/v1/epss?limit=100&cve=${cves.slice(i, i + 80).join(',')}`)).data) chance.set(e.cve, Number(e.epss));
  const finds = hits.filter((h) => !details.get(h.id).withdrawn).map(({ id, pkg }) => {
    const d = details.get(id), cve = cveOf(d);
    return { id, cve, name: pkg.name, version: pkg.version, severity: d.database_specific?.severity || null, about: (d.summary || (d.details || '').split('\n')[0] || 'No summary').slice(0, 170), fix: fixFor(d, pkg.name, pkg.version), chance: chance.get(cve) ?? null, attacked: attacked.has(cve), since: attacked.get(cve) || null };
  });
  // OSV can hold the same hole twice, once from GitHub and once from PyPI. Keep the richer one and the known fix.
  const fixes = new Map(finds.filter((f) => f.fix).map((f) => [`${f.cve} ${f.name}`, f.fix]));
  return { list: rank(finds.map((f) => ({ ...f, fix: f.fix || fixes.get(`${f.cve} ${f.name}`) || null }))), packages: packages.length, kev: kev.count };
}

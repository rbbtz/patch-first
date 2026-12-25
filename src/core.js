// Reads a dependency file and puts its known vulnerabilities in the order to fix them.
const clean = (v) => String(v).trim().replace(/^[\^~>=v\s]+/, '').split(/[\s,|<]/)[0];

export function read(text) {
  const t = text.trim();
  if (!t) return [];
  const out = new Map();
  const add = (ecosystem, name, version) => {
    if (name && /^\d/.test(version)) out.set(`${ecosystem} ${name} ${version}`, { ecosystem, name, version });
  };
  if (t.startsWith('{')) {
    const j = JSON.parse(t);
    if (j.packages)
      for (const [path, p] of Object.entries(j.packages)) {
        const at = path.lastIndexOf('node_modules/');
        if (at >= 0 && p.version) add('npm', p.name || path.slice(at + 13), p.version);
      }
    else for (const group of ['dependencies', 'devDependencies', 'optionalDependencies'])
      for (const [name, v] of Object.entries(j[group] || {})) add('npm', name, clean(typeof v === 'string' ? v : v.version));
    return [...out.values()];
  }
  for (const line of t.split('\n')) {
    const m = line.match(/^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(?:===?|~=|>=)\s*v?([\w.!+-]+)/);
    if (m) add('PyPI', m[1], m[2]);
  }
  return [...out.values()];
}

export const cveOf = (v) => (v.id.startsWith('CVE-') ? v.id : (v.aliases || []).find((a) => a.startsWith('CVE-')) || null);

const compare = (a, b) => {
  const x = a.split(/[.+-]/), y = b.split(/[.+-]/);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const p = Number.parseInt(x[i] ?? 0, 10) || 0, q = Number.parseInt(y[i] ?? 0, 10) || 0;
    if (p !== q) return p - q;
  }
  return 0;
};

// The lowest release that carries the fix and is not older than the one in use.
export function fixFor(vuln, name, version) {
  const fixes = [];
  for (const a of vuln.affected || []) {
    if (a.package?.name?.toLowerCase() !== name.toLowerCase()) continue;
    for (const r of a.ranges || []) if (r.type !== 'GIT') for (const e of r.events || []) if (e.fixed && compare(e.fixed, version) > 0) fixes.push(e.fixed);
  }
  return fixes.sort(compare)[0] || null;
}

export function rank(finds) {
  const seen = new Map();
  for (const f of finds) {
    const key = `${f.cve || f.id} ${f.name}`;
    const old = seen.get(key);
    if (!old || (!old.severity && f.severity)) seen.set(key, f);
  }
  const when = (f) => (f.attacked ? 'tonight' : f.chance >= 0.1 ? 'week' : 'release');
  const weight = { CRITICAL: 4, HIGH: 3, MODERATE: 2, LOW: 1 };
  return [...seen.values()]
    .map((f) => ({ ...f, when: when(f) }))
    .sort((a, b) => b.attacked - a.attacked || (b.chance ?? -1) - (a.chance ?? -1) || (weight[b.severity] || 0) - (weight[a.severity] || 0) || a.name.localeCompare(b.name));
}

export function headline(list) {
  const n = list.length, hot = list.filter((f) => f.attacked);
  if (!n) return 'No known holes in these versions.';
  if (!hot.length) return n === 1 ? 'One hole. No attacks on record.' : `${n} holes. None on the attack list.`;
  const first = [...new Set(hot.map((f) => f.name))];
  return `${n} ${n === 1 ? 'hole' : 'holes'}. ${hot.length === 1 ? 'One is' : `${hot.length} are`} under attack. Patch ${first.length > 2 ? `${first.length} packages` : first.join(' and ')} first.`;
}

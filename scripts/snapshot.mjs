// Saves the sample result, so the page opens with real findings and still works offline.
import { writeFileSync } from 'node:fs';
import { read } from '../src/core.js';
import { check } from '../src/live.js';
const url = 'https://raw.githubusercontent.com/apache/superset/3.0.0/requirements/base.txt';
const text = await (await fetch(url)).text();
const r = await check(read(text));
writeFileSync(new URL('../data/sample.json', import.meta.url), JSON.stringify({ name: 'Apache Superset 3.0.0', url: 'https://github.com/apache/superset/blob/3.0.0/requirements/base.txt', read: new Date().toLocaleDateString('en-CA', { timeZone: 'America/New_York' }), text: text.split('\n').filter((l) => /^[a-z0-9]/i.test(l)).join('\n'), ...r }));
console.log(r.packages, 'packages', r.list.length, 'holes', r.list.filter((f) => f.attacked).map((f) => f.name), r.list.filter((f) => ['HIGH', 'CRITICAL'].includes(f.severity)).length, 'high or critical');

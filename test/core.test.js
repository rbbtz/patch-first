import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { cveOf, fixFor, headline, rank, read } from '../src/core.js';

test('reads package.json, a lock file and requirements.txt', () => {
  assert.deepEqual(read('{"dependencies":{"lodash":"^4.17.20"},"devDependencies":{"local":"file:../x"}}'), [{ ecosystem: 'npm', name: 'lodash', version: '4.17.20' }]);
  assert.deepEqual(read('{"packages":{"":{"version":"1.0.0"},"node_modules/a/node_modules/@b/c":{"version":"2.1.0"}}}'), [{ ecosystem: 'npm', name: '@b/c', version: '2.1.0' }]);
  assert.deepEqual(read('# note\nurllib3[socks]==1.26.6 # why\n-r other.txt\nflask'), [{ ecosystem: 'PyPI', name: 'urllib3', version: '1.26.6' }]);
});
test('finds the CVE number wherever it sits', () => {
  assert.equal(cveOf({ id: 'GHSA-1', aliases: ['PYSEC-1', 'CVE-2020-1'] }), 'CVE-2020-1');
  assert.equal(cveOf({ id: 'GHSA-1' }), null);
});
test('picks the nearest fix above the version in use', () => {
  const v = { affected: [{ package: { name: 'A' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.2.0' }, { introduced: '2.0.0' }, { fixed: '2.10.0' }] }] }] };
  assert.equal(fixFor(v, 'a', '2.9.1'), '2.10.0');
  assert.equal(fixFor(v, 'a', '3.0.0'), null);
});
test('attacks beat odds and odds beat severity', () => {
  const f = (cve, attacked, chance, severity) => ({ id: cve, cve, name: cve, attacked, chance, severity });
  const r = rank([f('a', false, 0.01, 'CRITICAL'), f('b', false, 0.5, 'LOW'), f('c', true, 0.02, 'MODERATE')]);
  assert.deepEqual(r.map((x) => x.cve), ['c', 'b', 'a']);
  assert.deepEqual(r.map((x) => x.when), ['tonight', 'week', 'release']);
});
test('counts a hole once when two databases list it', () => {
  assert.equal(rank([{ id: 'PYSEC-1', cve: 'CVE-1', name: 'x', chance: 0 }, { id: 'GHSA-1', cve: 'CVE-1', name: 'x', chance: 0, severity: 'HIGH' }])[0].severity, 'HIGH');
});
test('the sample headline matches its data', () => {
  const s = JSON.parse(readFileSync(new URL('../data/sample.json', import.meta.url)));
  const hot = s.list.filter((f) => f.attacked);
  assert.equal(headline(s.list), `${s.list.length} holes. One is under attack. Patch ${hot[0].name} first.`);
  assert.equal(hot.length, 1);
});

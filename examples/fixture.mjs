import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signatureBytes } from '../protocol/signature.mjs';
import { checksum, stamp } from '../protocol/value.mjs';

export function at(seconds) {
  return new Date(Date.UTC(2026, 11, 4, 4, 0, seconds)).toISOString();
}

export function roster() {
  return {
    site: '合成通信台架',
    families: [{ id: 'link-bench', title: '合成通信族', latency: 25, loss: 10, sampleTimeout: 120, stationLimit: 14 }],
    pools: [
      { id: 'east', title: '东台区', family: 'link-bench', trialLimit: 2 },
      { id: 'west', title: '西台区', family: 'link-bench', trialLimit: 2 },
    ],
    people: [
      { id: 'admin', roles: ['admin'], pools: [] },
      { id: 'audit', roles: ['auditor'], pools: [] },
      { id: 'planner', roles: ['maintainer'], pools: ['east', 'west'] },
      { id: 'controller', roles: ['controller'], pools: ['east', 'west'] },
      { id: 'operator', roles: ['operator'], pools: ['east'] },
      { id: 'remote', roles: ['operator'], pools: ['west'] },
      { id: 'dual', roles: ['operator', 'controller', 'maintainer'], pools: ['east'] },
    ],
  };
}

export const keyReceipt = (purpose, key, ends = 3600) => ({
  kind: 'register-key', purpose, family: 'link-bench', publicKey: key.publicKey, starts: at(1),
  ends: at(ends), note: '合成签名方',
});

export function keyPair(id) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { id, publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), privateKey };
}

export function evidence(key, purpose, body) {
  return { key: key.id, body, signature: sign(null, signatureBytes(purpose, body), key.privateKey).toString('base64') };
}

export function packageDocuments(id, version, supplier, inspector, options = {}) {
  const buffers = Object.entries({ 'routing.cfg': '合成配置 ' + id, 'test/markers.cfg': '场景占位 ' + version })
    .map(([path, text]) => [path, Buffer.from(text)]);
  const files = buffers.map(([path, buffer]) => ({
    path, bytes: buffer.length, sha256: checksum(buffer),
  }));
  const manifest = { id, family: 'link-bench', version, creator: '合成试制组', signedAt: at(5), files, ...options.manifest };
  const report = { release: id, manifest: stamp(manifest), signedAt: at(6), baseline: stamp({ local: 'reference' }),
    measurements: { latency: 19, loss: 2 }, checks: ['isolation', 'format', 'startup'].map((check) => ({ check, passed: true })),
    note: '合成材料的独立检测', ...options.report };
  return { action: { kind: 'accept-release', artifact: evidence(supplier, 'supplier', manifest),
    inspection: evidence(inspector, 'inspector', report) },
  files: buffers.map(([path, buffer]) => ({ path, content: buffer.toString('base64') })), manifest };
}

export function plan(release, options = {}) {
  return { kind: 'submit-plan', pool: 'east', release, stations: ['bench-a', 'bench-b', 'bench-c'],
    pilots: ['bench-a'], minimum: 1, concurrent: 1, starts: at(20), ends: at(300),
    note: '分批启用合成配置', ...options };
}

// 在已收录全量底稿之上构造只含变化条目的合成增量包。
export function deltaDocuments(base, id, version, supplier, inspector, edits, options = {}) {
  const baseManifest = base.action.artifact.body;
  const baseBuffers = new Map();
  for (const file of base.files) baseBuffers.set(file.path, Buffer.from(file.content, 'base64'));
  const adds = [];
  const replaces = [];
  const deletes = [];
  const shipped = [];
  for (const edit of edits) {
    const { op, path } = edit;
    if (op === 'delete') {
      if (!baseBuffers.has(path)) throw new Error('删除条目不在底稿中: ' + path);
      baseBuffers.delete(path);
      deletes.push({ op, path, bytes: 0, sha256: null });
      continue;
    }
    const buffer = Buffer.from(edit.text);
    const entry = { op, path, bytes: buffer.length, sha256: checksum(buffer) };
    if (op === 'add') {
      if (baseBuffers.has(path)) throw new Error('新增条目与底稿重名: ' + path);
      adds.push(entry);
    } else {
      if (!baseBuffers.has(path)) throw new Error('替换条目不在底稿中: ' + path);
      replaces.push(entry);
    }
    baseBuffers.set(path, buffer);
    shipped.push({ path, content: buffer.toString('base64') });
  }
  const byName = (left, right) => left.path.localeCompare(right.path, 'en');
  adds.sort(byName); replaces.sort(byName); deletes.sort(byName);
  const resultFiles = [...baseBuffers.entries()].sort(([a], [b]) => a.localeCompare(b, 'en'))
    .map(([path, buffer]) => ({ path, bytes: buffer.length, sha256: checksum(buffer) }));
  const signedAt = options.manifest?.signedAt ?? at(7);
  const resultShape = { id, family: baseManifest.family, version, creator: '合成试制组',
    signedAt, files: resultFiles };
  const resultDigest = stamp(resultShape);  const baseDigest = stamp(baseManifest);
  const manifest = { id, family: baseManifest.family, version, base: base.id,
    baseManifest: baseDigest, creator: '合成试制组', signedAt,
    adds, replaces, deletes, resultDigest, ...options.manifest };
  const report = { delta: id, manifest: stamp(manifest), signedAt: at(8), base: base.id,
    baseManifest: baseDigest, result: id, resultDigest,
    measurements: { latency: 18, loss: 2 },
    checks: ['derivation', 'isolation', 'format', 'startup'].map((check) => ({ check, passed: true })),
    note: '合成增量的独立检测', ...options.report };
  const action = { kind: 'accept-delta',
    artifact: evidence(supplier, 'supplier', manifest),
    inspection: evidence(inspector, 'inspector', report) };
  return { id, action, files: shipped, manifest, report, resultDigest,
    resultFiles, changes: { adds, replaces, deletes } };
}

export function observation(key, trial, release, channel, seconds, evidenceBody) {
  const body = { trial: trial.trial, station: trial.station, release, nonce: trial.nonce, channel,
    observed: at(seconds), evidence: evidenceBody };
  return { kind: 'observe', receipt: evidence(key, 'station', body) };
}

export function directory(work) {
  const path = mkdtempSync(join(tmpdir(), 'bench-custody-'));
  try { return work(path); } finally { rmSync(path, { force: true, recursive: true }); }
}

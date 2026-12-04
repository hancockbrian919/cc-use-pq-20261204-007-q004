import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  at, deltaDocuments, directory, keyPair, keyReceipt, observation, packageDocuments, plan, roster,
} from './fixture.mjs';

const entry = fileURLToPath(new URL('../cli/bench.mjs', import.meta.url));

directory((location) => {
  const file = join(location, 'bench.sqlite');
  const run = (action, actor, args, data, exit = 0) => {
    const result = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', entry, file, action, actor, ...args], {
      input: data === undefined ? '' : JSON.stringify(data), encoding: 'utf8',
    });
    assert.equal(result.status, exit, result.stderr);
    return JSON.parse(exit === 0 ? result.stdout : result.stderr);
  };
  const put = (id, actor, seconds, action, exit = 0) => {
    const result = run('submit', actor, [at(seconds), id, '-'], action, exit);
    return exit === 0 ? result.answer : result;
  };
  const view = (actor, seconds, name, args) => run('query', actor, [at(seconds), '-'], { view: name, args });
  run('init', 'admin', [at(0), 'init', '-'], roster());
  const keys = Object.fromEntries(['supplier', 'inspector', 'bench-a', 'bench-b', 'bench-c'].map((id) => [id, keyPair(id + '-key')]));
  for (const [id, key] of Object.entries(keys)) put(key.id, 'admin', 1, keyReceipt(id.startsWith('bench-') ? 'station' : id, key));
  for (const id of ['bench-a', 'bench-b', 'bench-c']) {
    put(id, 'planner', 2, { kind: 'enroll-station', pool: 'east', label: '合成台架 ' + id, key: keys[id].id });
  }
  const material = packageDocuments('rel-a', 3, keys.supplier, keys.inspector);
  const accepted = put('rel-a', 'admin', 8, material.action);
  const prepared = put('work', 'planner', 10, plan(accepted.id));
  put('approval', 'controller', 11, { kind: 'approve-plan', plan: prepared.id, fingerprint: prepared.fingerprint, note: '逐项核准' });
  const attempted = put('early-b', 'operator', 20, { kind: 'stage', plan: 'work', station: 'bench-b', files: material.files }, 1);
  assert.equal(attempted.code, 'pilot_only');
  const staged = put('stage-a', 'operator', 20, { kind: 'stage', plan: 'work', station: 'bench-a', files: material.files });
  const started = put('trial-a', 'operator', 21, { kind: 'activate', plan: 'work', station: 'bench-a', stage: 'stage-a' });
  put('obs-latency', 'operator', 23, observation(keys['bench-a'], started, 'rel-a', 'latency', 23, { value: 17 }));
  put('obs-profile', 'operator', 24, observation(keys['bench-a'], started, 'rel-a', 'profile', 22, { manifest: accepted.manifest, isolated: true }));
  put('obs-loss', 'operator', 24, observation(keys['bench-a'], started, 'rel-a', 'loss', 24, { value: 1 }));
  const confirmed = put('confirm-a', 'controller', 26, { kind: 'confirm', station: 'bench-a',
    trial: started.trial, nonce: started.nonce, note: '独立确认实况' });
  assert.equal(confirmed.floor, 3);
  const expanded = put('expand', 'controller', 27, { kind: 'expand-plan', plan: 'work', note: '已查试点' });
  put('stage-b', 'operator', 28, { kind: 'stage', plan: 'work', station: 'bench-b', files: material.files });
  const before = run('audit', 'audit', []);
  const changed = put('signer-stop', 'admin', 29, { kind: 'withdraw-key', key: keys.supplier.id, reason: '收回签名资格' });
  assert.deepEqual(changed.stations.map((row) => row.changes[0].status), ['rolled-back', 'cancelled']);
  const now = view('audit', 30, 'station', { station: 'bench-a' });
  const archive = view('audit', 30, 'release-evidence', { release: 'rel-a' });
  const history = run('as-of', 'audit', [String(before.seq), at(28), '-'], { view: 'station', args: { station: 'bench-a' } });
  assert.equal(now.boot, staged.boot);
  assert.equal(now.floor, confirmed.floor);
  assert.equal(history.data.boot, confirmed.boot);
  assert.equal(archive.verified, true);
  assert.equal(archive.eligible, false);
  assert.equal(run('inspect', 'audit', []).status, 'consistent');
  const audit = run('audit', 'audit', []);
  assert.equal(audit.status, 'verified');

  // 增量配置：两份不同底稿各自的合成包，验证节省交接量、字节核验与失信处理。
  // 原供应方资格已在秒29撤回，登记新的供应方签名资格。
  const supplierTwo = keyPair('supplier-two-key');
  put(supplierTwo.id, 'admin', 35, { ...keyReceipt('supplier', supplierTwo), starts: at(35) });
  const baseOne = (() => {
    const pkg = packageDocuments('base-one', 10, supplierTwo, keys.inspector,
      { manifest: { signedAt: at(38) }, report: { signedAt: at(39) } });
    const release = put('base-one', 'admin', 40, pkg.action);
    return { ...pkg, ...release };
  })();
  const baseTwo = (() => {
    const pkg = packageDocuments('base-two', 11, supplierTwo, keys.inspector,
      { manifest: { signedAt: at(38) }, report: { signedAt: at(39) } });
    const release = put('base-two', 'admin', 41, pkg.action);
    return { ...pkg, ...release };
  })();
  const editsOne = [
    { op: 'replace', path: 'routing.cfg', text: '底稿一的增量路由字节' },
    { op: 'add', path: 'extra/band.cfg', text: '底稿一新增频带' },
    { op: 'delete', path: 'test/markers.cfg' },
  ];
  const deltaOne = deltaDocuments(baseOne, 'delta-one', 12, supplierTwo, keys.inspector, editsOne,
    { manifest: { signedAt: at(38) }, report: { signedAt: at(39) } });
  const acceptedDelta = put('delta-one', 'admin', 42, deltaOne.action);
  assert.equal(acceptedDelta.mode, 'delta');
  assert.equal(acceptedDelta.handoff.shippedMembers, 2);
  assert.equal(acceptedDelta.handoff.removedMembers, 1);
  assert.ok(acceptedDelta.handoff.shippedBytes < acceptedDelta.handoff.fullBytes * 2);
  const deltaView = view('audit', 42, 'delta-evidence', { delta: 'delta-one' });
  assert.equal(deltaView.verified, true);
  assert.equal(deltaView.base.id, 'base-one');
  assert.deepEqual(deltaView.changes.deletes.map((row) => row.path), ['test/markers.cfg']);

  // 把针对底稿二的增量错套到底稿一：确切底稿摘要对不上，拒绝办理。
  const editsTwo = [{ op: 'replace', path: 'routing.cfg', text: '底稿二的增量路由字节' }];
  const deltaTwo = deltaDocuments(baseTwo, 'delta-two', 13, supplierTwo, keys.inspector, editsTwo,
    { manifest: { signedAt: at(38) }, report: { signedAt: at(39) } });
  const foreign = structuredClone(deltaTwo.action);
  foreign.artifact.body.base = 'base-one';
  assert.equal(put('delta-two', 'admin', 43, foreign, 1).code, 'delta_base');

  // 正确的底稿二增量收录，稍后在容量释放后预装。
  put('delta-two', 'admin', 43, deltaTwo.action);

  // 底稿一增量：bench-a 未背书、bench-c 已背书，对照底稿失信后的两种处置。
  const endorsedPlan = put('endorse-work', 'planner', 44,
    plan('delta-one', { stations: ['bench-a', 'bench-b', 'bench-c'], pilots: ['bench-a', 'bench-c'],
      minimum: 1, concurrent: 2, starts: at(44), ends: at(200) }));
  put('endorse-approval', 'controller', 45,
    { kind: 'approve-plan', plan: endorsedPlan.id, fingerprint: endorsedPlan.fingerprint, note: '核准' });
  // 删除条目混入候选包会被拒绝（底稿一增量声明删除 test/markers.cfg）。
  const deletedItem = baseOne.files.find((row) => row.path === 'test/markers.cfg');
  const withDeleted = [...deltaOne.files, deletedItem];
  assert.equal(put('delta-stage-bad', 'operator', 46,
    { kind: 'stage', plan: endorsedPlan.id, station: 'bench-a', files: withDeleted }, 1).code,
  'delta_deleted_member');
  put('plain-stage', 'operator', 46,
    { kind: 'stage', plan: endorsedPlan.id, station: 'bench-a', files: deltaOne.files });
  put('endorse-stage', 'operator', 46,
    { kind: 'stage', plan: endorsedPlan.id, station: 'bench-c', files: deltaOne.files });
  put('endorse-record', 'controller', 47,
    { kind: 'endorse-candidate', plan: endorsedPlan.id, station: 'bench-c',
      proof: createHash('sha256').update('独立复核证据').digest('hex'), note: '已核对完整结果' });

  // 底稿一失去可用资格：bench-a 未背书候选被撤回（释放容量），bench-c 已背书候选保留。
  const impactOne = put('quarantine-base-one', 'admin', 48,
    { kind: 'quarantine-release', release: 'base-one', reason: '底稿一签名依据失效' });
  assert.ok(impactOne.work.includes('endorse-work'));
  assert.equal(view('audit', 48, 'station', { station: 'bench-a' }).reservation, null);
  assert.ok(view('audit', 48, 'station', { station: 'bench-c' }).reservation);

  // 容量释放后，底稿二增量在 bench-b 预装（只含变化条目）。
  const deltaPlan = put('delta-work', 'planner', 49,
    plan('delta-two', { stations: ['bench-b', 'bench-a'], pilots: ['bench-b'],
      starts: at(49), ends: at(200) }));
  put('delta-approval', 'controller', 50,
    { kind: 'approve-plan', plan: deltaPlan.id, fingerprint: deltaPlan.fingerprint, note: '核准增量试点' });
  const stagedDelta = put('delta-stage', 'operator', 51,
    { kind: 'stage', plan: deltaPlan.id, station: 'bench-b', files: deltaTwo.files });
  assert.equal(stagedDelta.mode, 'delta');
  assert.equal(stagedDelta.checked.members, 1);

  // 底稿二随后也失去资格：bench-b 的未背书候选撤回，且不能再启用。
  put('quarantine-base-two', 'admin', 52,
    { kind: 'quarantine-release', release: 'base-two', reason: '底稿二签名依据失效' });
  assert.equal(view('audit', 52, 'station', { station: 'bench-b' }).reservation, null);
  assert.equal(put('delta-activate-bad', 'operator', 53,
    { kind: 'activate', plan: deltaPlan.id, station: 'bench-b', stage: 'delta-stage' }, 1).code,
  'activation_stage');

  // 已背书候选完成试启与回证，槽位切换到增量结果，来路可核对。
  const endorsedTrial = put('endorse-trial', 'operator', 54,
    { kind: 'activate', plan: endorsedPlan.id, station: 'bench-c', stage: 'endorse-stage' });
  assert.equal(endorsedTrial.trustBasis, 'endorsed');
  put('e-obs-latency', 'operator', 55, observation(keys['bench-c'], endorsedTrial, 'delta-one',
    'latency', 55, { value: 17 }));
  put('e-obs-profile', 'operator', 56, observation(keys['bench-c'], endorsedTrial, 'delta-one',
    'profile', 56, { manifest: acceptedDelta.manifest, isolated: true }));
  put('e-obs-loss', 'operator', 57, observation(keys['bench-c'], endorsedTrial, 'delta-one',
    'loss', 57, { value: 1 }));
  put('endorse-confirm', 'controller', 58,
    { kind: 'confirm', station: 'bench-c', trial: endorsedTrial.trial,
      nonce: endorsedTrial.nonce, note: '独立确认增量结果' });
  const finalStation = view('audit', 58, 'station', { station: 'bench-c' });
  assert.equal(finalStation.floor, 12);
  const custody = view('audit', 58, 'slot-custody', { station: 'bench-c', slot: finalStation.boot });
  assert.equal(custody.mode, 'delta');
  assert.equal(custody.derivation.base, 'base-one');
  assert.equal(custody.proof.verified, true);
  const oldProof = view('audit', 59, 'release-evidence', { release: 'rel-a' });
  assert.equal(oldProof.verified, true);
  assert.equal(run('inspect', 'audit', []).status, 'consistent');
  console.log(JSON.stringify({ pilotGate: attempted.code, pilotFloor: confirmed.floor, expanded: expanded.state,
    affected: changed.stations.length, recovered: now.boot, history: archive.verified, verified: audit.seq,
    delta: { shipped: acceptedDelta.handoff.shippedMembers, removed: acceptedDelta.handoff.removedMembers,
      rejectedForeign: true, unendorsedWithdrawn: view('audit', 59, 'station', { station: 'bench-a' }).reservation === null,
      endorsedTrial: endorsedTrial.trustBasis, finalFloor: finalStation.floor,
      provenance: custody.derivation.base, oldEvidence: oldProof.verified } }));
});

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { at, deltaDocuments, evidence, keyPair, keyReceipt } from '../examples/fixture.mjs';
import { stamp } from '../protocol/value.mjs';
import { inspectState } from '../inspection/invariants.mjs';
import { setup } from './support.mjs';

function deltaEdits(suffix = '') {
  return [
    { op: 'replace', path: 'routing.cfg', text: '增量替换路由 ' + suffix },
    { op: 'add', path: 'extra/band.cfg', text: '增量新增频带 ' + suffix },
    { op: 'delete', path: 'test/markers.cfg' },
  ];
}

function buildDelta(f, base, id = 'rel-delta', version = 4, edits = deltaEdits(), opts = {}) {
  return deltaDocuments(base, id, version, f.known.supplier, f.known.inspector, edits, opts);
}

test('signed delta must name the exact baseline digest and an independently verified full result', (t) => {
  const f = setup();
  t.after(() => f.db.close());
  const base = f.accept('rel-base', 3);
  const before = f.checkpoint();
  let delta = buildDelta(f, base, 'rel-delta', 4, deltaEdits('x'));
  // 只报底稿代号、摘要却对不上确切底稿来源：拒绝办理。
  const wrongBase = structuredClone(delta.action);
  wrongBase.artifact.body.baseManifest = stamp({ other: 'baseline' });
  wrongBase.artifact = evidence(f.known.supplier, 'supplier', wrongBase.artifact.body);
  assert.throws(() => f.put('rel-delta', 'admin', 9, wrongBase), { code: 'delta_base' });
  const tampered = structuredClone(delta.action);
  tampered.artifact = evidence(f.known.supplier, 'supplier',
    { ...tampered.artifact.body, resultDigest: stamp({ forged: true }) });
  assert.throws(() => f.put('rel-delta', 'admin', 9, tampered), { code: 'report_binding' });
  // 供应与检验双方声明一致、但声明摘要与实际合成结果不符：在合成核对处拒绝。
  const forged = stamp({ forged: true });
  const colluded = structuredClone(delta.action);
  const forgedBody = { ...colluded.artifact.body, resultDigest: forged };
  colluded.artifact = evidence(f.known.supplier, 'supplier', forgedBody);
  colluded.inspection = evidence(f.known.inspector, 'inspector',
    { ...colluded.inspection.body, manifest: stamp(forgedBody), resultDigest: forged });
  assert.throws(() => f.put('rel-delta', 'admin', 9, colluded), { code: 'delta_result' });
  // 检验证被改动且未重新签名：签名校验直接失败。
  const wrongReport = structuredClone(delta.action);
  wrongReport.inspection.body.resultDigest = stamp({ nope: true });
  assert.throws(() => f.put('rel-delta', 'admin', 9, wrongReport), { code: 'signature' });
  const inspectorSigned = structuredClone(delta.action);
  inspectorSigned.artifact = evidence(f.known.inspector, 'supplier', inspectorSigned.artifact.body);
  assert.throws(() => f.put('rel-delta', 'admin', 9, inspectorSigned), { code: 'key_scope' });
  // 缺少确切底稿摘要字段的增量材料无法通过字段校验。
  const vague = structuredClone(delta.action);
  delete vague.artifact.body.baseManifest;
  vague.artifact = evidence(f.known.supplier, 'supplier', vague.artifact.body);
  assert.throws(() => f.put('rel-delta', 'admin', 9, vague), { code: 'field_required' });
  assert.deepEqual(f.checkpoint(), before);
  const accepted = f.put('rel-delta', 'admin', 9, delta.action);
  assert.equal(accepted.mode, 'delta');
  assert.equal(accepted.handoff.shippedMembers, 2);
  assert.equal(accepted.handoff.removedMembers, 1);
  assert.equal(accepted.handoff.resultMembers, 2);
  const view = f.view('delta-evidence', { delta: 'rel-delta' }, 9);
  assert.equal(view.verified, true);
  assert.equal(view.base.manifest, base.manifest);
  assert.equal(view.result.manifest, accepted.manifest);
  assert.deepEqual(view.changes.deletes.map((row) => row.path), ['test/markers.cfg']);
  assert.equal(inspectState(f.db.state(), 'audit').status, 'consistent');
});

test('a delta built for another baseline is rejected even when the version number matches', (t) => {
  const f = setup();
  t.after(() => f.db.close());
  const baseOne = f.accept('rel-base-one', 3);
  const baseTwo = f.accept('rel-base-two', 5);
  const delta = buildDelta(f, baseOne, 'rel-delta', 6);
  // 针对底稿一算出的增量，只把指向改成底稿二：确切底稿摘要与实际底稿对不上。
  const foreignBody = { ...delta.action.artifact.body, base: 'rel-base-two' };
  const foreign = {
    kind: 'accept-delta',
    artifact: evidence(f.known.supplier, 'supplier', foreignBody),
    inspection: evidence(f.known.inspector, 'inspector',
      { ...delta.action.inspection.body, manifest: stamp(foreignBody), base: 'rel-base-two' }),
  };
  assert.throws(() => f.put('rel-delta', 'admin', 9, foreign), { code: 'delta_base' });
  assert.equal(f.db.state().deltas['rel-delta'], undefined);
  // 同版本号不能掩盖底稿来源差异：换一套正确指向底稿二的增量也不能复用代号。
  const proper = buildDelta(f, baseTwo, 'rel-delta', 6);
  f.put('rel-delta', 'admin', 9, proper.action);
  assert.equal(f.db.state().deltas['rel-delta'].base, 'rel-base-two');
});

test('staging verifies actual bytes against the full result and refuses to keep deleted entries', (t) => {
  const f = setup();
  t.after(() => f.db.close());
  const base = f.accept('rel-base', 3);
  const delta = buildDelta(f, base);
  f.put('rel-delta', 'admin', 9, delta.action);
  const work = f.propose('dwork', 'rel-delta', 10);
  f.approve(work);
  const checkpoint = f.checkpoint();
  // 增量包缺条目。
  assert.throws(() => f.stage(work, 'bench-a', { files: delta.files.slice(0, 1) }), { code: 'list' });
  // 字节被改动。
  const broken = delta.files.map((row, index) => {
    if (index) return row;
    const buffer = Buffer.from(row.content, 'base64');
    buffer[0] ^= 1;
    return { ...row, content: buffer.toString('base64') };
  });
  assert.throws(() => f.stage(work, 'bench-a', { files: broken }), { code: 'bundle_digest' });
  // 删除条目混回候选包。
  const deletedBuffer = Buffer.from(base.files.find((row) => row.path === 'test/markers.cfg').content, 'base64');
  const withDeleted = [...delta.files,
    { path: 'test/markers.cfg', content: deletedBuffer.toString('base64') }];
  assert.throws(() => f.stage(work, 'bench-a', { files: withDeleted }), { code: 'delta_deleted_member' });
  assert.deepEqual(f.checkpoint(), checkpoint);
  const staged = f.stage(work, 'bench-a', { files: delta.files });
  assert.equal(staged.mode, 'delta');
  assert.deepEqual(staged.deleted, ['test/markers.cfg']);
  const station = f.view('station', { station: 'bench-a' }, 20);
  const slot = station.slots[station.reservation.slot];
  assert.equal(slot.manifest, f.db.state().releases['rel-delta'].digest);
  assert.equal(slot.version, 4);
});

test('plan and approval require a trusted baseline, not merely a visible result version', (t) => {
  const f = setup();
  t.after(() => f.db.close());
  const base = f.accept('rel-base', 3);
  const delta = buildDelta(f, base);
  f.put('rel-delta', 'admin', 9, delta.action);
  f.put('hold-base', 'admin', 10, { kind: 'quarantine-release', release: 'rel-base', reason: '底稿停用' });
  const evidence = f.view('release-evidence', { release: 'rel-delta' }, 10);
  assert.equal(evidence.eligible, true);
  assert.equal(evidence.baseTrusted, false);
  assert.equal(evidence.usable, false);
  assert.throws(() => f.propose('dwork', 'rel-delta', 11), { code: 'plan_release' });
  assert.throws(() => f.view('eligibility', { plan: 'nope', station: 'bench-a' }, 11), { code: 'plan' });
});

function endorsedSetup(f) {
  const base = f.accept('rel-base', 3);
  const delta = buildDelta(f, base);
  f.put('rel-delta', 'admin', 9, delta.action);
  const work = f.propose('dwork', 'rel-delta', 10);
  f.approve(work);
  f.stage(work, 'bench-a', { files: delta.files }, 20);
  return { base, delta, work };
}

test('after baseline loses trust, only an independently endorsed candidate may continue to trial', (t) => {
  const f = setup();
  t.after(() => f.db.close());
  const { work } = endorsedSetup(f);
  // 未背书：底稿隔离后候选被撤回，启用被拒绝。
  f.put('hold-base', 'admin', 22, { kind: 'quarantine-release', release: 'rel-base', reason: '底稿签名失效' });
  let station = f.view('station', { station: 'bench-a' }, 22);
  assert.equal(station.reservation, null);
  assert.throws(() => f.activate(work, 'bench-a', 23), { code: 'activation_stage' });
  // 候选已撤回，无法再补背书，只能重办。
  assert.throws(() => f.put('endorse-late', 'controller', 23,
    { kind: 'endorse-candidate', plan: work.id, station: 'bench-a', proof: stamp('late'), note: '迟来' }),
  { code: 'endorsement_stage' });
  assert.equal(f.view('plan', { plan: work.id }, 23).status, 'frozen');
  assert.equal(inspectState(f.db.state(), 'audit').status, 'consistent');
});

test('endorsed candidate survives baseline withdrawal, completes a trial and keeps the provenance chain', (t) => {
  const f = setup();
  t.after(() => f.db.close());
  const { base, delta, work } = endorsedSetup(f);
  const endorsement = { kind: 'endorse-candidate', plan: work.id, station: 'bench-a',
    proof: stamp('independent-recheck'), note: '已独立复核完整结果字节与摘要' };
  // 底稿仍可信时也可预先留存独立复核证据，作为后续失信时的依据。
  const early = f.put('endorse-early', 'controller', 21, endorsement);
  assert.equal(early.status, 'endorsed');
  // 同一候选不能重复背书。
  assert.throws(() => f.put('endorse-dup', 'dual', 21,
    { ...endorsement, proof: stamp('another-proof') }), { code: 'endorsement_exists' });
  f.put('hold-base', 'admin', 22, { kind: 'quarantine-release', release: 'rel-base', reason: '底稿签名失效' });
  // 背书人不能是工作单申请人。
  assert.throws(() => f.put('endorse-owner', 'planner', 23, endorsement), { code: 'scope' });
  let station = f.view('station', { station: 'bench-a' }, 23);
  assert.ok(station.reservation);
  const trial = f.activate(work, 'bench-a', 25);
  assert.equal(trial.trustBasis, 'endorsed');
  assert.equal(trial.previous, 'a');
  f.sample(trial, { id: 'rel-delta', manifest: delta.resultDigest }, 26);
  const confirmed = f.confirm(trial, 29);
  assert.equal(confirmed.floor, 4);
  station = f.view('station', { station: 'bench-a' }, 29);
  assert.equal(station.boot, 'b');
  assert.equal(station.slots.b.available, true);
  const custody = f.view('slot-custody', { station: 'bench-a', slot: 'b' }, 29);
  assert.equal(custody.mode, 'delta');
  assert.deepEqual(custody.derivation, { base: 'rel-base', baseManifest: base.manifest,
    delta: 'rel-delta', adds: 1, replaces: 1, deletes: 1 });
  assert.equal(custody.proof.verified, true);
  const proof = f.view('trial-proof', { plan: work.id, station: 'bench-a' }, 29);
  assert.equal(proof.status, 'confirmed');
  const deltaView = f.view('delta-evidence', { delta: 'rel-delta' }, 29);
  assert.equal(deltaView.base.eligible, false);
  assert.equal(deltaView.result.eligible, true);
  assert.equal(inspectState(f.db.state(), 'audit').status, 'consistent');
});

test('a replacement baseline without approval forces rework and full delivery still works', (t) => {
  const f = setup();
  t.after(() => f.db.close());
  const { delta, work } = endorsedSetup(f);
  f.put('hold-base', 'admin', 22, { kind: 'quarantine-release', release: 'rel-base', reason: '底稿失效' });
  // 没有背书的候选已被撤回；换新底稿不能让旧候选复活，须重办工作单。
  const fresh = f.accept('rel-refresh', 6, 30);
  assert.throws(() => f.activate(work, 'bench-a', 31), { code: 'activation_stage' });
  const rework = f.propose('rework', fresh.id, 32, { starts: at(33) });
  f.approve(rework, 34);
  // 全量交付路径保持可用。
  const staged = f.stage(rework, 'bench-a', fresh, 35);
  assert.equal(staged.mode, 'full');
  const trial = f.activate(rework, 'bench-a', 36);
  f.sample(trial, fresh, 37);
  f.confirm(trial, 40);
  const station = f.view('station', { station: 'bench-a' }, 40);
  assert.equal(station.floor, 6);
  // 旧增量的历史检验证据仍然可以追查。
  const history = f.view('delta-evidence', { delta: 'rel-delta' }, 40);
  assert.equal(history.verified, true);
  assert.equal(history.result.manifest, delta.resultDigest);
  assert.equal(inspectState(f.db.state(), 'audit').status, 'consistent');
});

test('withdrawing a result signer cannot be rescued by endorsement, and delta chains trace through baselines', (t) => {
  const f = setup();
  t.after(() => f.db.close());
  const base = f.accept('rel-base', 3);
  const first = buildDelta(f, base, 'rel-delta-one', 4, deltaEdits('one'));
  f.put('rel-delta-one', 'admin', 9, first.action);
  // 增量只能以已收录的完整底稿为基准，不能把另一个增量结果当底稿。
  const secondEdits = [{ op: 'replace', path: 'routing.cfg', text: '二阶增量路由' }];
  const second = buildDelta(f,
    { ...base, id: 'rel-delta-one', manifest: first.resultDigest, action: first.action, files: first.files },
    'rel-delta-two', 5, secondEdits);
  assert.throws(() => f.put('rel-delta-two', 'admin', 10, second.action), { code: 'delta_base' });
  const work = f.propose('dwork', 'rel-delta-one', 11);
  f.approve(work);
  f.stage(work, 'bench-a', { files: first.files }, 20);
  // 在底稿仍可信时完成独立复核背书。
  f.put('endorse-a', 'controller', 21, { kind: 'endorse-candidate', plan: work.id, station: 'bench-a',
    proof: stamp('recheck'), note: '独立复核通过' });
  // 底稿隔离：已背书候选保留，工作单冻结。
  f.put('hold-base', 'admin', 22, { kind: 'quarantine-release', release: 'rel-base', reason: '底稿失效' });
  assert.ok(f.view('station', { station: 'bench-a' }, 22).reservation);
  // 结果自身签名资格被撤：背书不能挽救，候选必须撤回。
  const withdrawn = f.put('withdraw-supplier', 'admin', 24,
    { kind: 'withdraw-key', key: f.known.supplier.id, reason: '供应签名资格停止' });
  const stationChange = withdrawn.stations.find((row) => row.id === 'bench-a');
  assert.ok(stationChange);
  assert.deepEqual(stationChange.changes.map((row) => row.status), ['cancelled']);
  const station = f.view('station', { station: 'bench-a' }, 24);
  assert.equal(station.reservation, null);
  assert.throws(() => f.activate(work, 'bench-a', 25), { code: 'activation_stage' });
  // 撤信会沿派生关系传导：受影响清单包含底稿与增量结果。
  assert.deepEqual(withdrawn.releases.sort(), ['rel-base', 'rel-delta-one']);
  assert.equal(inspectState(f.db.state(), 'audit').status, 'consistent');
});

test('a second supplier key can deliver a delta for the same family after the first is retired', (t) => {
  const f = setup();
  t.after(() => f.db.close());
  const newSupplier = keyPair('supplier-two');
  f.put(newSupplier.id, 'admin', 3, { ...keyReceipt('supplier', newSupplier), starts: at(3) });
  const base = f.accept('rel-base', 3);
  const delta = deltaDocuments(base, 'rel-delta', 4, newSupplier, f.known.inspector, deltaEdits('new'));
  const accepted = f.put('rel-delta', 'admin', 9, delta.action);
  assert.equal(accepted.mode, 'delta');
  const work = f.propose('dwork', 'rel-delta', 10);
  f.approve(work);
  f.stage(work, 'bench-a', { files: delta.files }, 20);
  const trial = f.activate(work, 'bench-a', 21);
  f.sample(trial, { id: 'rel-delta', manifest: accepted.manifest });
  f.confirm(trial, 25);
  assert.equal(f.view('station', { station: 'bench-a' }, 25).floor, 4);
});

test('malformed deltas are rejected: empty change set and no-op replace', (t) => {
  const f = setup();
  t.after(() => f.db.close());
  const base = f.accept('rel-base', 3);
  const empty = buildDelta(f, base, 'rel-empty', 4, []);
  assert.throws(() => f.put('rel-empty', 'admin', 9, empty.action), { code: 'delta_empty' });
  // 用与底稿完全相同的字节构造替换，应在合成核对处拒绝。
  const baseBuffer = Buffer.from(base.files[0].content, 'base64');
  const noopEdits = [{ op: 'replace', path: base.files[0].path, text: baseBuffer.toString('utf8') }];
  const noopDelta = deltaDocuments(base, 'rel-noop', 4, f.known.supplier, f.known.inspector, noopEdits);
  assert.throws(() => f.put('rel-noop', 'admin', 9, noopDelta.action), { code: 'delta_change' });
});

test('quarantining a delta release freezes its plans while full delivery remains fully supported', (t) => {
  const f = setup();
  t.after(() => f.db.close());
  const base = f.accept('rel-base', 3);
  const delta = buildDelta(f, base);
  f.put('rel-delta', 'admin', 9, delta.action);
  const work = f.propose('dwork', 'rel-delta', 10);
  f.approve(work);
  f.stage(work, 'bench-a', { files: delta.files }, 20);
  const effect = f.put('hold-delta', 'admin', 22,
    { kind: 'quarantine-release', release: 'rel-delta', reason: '增量结果停用' });
  assert.deepEqual(effect.work, ['dwork']);
  assert.equal(f.view('station', { station: 'bench-a' }, 22).reservation, null);
  assert.equal(f.view('release-evidence', { release: 'rel-delta' }, 22).usable, false);
  // 全量交付路径不受影响，仍可正常办理。
  const full = f.accept('rel-full', 7, 30);
  const fullWork = f.propose('full-work', full.id, 31, { starts: at(32) });
  f.approve(fullWork, 33);
  const staged = f.stage(fullWork, 'bench-a', full, 34);
  assert.equal(staged.mode, 'full');
  const trial = f.activate(fullWork, 'bench-a', 35);
  f.sample(trial, full, 36);
  f.confirm(trial, 39);
  assert.equal(f.view('station', { station: 'bench-a' }, 39).floor, 7);
  assert.equal(inspectState(f.db.state(), 'audit').status, 'consistent');
});

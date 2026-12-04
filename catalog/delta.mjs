import { fileId, maxBundleBytes, maxItemBytes, maxMembers } from './manifest.mjs';
import { parseEnvelope } from '../protocol/signature.mjs';
import { checksum, digest, encoded, ensure, fields, flag, indexed, int, list, named, option, order, own, phrase, stamp, time } from '../protocol/value.mjs';
import { familyOf, permit, readThresholds } from '../trust/scope.mjs';
import { releaseAvailable, releaseOf } from './releases.mjs';
import { trustedEnvelope } from '../trust/keys.mjs';

const deltaChecks = ['derivation', 'isolation', 'format', 'startup'];
const changeKinds = ['add', 'replace', 'delete'];

export const deltaOf = (state, id) => indexed(state.deltas, id, 'delta', '增量配置');

function change(raw) {
  fields(raw, ['op', 'path', 'bytes', 'sha256']);
  const op = option(raw.op, changeKinds);
  const path = fileId(raw.path);
  if (op === 'delete') {
    ensure(raw.bytes === 0 && raw.sha256 === null, 'delta_change', '删除条目只能登记名称，不能携带字节摘要');
    return { op, path, bytes: 0, sha256: null };
  }
  return { op, path, bytes: int(raw.bytes, 1, maxItemBytes), sha256: digest(raw.sha256) };
}

function sorted(rows, code, label) {
  ensure(rows.every((row, index) => index === 0 || order(rows[index - 1].path, row.path) < 0),
    code, label + '需要按名称排序');
  return rows;
}

export function parseDeltaManifest(raw) {
  fields(raw, ['id', 'family', 'version', 'base', 'baseManifest', 'creator', 'signedAt',
    'adds', 'replaces', 'deletes', 'resultDigest']);
  const adds = sorted(list(raw.adds, 0, maxMembers, change, (row) => row.path), 'delta_order', '新增清单');
  const replaces = sorted(list(raw.replaces, 0, maxMembers, change, (row) => row.path), 'delta_order', '替换清单');
  const deletes = sorted(list(raw.deletes, 0, maxMembers, (row) => change({ ...row, bytes: 0, sha256: null }),
    (row) => row.path), 'delta_order', '删除清单');
  const touched = new Set();
  for (const group of [adds, replaces, deletes]) {
    for (const row of group) ensure(!touched.has(row.path), 'delta_change', '同一条目不能在增量中重复办理');
    for (const row of group) touched.add(row.path);
  }
  ensure(adds.length + replaces.length + deletes.length >= 1, 'delta_empty', '增量包至少包含一条变化');
  const changed = adds.concat(replaces);
  ensure(changed.reduce((sum, row) => sum + row.bytes, 0) <= maxBundleBytes, 'bundle_size', '合成增量包超过限额');
  return {
    id: named(raw.id), family: named(raw.family), version: int(raw.version, 1, 2147483647),
    base: named(raw.base), baseManifest: digest(raw.baseManifest), creator: phrase(raw.creator, 70),
    signedAt: time(raw.signedAt), signedAtText: raw.signedAt,
    adds, replaces, deletes, resultDigest: digest(raw.resultDigest),
    changes: { adds, replaces, deletes }, digest: stamp(raw),
  };
}

function parseDeltaReport(raw) {
  fields(raw, ['delta', 'manifest', 'signedAt', 'base', 'baseManifest', 'result', 'resultDigest',
    'measurements', 'checks', 'note']);
  const checklist = list(raw.checks, 4, 4, (row) => {
    fields(row, ['check', 'passed']);
    return { check: option(row.check, deltaChecks), passed: flag(row.passed) };
  }, (row) => row.check);
  return {
    delta: named(raw.delta), manifest: digest(raw.manifest), signedAt: time(raw.signedAt),
    base: named(raw.base), baseManifest: digest(raw.baseManifest), result: named(raw.result),
    resultDigest: digest(raw.resultDigest), measurements: readThresholds(raw.measurements),
    checks: checklist, note: phrase(raw.note),
  };
}

export function applyDelta(base, delta) {
  const members = new Map(base.files.map((row) => [row.path, row]));
  for (const row of delta.adds) {
    ensure(!members.has(row.path), 'delta_change', '新增条目不能与底稿条目重名');
    members.set(row.path, { path: row.path, bytes: row.bytes, sha256: row.sha256 });
  }
  for (const row of delta.replaces) {
    const previous = members.get(row.path);
    ensure(previous && (previous.bytes !== row.bytes || previous.sha256 !== row.sha256),
      'delta_change', '替换条目必须与底稿内容不同');
    members.set(row.path, { path: row.path, bytes: row.bytes, sha256: row.sha256 });
  }
  for (const row of delta.deletes) {
    ensure(members.has(row.path), 'delta_change', '删除条目必须存在于底稿清单');
    members.delete(row.path);
  }
  ensure(members.size >= 1 && members.size <= maxMembers, 'delta_result', '合成结果条目数量超出约定范围');
  const files = [...members.values()].sort((left, right) => order(left.path, right.path));
  return {
    id: delta.id, family: delta.family, version: delta.version, creator: delta.creator,
    signedAt: delta.signedAtText ?? delta.signedAt, files,
  };
}

export function checkDeltaBundle(delta, raw) {
  const adds = delta.adds ?? delta.changes.adds;
  const replaces = delta.replaces ?? delta.changes.replaces;
  const deletes = delta.deletes ?? delta.changes.deletes;
  const expected = adds.concat(replaces);
  const entries = list(raw, expected.length, expected.length, (item) => {
    fields(item, ['path', 'content']);
    return { path: fileId(item.path), content: item.content };
  }, (item) => item.path);
  const byPath = new Map(entries.map((row) => [row.path, row.content]));
  for (const target of expected) {
    ensure(byPath.has(target.path), 'bundle_member', '增量包缺少声明的变化条目');
    const bytes = encoded(byPath.get(target.path), target.bytes);
    ensure(bytes.length === target.bytes && checksum(bytes) === target.sha256,
      'bundle_digest', '增量条目大小或摘要与签名增量清单不一致');
  }
  return { digest: delta.digest, members: entries.length,
    bytes: expected.reduce((sum, row) => sum + row.bytes, 0),
    removed: deletes.length, resultDigest: delta.resultDigest };
}

export function acceptDelta(state, actor, raw, ctx) {
  fields(raw, ['kind', 'artifact', 'inspection']);
  permit(state, actor, 'admin');
  const artifact = parseEnvelope(raw.artifact);
  const inspection = parseEnvelope(raw.inspection);
  const delta = parseDeltaManifest(artifact.body);
  const family = familyOf(state, delta.family);
  const report = parseDeltaReport(inspection.body);
  ensure(delta.id === ctx.request, 'release_identity', '登记请求号应与增量版本代号一致');
  const base = releaseOf(state, delta.base);
  ensure(base.family === delta.family && base.digest === delta.baseManifest && base.mode === 'full',
    'delta_base', '增量必须声明已收录的完整底稿及其确切清单摘要');
  ensure(releaseAvailable(state, base), 'delta_base_trust', '增量登记时底稿签名依据必须仍然可信');
  const supplier = trustedEnvelope(state, artifact, 'supplier', family.id, delta.signedAt, ctx.now);
  const verifier = trustedEnvelope(state, inspection, 'inspector', family.id, report.signedAt, ctx.now);
  ensure(report.delta === delta.id && report.manifest === delta.digest &&
    report.base === base.id && report.baseManifest === base.digest &&
    report.result === delta.id && report.resultDigest === delta.resultDigest &&
    report.signedAt >= delta.signedAt,
    'report_binding', '检验证需要针对已签名的同一增量、底稿与合成结果');
  ensure(report.checks.every((row) => row.passed) && report.measurements.latency <= family.latency &&
    report.measurements.loss <= family.loss, 'report_result', '独立检测未达到台架族阈值');
  ensure(supplier.fingerprint !== verifier.fingerprint, 'report_independence', '供应方与检验方必须独立');
  ensure(!Object.values(state.releases).some((r) => r.family === delta.family && r.version === delta.version),
    'version_reused', '此台架族的版本号已登记');
  ensure(!own(state.deltas, delta.id), 'delta_identity', '增量版本代号已登记');
  const result = applyDelta(base, delta);
  const resultManifestDigest = stamp(result);
  ensure(resultManifestDigest === delta.resultDigest && result.files.length ===
    base.files.length + delta.adds.length - delta.deletes.length,
    'delta_result', '合成结果清单与声明的完整结果摘要不一致');
  const release = {
    id: delta.id, family: delta.family, version: delta.version, creator: delta.creator,
    signedAt: delta.signedAt, files: result.files, digest: resultManifestDigest,
    received: ctx.now, supplier: supplier.id, inspector: verifier.id,
    artifact, inspection, report, quarantine: null, mode: 'delta',
    derivation: { base: base.id, baseManifest: base.digest, delta: delta.id,
      adds: delta.adds.length, replaces: delta.replaces.length, deletes: delta.deletes.length },
  };
  const record = {
    id: delta.id, family: family.id, version: delta.version, base: base.id, baseManifest: base.digest,
    result: delta.id, resultDigest: resultManifestDigest, signedAt: delta.signedAt,
    changes: delta.changes, digest: delta.digest, supplier: supplier.id, inspector: verifier.id,
    artifact, inspection, report, received: ctx.now, quarantine: null,
  };
  state.deltas[delta.id] = record;
  state.releases[delta.id] = release;
  return {
    id: release.id, version: release.version, manifest: release.digest, mode: 'delta', base: base.id,
    handoff: { fullMembers: base.files.length, shippedMembers: delta.adds.length + delta.replaces.length,
      removedMembers: delta.deletes.length, resultMembers: result.files.length,
      fullBytes: base.files.reduce((sum, row) => sum + row.bytes, 0),
      shippedBytes: delta.adds.concat(delta.replaces).reduce((sum, row) => sum + row.bytes, 0) },
  };
}

export function deltaBaseTrusted(state, release) {
  if (release.mode !== 'delta') return true;
  return releaseAvailable(state, releaseOf(state, release.derivation.base));
}

export function endorseDelta(state, actor, raw, ctx) {
  fields(raw, ['kind', 'plan', 'station', 'proof', 'note']);
  const plan = indexed(state.plans, named(raw.plan), 'plan', '工作单');
  const station = indexed(state.stations, named(raw.station), 'station', '台架');
  permit(state, actor, 'controller', station.pool);
  const progress = plan.progress[station.id];
  ensure(progress && station.reservation?.plan === plan.id, 'endorsement_stage', '台架没有此工作单的在办预装');
  const release = releaseOf(state, plan.release);
  ensure(release.mode === 'delta', 'endorsement_target', '只有合成增量结果需要独立复核背书');
  ensure(actor !== plan.owner && actor !== progress.stagedBy, 'endorsement_independent',
    '背书人员须独立于工作单申请与预装人员');
  ensure(!progress.endorsement, 'endorsement_exists', '该候选已有独立复核背书');
  const proof = digest(raw.proof);
  ensure(!Object.values(state.endorsements).some((row) => row.proof === proof),
    'endorsement_proof', '同一复核证据不能重复背书');
  const endorsement = { id: ctx.request, plan: plan.id, station: station.id, release: release.id,
    base: release.derivation.base, actor, at: ctx.now, proof, note: phrase(raw.note) };
  state.endorsements[endorsement.id] = endorsement;
  progress.endorsement = { id: endorsement.id, actor, at: ctx.now, proof };
  station.reservation.endorsement = endorsement.id;
  return { id: endorsement.id, station: station.id, release: release.id, base: endorsement.base,
    result: release.digest, status: 'endorsed' };
}

export function candidateEndorsed(state, station, release) {
  const id = station.reservation?.endorsement;
  if (!id) return null;
  const endorsement = Object.values(state.endorsements).find((row) => row.id === id);
  if (!endorsement || endorsement.release !== release.id || endorsement.station !== station.id) return null;
  return endorsement;
}

export function candidateMayProceed(state, station, release) {
  if (releaseAvailable(state, release) && deltaBaseTrusted(state, release)) return { proceed: true, basis: 'trusted' };
  const endorsement = candidateEndorsed(state, station, release);
  if (endorsement && releaseAvailable(state, release) && !deltaBaseTrusted(state, release)) {
    return { proceed: true, basis: 'endorsed', endorsement: endorsement.id };
  }
  if (!releaseAvailable(state, release)) return { proceed: false, reason: 'release_untrusted' };
  return { proceed: false, reason: 'delta_base_untrusted' };
}

// 底稿失去信任会传导到以它为合成来源的全部增量结果。
export function affectedClosure(state, roots) {
  const affected = new Set(roots);
  let grew = true;
  while (grew) {
    grew = false;
    for (const release of Object.values(state.releases)) {
      if (release.mode === 'delta' && affected.has(release.derivation.base) && !affected.has(release.id)) {
        affected.add(release.id);
        grew = true;
      }
    }
  }
  return affected;
}

// 只有“结果自身签名仍可信、仅底稿失去信任”且已独立背书的候选可免于撤回。
export function candidateShielded(state, station, affected) {
  if (!station.reservation) return false;
  const plan = own(state.plans, station.reservation.plan);
  const release = plan ? own(state.releases, plan.release) : null;
  if (!release || !releaseAvailable(state, release) || !affected.has(release.id)) return false;
  return Boolean(candidateEndorsed(state, station, release));
}

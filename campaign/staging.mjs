import { checkBundle, fileId } from '../catalog/manifest.mjs';
import { checkDeltaBundle, candidateMayProceed } from '../catalog/delta.mjs';
import { releaseOf } from '../catalog/releases.mjs';
import { ensure, fields, stamp } from '../protocol/value.mjs';
import { installCandidate, stableSlot, stationKeyUsable, stationOf, stationRole } from '../stations/slots.mjs';
import { familyOf } from '../trust/scope.mjs';
import { planOf, recordProgress, slotEntitlement, trialAllowed } from './plan.mjs';

function verifyFull(release, files) {
  const material = checkBundle(release, files);
  return { material, deleted: [] };
}

function verifyDelta(state, release, files) {
  const delta = state.deltas[release.derivation.delta];
  const removed = new Set(delta.changes.deletes.map((row) => row.path));
  for (const item of files) {
    ensure(typeof item?.path === 'string' && !removed.has(item.path),
      'delta_deleted_member', '已删除的条目不能留在候选结果内');
  }
  const material = checkDeltaBundle(delta, files);
  return { material, deleted: delta.changes.deletes.map((row) => row.path) };
}

export function stageBundle(state, actor, raw, ctx) {
  fields(raw, ['kind', 'plan', 'station', 'files']);
  const plan = planOf(state, raw.plan);
  const station = stationOf(state, raw.station);
  stationRole(state, actor, station, 'operator');
  ensure(!station.reservation && !station.trial, 'station_busy', '台架已有预装包');
  stableSlot(state, station);
  slotEntitlement(state, plan, station, ctx.now);
  ensure(stationKeyUsable(state, station, ctx.now), 'station_key', '台架签名资格当前不可用');
  const release = releaseOf(state, plan.release);
  ensure(release.version > station.floor, 'rollback_floor', '版本号必须高于台架已确认的安全下限');
  const { material, deleted } = release.mode === 'delta' ? verifyDelta(state, release, raw.files) :
    verifyFull(release, raw.files);
  const reservation = installCandidate(station, release, material, plan, ctx);
  recordProgress(plan, station, { status: 'staged', stage: ctx.request, staged: ctx.now,
    stagedBy: actor, slot: reservation.slot, manifest: material.digest, mode: release.mode,
    derivation: release.derivation, deleted, handoff: { shipped: material.members, removed: material.removed ?? 0 } });
  return { station: station.id, slot: reservation.slot, boot: station.boot, mode: release.mode,
    checked: material, deleted };
}

export function activateTrial(state, actor, raw, ctx) {
  fields(raw, ['kind', 'plan', 'station', 'stage']);
  const plan = planOf(state, raw.plan);
  const station = stationOf(state, raw.station);
  stationRole(state, actor, station, 'operator');
  const reservation = station.reservation;
  ensure(reservation && reservation.plan === plan.id && reservation.stage === raw.stage &&
    !station.trial, 'activation_stage', '未找到应启用的原预装材料');
  const previous = stableSlot(state, station);
  ensure(trialAllowed(state, plan, station, ctx.now), 'activation_window', '当前不允许试启此工作单');
  ensure(stationKeyUsable(state, station, ctx.now), 'station_key', '台架签名资格当前不可用');
  const slot = station.slots[reservation.slot];
  const release = releaseOf(state, plan.release);
  ensure(slot.release === plan.release && slot.manifest === plan.manifest && slot.version > station.floor,
    'activation_material', '预装材料已不符合批准范围');
  const decision = candidateMayProceed(state, station, release);
  ensure(decision.proceed, decision.reason, '候选仍依赖已不可信的底稿，须完成独立复核背书或重办');
  const family = familyOf(state, station.family);
  const deadline = Math.min(plan.ends, ctx.now + family.sampleTimeout * 1000);
  const nonce = stamp({ station: station.id, plan: plan.id, stage: reservation.stage, trial: ctx.request, activated: ctx.now });
  station.trial = { id: ctx.request, plan: plan.id, station: station.id, release: plan.release,
    actor, slot: reservation.slot, previous, nonce, activated: ctx.now, deadline, samples: {} };
  station.boot = reservation.slot;
  recordProgress(plan, station, { status: 'trial', trial: ctx.request, previous, activated: ctx.now,
    deadline, nonce, observationKey: station.key, trustBasis: decision.basis,
    endorsement: decision.endorsement ?? null });
  return { station: station.id, trial: ctx.request, nonce, slot: station.boot, previous, deadline,
    trustBasis: decision.basis, endorsement: decision.endorsement ?? null };
}

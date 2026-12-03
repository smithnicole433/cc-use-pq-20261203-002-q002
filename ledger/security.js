import { ZERO } from '../wire/envelope.js';
import { canonical, demand, label, safeNum, sha, text } from '../wire/value.js';
import { receiptAt, verifyReceipt } from './receipt.js';
import { getId } from './state.js';

const TARGET_ALIASES = {
  station: ['station', 'from', 'source'],
  credential: ['credential', 'keyId', 'key', 'messageKey', 'message_key_id'],
  stream: ['stream', 'route'],
  fromSequence: ['fromSequence', 'fromSeq', 'startSequence', 'startSeq', 'sinceSeq', 'since']
};

function pick(input, names) {
  for (const name of names) {
    if (input[name] !== undefined && input[name] !== null) {
      return input[name];
    }
  }
  return undefined;
}

export function normalizeTarget(input) {
  demand(input && typeof input === 'object' && !Array.isArray(input),
    'bad_revocation_target', '撤回目标应为对象，写明站点、凭据和签发起点');
  const station = label(pick(input, TARGET_ALIASES.station), '受影响站点');
  const credential = label(pick(input, TARGET_ALIASES.credential), '受影响凭据');
  const rawStream = pick(input, TARGET_ALIASES.stream);
  const stream = rawStream === undefined || rawStream === null || rawStream === ''
    ? null : label(rawStream, '纳入复核的传输流');
  const fromSequence = safeNum(pick(input, TARGET_ALIASES.fromSequence), '签发起点序号', 1, 2_147_483_647);
  return { station, credential, stream, fromSequence };
}

export function parseRevocation(raw) {
  demand(raw && typeof raw === 'object' && !Array.isArray(raw), 'bad_object', '撤回文件应为 JSON 对象');
  const operator = label(raw.operator ?? raw.operatorName ?? raw.submitter, '值班经办人');
  const reason = text(raw.reason ?? raw.note ?? raw.summary, '撤回原因', 400);
  let targetsInput = raw.targets ?? raw.items ?? raw.scopes ?? raw.entries;
  if (targetsInput === undefined) {
    demand(raw.station !== undefined || raw.from !== undefined || raw.source !== undefined,
      'revocation_target_required', '撤回须写明受影响的站点、凭据和应纳入复核的签发起点');
    targetsInput = [{
      station: raw.station ?? raw.from ?? raw.source,
      credential: raw.credential ?? raw.keyId ?? raw.key ?? raw.messageKey,
      stream: raw.stream ?? raw.route ?? null,
      fromSequence: raw.fromSequence ?? raw.fromSeq ?? raw.startSequence ?? raw.startSeq ?? raw.sinceSeq ?? raw.since
    }];
  }
  demand(Array.isArray(targetsInput) && targetsInput.length > 0 && targetsInput.length <= 50,
    'bad_revocation_targets', '撤回目标列表应为 1 到 50 项');
  const targets = targetsInput.map(normalizeTarget);
  const seen = new Set();
  for (const target of targets) {
    const key = `${target.station}/${target.stream ?? '*'}/${target.credential}/${target.fromSequence}`;
    demand(!seen.has(key), 'duplicate_revocation_target', '撤回目标存在重复');
    seen.add(key);
  }
  let id = raw.id ?? raw.revocationId ?? raw.code;
  if (id === undefined || id === null || id === '') {
    id = `rev-${sha(canonical({ operator, reason, targets })).slice(0, 16)}`;
  }
  return { id: label(id, '撤回编号'), operator, reason, targets };
}

export function validateRevocationTargets(trust, targets) {
  for (const target of targets) {
    trust.station(target.station);
    demand(trust.credential(target.station, target.credential),
      'revocation_credential_unknown',
      `信任目录中没有站点 ${target.station} 的凭据 ${target.credential}`, 400);
    if (target.stream !== null) {
      trust.route(target.station, target.stream);
    }
  }
}

export function affectedRouteKeys(trust, targets) {
  const keys = new Set();
  for (const target of targets) {
    if (target.stream !== null) {
      keys.add(trust.route(target.station, target.stream).key);
    } else {
      for (const route of trust.routes()) {
        if (route.from === target.station) {
          keys.add(route.key);
        }
      }
    }
  }
  return [...keys];
}

export function recoverEvent(row) {
  if (!row) {
    return null;
  }
  return {
    index: row.idx,
    kind: row.kind,
    revocationId: row.revocation_id,
    route: row.route,
    materialId: row.material_id,
    sequence: row.seq,
    at: row.at,
    sealId: row.seal,
    digest: row.digest,
    previous: row.prior,
    signature: row.signature,
    statement: JSON.parse(row.body_json)
  };
}

export function appendSecurityEvent(db, seal, event) {
  const last = db.one('SELECT idx,digest FROM security_events ORDER BY idx DESC LIMIT 1');
  const index = (last?.idx ?? 0) + 1;
  const previous = last?.digest ?? ZERO;
  const base = { index, previous, sealId: seal.id, statement: event.statement };
  const bytes = canonical(base);
  const digest = sha(bytes);
  const signature = seal.sign(bytes);
  db.run(`INSERT INTO security_events
    (idx,kind,revocation_id,route,material_id,seq,at,prior,digest,body_json,signature,seal)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
  index, event.kind, event.revocationId ?? null, event.route ?? null, event.materialId ?? null,
  event.sequence ?? null, event.at, previous, digest, JSON.stringify(event.statement), signature, seal.id);
  return { ...base, digest, signature };
}

export function loadRevocations(db) {
  return db.all("SELECT * FROM security_events WHERE kind='revocation' ORDER BY idx")
    .map(row => {
      const proof = recoverEvent(row);
      return {
        index: proof.index,
        digest: proof.digest,
        proof,
        id: proof.statement.id,
        at: proof.statement.at,
        operator: proof.statement.operator,
        reason: proof.statement.reason,
        targets: proof.statement.targets
      };
    });
}

export function matchTargets(targets, scope) {
  const hits = [];
  for (const target of targets) {
    if (target.station !== scope.station || target.credential !== scope.keyId) {
      continue;
    }
    if (target.stream !== null && target.stream !== scope.stream) {
      continue;
    }
    if (scope.seq >= target.fromSequence) {
      hits.push(target);
    }
  }
  return hits;
}

export function allRevocationMatches(records, scope) {
  const matches = [];
  for (const record of records) {
    for (const target of matchTargets(record.targets, scope)) {
      matches.push({ record, target });
    }
  }
  return matches;
}

export function findRevocationMatch(records, scope) {
  return allRevocationMatches(records, scope)[0] ?? null;
}

export function revocationRef(match) {
  if (!match) {
    return null;
  }
  const { record, target } = match;
  return {
    id: record.id,
    index: record.index,
    at: record.at,
    operator: record.operator,
    target: {
      station: target.station,
      credential: target.credential,
      stream: target.stream,
      fromSequence: target.fromSequence
    }
  };
}

export function latestCorrection(db, route, materialId) {
  const row = db.one(`SELECT * FROM security_events
    WHERE kind='correction' AND route=? AND material_id=? ORDER BY idx DESC LIMIT 1`, route, materialId);
  return recoverEvent(row);
}

export function createCorrection(db, seal, revocationProof, record, item, original, at) {
  const statement = {
    kind: 'correction',
    revocationId: record.id,
    at,
    receiver: seal.receiver,
    from: item.claims.from,
    stream: item.claims.stream,
    id: item.id,
    sequence: item.sequence,
    messageDigest: item.digest,
    payloadDigest: item.claims.payloadDigest,
    original: { index: original.index, digest: original.digest },
    operator: record.operator,
    reason: record.reason,
    note: '该材料在撤回登记前已取得正式回执并交付，原回执仍为历史事实；此提示对应原回执，接收方应按撤回范围通知下游并纳入复核。'
  };
  return appendSecurityEvent(db, seal, {
    kind: 'correction',
    revocationId: record.id,
    route: item.route,
    materialId: item.id,
    sequence: item.sequence,
    at,
    statement
  });
}

export function verifySecurityChain(db, trust) {
  const rows = db.all('SELECT * FROM security_events ORDER BY idx');
  const issues = [];
  const add = (row, code) => issues.push({ index: row.idx, kind: row.kind, code });
  let predecessor = ZERO;
  let revocationCount = 0;
  let correctionCount = 0;
  const revocationIds = new Set();
  for (const row of rows) {
    const proof = recoverEvent(row);
    if (proof.previous !== predecessor) {
      add(row, 'security_chain');
    }
    predecessor = proof.digest;
    if (!verifyReceipt(proof, trust.seal)) {
      add(row, 'security_signature');
      continue;
    }
    const statement = proof.statement;
    if (!statement || statement.kind !== row.kind || statement.at !== row.at) {
      add(row, 'security_projection');
      continue;
    }
    if (row.kind === 'revocation') {
      revocationCount += 1;
      revocationIds.add(statement.id);
      if (row.revocation_id !== statement.id) {
        add(row, 'security_projection');
      }
      try {
        validateRevocationTargets(trust, statement.targets);
      } catch {
        add(row, 'revocation_target');
      }
    } else {
      correctionCount += 1;
      if (row.revocation_id !== statement.revocationId || !revocationIds.has(statement.revocationId)) {
        add(row, 'correction_revocation_missing');
      }
      if (row.route !== `${statement.from}/${statement.stream}`) {
        add(row, 'security_projection');
      }
      const item = getId(db, row.route, row.material_id);
      if (!item || item.digest !== statement.messageDigest || item.sequence !== statement.sequence
          || item.claims.from !== statement.from || item.claims.stream !== statement.stream) {
        add(row, 'correction_material_binding');
      }
      const original = receiptAt(db, statement.original?.index);
      if (!original || original.digest !== statement.original?.digest
          || original.statement?.kind !== 'released') {
        add(row, 'correction_original_binding');
      }
    }
  }
  return { tail: rows.at(-1)?.idx ?? 0, revocations: revocationCount, corrections: correctionCount, issues };
}

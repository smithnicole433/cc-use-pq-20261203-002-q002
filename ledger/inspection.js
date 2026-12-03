import { ZERO } from '../wire/envelope.js';
import { canonical, demand, label, safeNum, sha, shape } from '../wire/value.js';
import { auditReceiptProjection, dispositionFor, receiptAt, receiptPage, verifyReceipt } from './receipt.js';
import { authenticateRetained, verifyFreeze } from './provenance.js';
import { buffered, getAt, getId, pageReleased, stream } from './state.js';
import {
  findRevocationMatch, latestCorrection, loadRevocations, revocationRef, verifySecurityChain
} from './security.js';

function filterPage(raw, afterLabel = '游标', defaultLimit = 25) {
  shape(raw, [], ['after', 'limit']);
  return {
    after: raw.after === undefined ? 0 : safeNum(raw.after, afterLabel, 0),
    limit: raw.limit === undefined ? defaultLimit : safeNum(raw.limit, '页大小', 1, 100)
  };
}

function present(item) {
  return {
    id: item.id,
    sequence: item.sequence,
    digest: item.digest,
    state: item.state,
    holds: item.holds,
    firstSeen: item.firstSeen,
    mediaType: item.claims.mediaType,
    handling: item.claims.handling,
    payloadDigest: item.claims.payloadDigest
  };
}

export function listHolding(db, trust, from, streamId, filters) {
  const { after, limit } = filterPage(filters);
  const route = trust.route(label(from, '来源站'), label(streamId, '传输流')).key;
  return db.read(() => {
    const data = buffered(db, route, after, limit + 1);
    const records = loadRevocations(db);
    const items = data.slice(0, limit).map(item => {
      const match = findRevocationMatch(records, {
        station: item.claims.from, keyId: item.claims.keyId,
        stream: item.claims.stream, seq: item.sequence
      });
      return { ...present(item), revocation: revocationRef(match) };
    });
    return { stream: stream(db, route), items, next: data.length > limit ? items.at(-1).sequence : null };
  });
}

function ownReceipt(receipt, item, receiver) {
  const note = receipt?.statement;
  return note && note.receiver === receiver && note.from === item.claims.from && note.stream === item.claims.stream
    && note.id === item.id && note.sequence === item.sequence && note.messageDigest === item.digest
    && note.payloadDigest === item.claims.payloadDigest;
}

function linked(db, receipt) {
  const predecessor = receipt.index === 1 ? ZERO : receiptAt(db, receipt.index - 1)?.digest;
  return predecessor && receipt.previous === predecessor;
}

export function releasedMaterials(db, trust, from, streamId, filters, delivery = null, at = null) {
  const { after, limit } = filterPage(filters, '回执游标', 10);
  demand(limit <= 20, 'export_limit', '单次最多导出 20 件材料');
  const route = trust.route(label(from, '来源站'), label(streamId, '传输流')).key;
  const page = db.read(() => {
    const current = stream(db, route);
    demand(!current?.frozen, 'stream_frozen', '保全中的传输流不能导出', 409);
    const records = loadRevocations(db);
    const rows = pageReleased(db, route, after, limit + 1);
    const items = rows.slice(0, limit).map(item => {
      const proof = receiptAt(db, item.releasedAtIndex);
      const verified = authenticateRetained(db, trust, item);
      demand(proof?.statement.kind === 'released' && ownReceipt(proof, item, trust.localStation)
        && verifyReceipt(proof, trust.seal) && linked(db, proof),
      'export_integrity', '导出材料或放行凭据的完整性校验失败', 409);
      const match = findRevocationMatch(records, {
        station: item.claims.from, keyId: item.claims.keyId,
        stream: item.claims.stream, seq: item.sequence
      });
      return {
        ...present(item),
        keyId: item.claims.keyId,
        pin: item.pin,
        content: verified.bytes.toString('base64'),
        receipt: proof,
        revocation: revocationRef(match),
        correction: latestCorrection(db, route, item.id)
      };
    });
    return { items, next: rows.length > limit ? items.at(-1).receipt.index : null };
  });
  if (delivery?.destination) {
    demand(at, 'delivery_time', '交付登记缺少时间戳', 500);
    db.write(() => {
      for (const item of page.items) {
        const key = trust.credential(from, item.keyId);
        db.run(`INSERT INTO deliveries
          (route,material_id,seq,receipt_index,message_digest,payload_digest,key_id,key_fingerprint,pin,destination,operator,at)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
        route, item.id, item.sequence, item.receipt.index, item.digest, item.payloadDigest,
        item.keyId, key?.fingerprint ?? null, item.pin, delivery.destination, delivery.operator, at);
      }
    });
  }
  return page;
}

function deliveryView(db, row, trust) {
  const [station] = row.route.split('/');
  const credential = trust.credential(station, row.key_id);
  const proof = receiptAt(db, row.receipt_index);
  return {
    index: row.idx,
    at: row.at,
    destination: row.destination,
    operator: row.operator,
    route: row.route,
    id: row.material_id,
    sequence: row.seq,
    receiptIndex: row.receipt_index,
    messageDigest: row.message_digest,
    payloadDigest: row.payload_digest,
    credential: { id: row.key_id, fingerprint: row.key_fingerprint ?? credential?.fingerprint ?? null },
    receiptVerified: proof ? verifyReceipt(proof, trust.seal) : false,
    pin: row.pin
  };
}

export function listDeliveries(db, trust, from, streamId, materialId = null) {
  const source = label(from, '来源站');
  const streamName = label(streamId, '传输流');
  const route = trust.route(source, streamName).key;
  return db.read(() => {
    if (materialId) {
      const id = label(materialId, '材料编号');
      const item = getId(db, route, id);
      demand(item, 'material_absent', '未找到该流登记的材料', 404);
      const rows = db.all('SELECT * FROM deliveries WHERE route=? AND material_id=? ORDER BY idx', route, id);
      const records = loadRevocations(db);
      const match = findRevocationMatch(records, {
        station: item.claims.from, keyId: item.claims.keyId,
        stream: item.claims.stream, seq: item.sequence
      });
      const releaseProof = item.releasedAtIndex ? receiptAt(db, item.releasedAtIndex) : null;
      return {
        route,
        id,
        state: item.state,
        registered: rows.length > 0,
        destination: rows.length > 0 ? rows.at(-1).destination : 'unknown',
        credential: {
          id: item.claims.keyId,
          fingerprint: trust.credential(item.claims.from, item.claims.keyId)?.fingerprint ?? null
        },
        pin: item.pin,
        payloadDigest: item.claims.payloadDigest,
        receipt: releaseProof,
        receiptVerified: releaseProof ? verifyReceipt(releaseProof, trust.seal) : false,
        revocation: revocationRef(match),
        correction: latestCorrection(db, route, id),
        entries: rows.map(row => deliveryView(db, row, trust))
      };
    }
    const rows = db.all('SELECT * FROM deliveries WHERE route=? ORDER BY idx', route);
    return {
      route,
      entries: rows.map(row => deliveryView(db, row, trust)),
      next: null
    };
  });
}

export function listRevocationView(db) {
  return db.read(() => ({
    revocations: loadRevocations(db).map(record => ({
      id: record.id,
      index: record.index,
      at: record.at,
      operator: record.operator,
      reason: record.reason,
      targets: record.targets
    }))
  }));
}

export function securityStatus(db, trust, source = null) {
  const routes = source === null ? trust.routes()
    : trust.routes().filter(route => route.from === label(source, '来源站'));
  return db.read(() => {
    const records = loadRevocations(db);
    const perRoute = routes.map(route => {
      const current = stream(db, route.key);
      const packets = db.all(`SELECT route,id,seq,digest,prior,state,claim_json,signature,pin,first_seen,holds_json,release_order
        FROM packets WHERE route=? ORDER BY seq`, route.key)
        .map(row => ({
          route: row.route, id: row.id, sequence: row.seq, digest: row.digest,
          state: row.state, claims: JSON.parse(row.claim_json), pin: row.pin,
          firstSeen: row.first_seen, holds: JSON.parse(row.holds_json),
          releasedAtIndex: row.release_order
        }));
      const bucket = {
        route: route.key, source: route.from, stream: route.stream,
        watermark: current?.sequence ?? 0, frozen: Boolean(current?.frozen),
        pendingReview: [], deliveredNeedingNotice: [], denied: [], available: []
      };
      for (const item of packets) {
        const match = findRevocationMatch(records, {
          station: item.claims.from, keyId: item.claims.keyId,
          stream: item.claims.stream, seq: item.sequence
        });
        const base = {
          id: item.id, sequence: item.sequence, digest: item.digest, state: item.state,
          holds: item.holds, keyId: item.claims.keyId, mediaType: item.claims.mediaType,
          handling: item.claims.handling, firstSeen: item.firstSeen
        };
        if (!match) {
          if (item.state === 'released') {
            bucket.available.push({ ...base, receiptIndex: item.releasedAtIndex });
          }
          continue;
        }
        const ref = revocationRef(match);
        if (item.state === 'released') {
          bucket.deliveredNeedingNotice.push({
            ...base, revocation: ref, receiptIndex: item.releasedAtIndex,
            correction: latestCorrection(db, route.key, item.id)
          });
        } else if (item.state === 'denied') {
          bucket.denied.push({ ...base, revocation: ref });
        } else {
          bucket.pendingReview.push({ ...base, revocation: ref });
        }
      }
      return bucket;
    });
    return {
      revocations: records.map(record => ({
        id: record.id, at: record.at, operator: record.operator, reason: record.reason, targets: record.targets
      })),
      routes: perRoute
    };
  });
}

export function auditSecurity(db, trust) {
  return db.read(() => verifySecurityChain(db, trust));
}

function eventName(receipt) {
  return `${receipt.statement.from}/${receipt.statement.stream}`;
}

export function verifyLedger(db, trust, filters) {
  const { after, limit } = filterPage(filters, '回执游标');
  return db.read(() => {
    const report = [];
    const add = (index, code) => report.push({ index, code });
    const last = db.one('SELECT max(idx) AS tail FROM signed_receipts').tail ?? 0;
    demand(after <= last, 'invalid_cursor', '游标超过当前回执尾端');
    const end = Math.min(last, after + limit);
    const notes = new Map(receiptPage(db, after, limit).map(row => [row.index, row]));
    let predecessor = after === 0 ? ZERO : receiptAt(db, after)?.digest;
    if (!predecessor) {
      add(after, 'page_boundary_absent');
    }
    for (let index = after + 1; index <= end; index += 1) {
      const proof = notes.get(index);
      if (!proof) {
        add(index, 'missing_receipt');
        predecessor = null;
        continue;
      }
      if (proof.previous !== predecessor) {
        add(index, 'broken_chain');
      }
      predecessor = proof.digest;
      if (!verifyReceipt(proof, trust.seal) || !auditReceiptProjection(db, proof)) {
        add(index, 'receipt_integrity');
        continue;
      }
      const route = eventName(proof);
      const item = getId(db, route, proof.statement.id);
      if (proof.statement.kind === 'frozen') {
        if (!verifyFreeze(trust, stream(db, route), route, proof)) {
          add(index, 'freeze_projection');
        }
        continue;
      }
      if (!item || !ownReceipt(proof, item, trust.localStation) || sha(canonical(item.claims)) !== item.digest) {
        add(index, 'material_binding');
        continue;
      }
      if (dispositionFor(db, route, item.id)?.index === index && item.state !== proof.statement.kind) {
        add(index, 'disposition_projection');
      }
      if (proof.statement.kind === 'released' && item.releasedAtIndex !== index) {
        add(index, 'released_integrity');
      }
      try {
        authenticateRetained(db, trust, item);
      } catch {
        add(index, 'material_provenance');
      }
    }
    return { after, through: end, tail: last, issues: report, next: end < last ? end : null };
  });
}

export function watermarkAudit(db, trust, from, streamId, filters) {
  const { after, limit } = filterPage(filters, '序号游标');
  const route = trust.route(label(from, '来源站'), label(streamId, '传输流')).key;
  return db.read(() => {
    const current = stream(db, route);
    if (!current) {
      return { stream: null, through: 0, issues: [], next: null };
    }
    demand(after <= current.sequence, 'invalid_cursor', '水位游标超出已处置序号');
    const through = Math.min(current.sequence, after + limit);
    const issues = [];
    let preceding = after === 0 ? ZERO : getAt(db, route, after)?.digest;
    for (let seq = after + 1; seq <= through; seq += 1) {
      const item = getAt(db, route, seq);
      if (!item || item.prior !== preceding || !['denied', 'released'].includes(item.state)) {
        issues.push({ seq, code: 'inconsistent_stream' });
      }
      preceding = item?.digest;
    }
    if (through === current.sequence && preceding !== current.digest) {
      issues.push({ seq: through, code: 'watermark_digest' });
    }
    return { stream: current, issues, through, next: through < current.sequence ? through : null };
  });
}

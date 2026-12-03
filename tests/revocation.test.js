import assert from 'node:assert/strict';
import { sign, createPublicKey } from 'node:crypto';
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { checkServerIdentity } from 'node:tls';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import test from 'node:test';
import { promisify } from 'node:util';
import { openGateway } from '../gateway/application.js';
import { createTransport } from '../gateway/https.js';
import { verifyReceipt } from '../ledger/receipt.js';
import { sampleKeys } from '../samples/local-authority.js';
import { canonical, sha } from '../wire/value.js';
import { ZERO } from '../wire/envelope.js';
import { code, enc, fixture } from './setup.js';

const exec = promisify(execFile);

const CLOCK = '2026-12-03T01:00:00.000Z';
const PIN = 'f'.repeat(64);

function multiTrust(signing, rotate, seal, streams) {
  return {
    localStation: 'receiving',
    maxAgeSeconds: 1800,
    futureSeconds: 20,
    stations: [{
      id: 'factory',
      certificatePins: [PIN],
      messageKeys: [
        { id: 'signing', publicKey: signing.publicPem, notBefore: '2025-01-01T00:00:00.000Z', notAfter: '2030-01-01T00:00:00.000Z' },
        { id: 'rotate', publicKey: rotate.publicPem, notBefore: '2025-01-01T00:00:00.000Z', notAfter: '2030-01-01T00:00:00.000Z' }
      ]
    }],
    routes: streams.map(stream => ({ from: 'factory', stream, maxAhead: 8, mediaTypes: ['text/plain'] })),
    receiptSeal: { id: 'receipt-seal', publicKey: seal.publicPem }
  };
}

function frame(keyPair, patch = {}, body = '合成材料') {
  const bytes = Buffer.from(body);
  const claims = {
    version: 1, from: 'factory', to: 'receiving', stream: 'design', id: 'piece',
    seq: 1, prior: ZERO, sentAt: CLOCK, keyId: 'signing', mediaType: 'text/plain',
    handling: 'routine', payloadDigest: sha(bytes), ...patch
  };
  const signature = sign(null, Buffer.from(canonical(claims)), keyPair.privatePem).toString('base64');
  return { raw: { claims, signature, content: bytes.toString('base64') }, digest: sha(canonical(claims)), claims };
}

function revocation(targets, extra = {}) {
  return { id: 'rev-test-01', operator: 'security-duty', reason: '协作站紧急报告签发资格撤回', targets, ...extra };
}

function harness(t, trust, sealPrivatePem) {
  const dir = mkdtempSync(join(tmpdir(), 'revocation-case-'));
  const settings = {
    trust, database: join(dir, 'receiving.sqlite'),
    signingMaterial: () => sealPrivatePem
  };
  let active = openGateway(settings, () => CLOCK);
  t.after(() => {
    try { active.close(); } catch { /* already closed */ }
    rmSync(dir, { recursive: true, force: true });
  });
  return {
    dir, settings,
    get gw() { return active; },
    reopen() {
      try { active.close(); } catch { /* ignore */ }
      active = openGateway(settings, () => CLOCK);
      return active;
    }
  };
}

function keyFingerprint(keyPair) {
  return sha(createPublicKey(keyPair.publicPem).export({ type: 'spki', format: 'der' }));
}

test('撤回登记立即生效、内容校验严格且跨重启保留', t => {
  const signing = sampleKeys();
  const rotate = sampleKeys();
  const seal = sampleKeys();
  const h = harness(t, multiTrust(signing, rotate, seal, ['design']), seal.privatePem);
  const { gw } = h;

  assert.throws(() => gw.revoke(revocation([{ station: 'factory', credential: 'missing', stream: 'design', fromSequence: 1 }],
    { id: 'rev-bad-key' })), code('revocation_credential_unknown', 400));
  assert.throws(() => gw.revoke(revocation([{ station: 'ghost', credential: 'signing', stream: 'design', fromSequence: 1 }],
    { id: 'rev-bad-station' })), code('station_not_allowed', 403));

  const record = gw.revoke(revocation([
    { station: 'factory', credential: 'signing', stream: 'design', fromSequence: 2 }
  ]));
  assert.equal(record.replayed, false);
  assert.equal(record.revocation.statement.id, 'rev-test-01');
  assert.equal(gw.revocations().revocations.length, 1);
  assert.equal(gw.revoke(revocation([
    { station: 'factory', credential: 'signing', stream: 'design', fromSequence: 2 }
  ])).replayed, true);
  assert.throws(() => gw.revoke(revocation([
    { station: 'factory', credential: 'signing', stream: 'design', fromSequence: 3 }
  ])), code('revocation_conflict', 409));

  const reopened = h.reopen();
  const listed = reopened.revocations();
  assert.equal(listed.revocations.length, 1);
  assert.equal(listed.revocations[0].targets[0].fromSequence, 2);
  assert.deepEqual(reopened.auditSecurity().issues, []);
});

test('变序一：撤回前暂存的后件在首件补齐后不得按旧决定放行，拒绝留下正式记录和水位', t => {
  const signing = sampleKeys();
  const rotate = sampleKeys();
  const seal = sampleKeys();
  const h = harness(t, multiTrust(signing, rotate, seal, ['design']), seal.privatePem);
  const { gw } = h;

  const head = frame(signing, { id: 'rev-head', seq: 1, prior: ZERO }, '撤回起点之前的首件');
  const late = frame(signing, { id: 'rev-late', seq: 2, prior: head.digest }, '撤回范围内的后件');

  const early = gw.receive(PIN, late.raw);
  assert.equal(early.watermark, 0);
  assert.equal(early.receipt.statement.kind, 'buffered');
  assert.deepEqual(gw.export('factory', 'design').items, []);

  gw.revoke(revocation([
    { station: 'factory', credential: 'signing', stream: 'design', fromSequence: 2 }
  ]));

  const holding = gw.holdings('factory', 'design');
  assert.equal(holding.items[0].id, 'rev-late');
  assert.equal(holding.items[0].revocation.id, 'rev-test-01');
  assert.deepEqual(holding.items[0].holds, []);

  const headReply = gw.receive(PIN, head.raw);
  assert.equal(headReply.watermark, 1);
  assert.equal(headReply.receipt.statement.kind, 'released');
  assert.equal(headReply.revocation, null);

  const lateView = gw.receipt(PIN, 'design', 'rev-late');
  assert.equal(lateView.receipt.statement.kind, 'held');
  assert.deepEqual(lateView.receipt.statement.detail.reasons, ['credential_revoked']);
  assert.equal(lateView.receipt.statement.detail.revocation.id, 'rev-test-01');
  assert.equal(lateView.correction, null);

  const exported = gw.export('factory', 'design');
  assert.deepEqual(exported.items.map(item => item.id), ['rev-head']);
  assert.equal(exported.items[0].revocation, null);

  const decision = {
    id: 'rev-late', digest: late.digest, decision: 'deny',
    operator: 'security-duty', reason: '凭据已撤回，复核拒绝该待处置材料'
  };
  const denied = gw.review('factory', 'design', decision);
  assert.equal(denied.watermark, 2);
  assert.equal(denied.reviewed.statement.kind, 'denied');
  assert.equal(denied.reviewed.statement.detail.revocation.id, 'rev-test-01');
  assert.equal(gw.review('factory', 'design', decision).replayed, true);

  const next = frame(signing, { id: 'rev-new', seq: 3, prior: late.digest }, '撤回后用旧资格新提交的来件');
  const newReply = gw.receive(PIN, next.raw);
  assert.equal(newReply.receipt.statement.kind, 'held');
  assert.equal(newReply.receipt.statement.detail.reasons[0], 'credential_revoked');
  assert.equal(newReply.watermark, 2);

  assert.deepEqual(gw.auditStream('factory', 'design').issues, []);
  assert.equal(gw.auditStream('factory', 'design').stream.sequence, 2);
  assert.deepEqual(gw.audit().issues, []);
  const securityAudit = gw.auditSecurity();
  assert.deepEqual(securityAudit.issues, []);
  assert.equal(securityAudit.revocations, 1);
  assert.equal(securityAudit.corrections, 0);

  const status = gw.securityStatus('factory');
  const design = status.routes.find(route => route.stream === 'design');
  assert.deepEqual(design.pendingReview.map(item => item.id), ['rev-new']);
  assert.deepEqual(design.denied.map(item => item.id), ['rev-late']);
  assert.deepEqual(design.available.map(item => item.id), ['rev-head']);
});

test('变序二：同一流混有其他有效凭据时，合格补件正常放行而撤回件保持隔离并可续办水位', t => {
  const signing = sampleKeys();
  const rotate = sampleKeys();
  const seal = sampleKeys();
  const h = harness(t, multiTrust(signing, rotate, seal, ['mix', 'archive', 'legacy', 'bounded']), seal.privatePem);
  const { gw } = h;
  const sealView = { id: 'receipt-seal', key: seal.publicKey };

  const mixHead = frame(rotate, { id: 'mix-head', stream: 'mix', seq: 1, prior: ZERO, keyId: 'rotate' }, '仍合格凭据的首件');
  const mixTail = frame(signing, { id: 'mix-tail', stream: 'mix', seq: 2, prior: mixHead.digest }, '撤回凭据的后件');
  const archiveOld = frame(signing, { id: 'old-archive', stream: 'archive', seq: 1 }, '发现前已交付件');
  const legacyOld = frame(signing, { id: 'old-legacy', stream: 'legacy', seq: 1 }, '旧库无去向登记件');
  const bounded = frame(signing, { id: 'bounded-head', stream: 'bounded', seq: 1 }, '起点之前的来件');

  assert.equal(gw.receive(PIN, mixTail.raw).receipt.statement.kind, 'buffered');
  const archiveReceipt = gw.receive(PIN, archiveOld.raw).receipt;
  assert.equal(archiveReceipt.statement.kind, 'released');
  gw.receive(PIN, legacyOld.raw);
  gw.receive(PIN, bounded.raw);

  const delivered = gw.export('factory', 'archive', {}, {
    destination: 'downstream-archive', operator: 'security-duty'
  });
  assert.equal(delivered.items[0].id, 'old-archive');
  assert.equal(delivered.items[0].receipt.index, archiveReceipt.index);
  const oldStyle = gw.export('factory', 'legacy');
  assert.deepEqual(oldStyle.items.map(item => item.id), ['old-legacy']);

  const reg = gw.revoke(revocation([
    { station: 'factory', credential: 'signing', stream: 'mix', fromSequence: 1 },
    { station: 'factory', credential: 'signing', stream: 'archive', fromSequence: 1 },
    { station: 'factory', credential: 'signing', stream: 'legacy', fromSequence: 1 },
    { station: 'factory', credential: 'signing', stream: 'bounded', fromSequence: 5 }
  ]));
  assert.equal(reg.effects.corrections.length, 2);
  assert.deepEqual(reg.effects.corrections.map(item => item.id).sort(), ['old-archive', 'old-legacy']);
  assert.deepEqual(reg.effects.pending.map(item => item.id), ['mix-tail']);

  const boundedReply = gw.receive(PIN, bounded.raw);
  assert.equal(boundedReply.receipt.statement.kind, 'released');
  assert.equal(boundedReply.revocation, null);

  const mixHeadReply = gw.receive(PIN, mixHead.raw);
  assert.equal(mixHeadReply.watermark, 1);
  assert.equal(mixHeadReply.receipt.statement.kind, 'released');
  assert.equal(mixHeadReply.revocation, null);

  const mixTailView = gw.receipt(PIN, 'mix', 'mix-tail');
  assert.equal(mixTailView.receipt.statement.kind, 'held');
  assert.equal(mixTailView.receipt.statement.detail.revocation.target.stream, 'mix');

  const denied = gw.review('factory', 'mix', {
    id: 'mix-tail', digest: mixTail.digest, decision: 'deny',
    operator: 'security-duty', reason: '复核确认拒绝混入链中的撤回凭据件'
  });
  assert.equal(denied.watermark, 2);

  const mixNext = frame(rotate, { id: 'mix-next', stream: 'mix', seq: 3, prior: mixTail.digest, keyId: 'rotate' }, '合格凭据后续件');
  const nextReply = gw.receive(PIN, mixNext.raw);
  assert.equal(nextReply.receipt.statement.kind, 'released');
  assert.equal(nextReply.watermark, 3);

  const archiveView = gw.receipt(PIN, 'archive', 'old-archive');
  assert.equal(archiveView.receipt.index, archiveReceipt.index);
  assert.equal(archiveView.receipt.statement.kind, 'released');
  assert.equal(gw.verifySignature(archiveView.receipt), true);
  assert.ok(archiveView.correction);
  assert.equal(verifyReceipt(archiveView.correction, sealView), true);
  assert.equal(archiveView.correction.statement.original.index, archiveReceipt.index);
  assert.equal(archiveView.correction.statement.revocationId, 'rev-test-01');

  const delivery = gw.deliveries('factory', 'archive', 'old-archive');
  assert.equal(delivery.registered, true);
  assert.equal(delivery.destination, 'downstream-archive');
  assert.equal(delivery.credential.id, 'signing');
  assert.equal(delivery.credential.fingerprint, keyFingerprint(signing));
  assert.equal(delivery.entries[0].receiptVerified, true);
  assert.equal(delivery.correction.digest, archiveView.correction.digest);

  const unknown = gw.deliveries('factory', 'legacy', 'old-legacy');
  assert.equal(unknown.registered, false);
  assert.equal(unknown.destination, 'unknown');
  assert.equal(unknown.entries.length, 0);
  assert.equal(unknown.credential.fingerprint, keyFingerprint(signing));
  assert.ok(unknown.correction);

  const archiveExport = gw.export('factory', 'archive');
  assert.equal(archiveExport.items[0].id, 'old-archive');
  assert.equal(archiveExport.items[0].revocation.id, 'rev-test-01');
  assert.ok(archiveExport.items[0].correction);
  const mixExport = gw.export('factory', 'mix');
  assert.deepEqual(mixExport.items.map(item => item.id), ['mix-head', 'mix-next']);

  const status = gw.securityStatus('factory');
  const mixBucket = status.routes.find(route => route.stream === 'mix');
  assert.deepEqual(mixBucket.available.map(item => item.id), ['mix-head', 'mix-next']);
  assert.deepEqual(mixBucket.denied.map(item => item.id), ['mix-tail']);
  const archiveBucket = status.routes.find(route => route.stream === 'archive');
  assert.equal(archiveBucket.deliveredNeedingNotice.length, 1);
  assert.equal(archiveBucket.deliveredNeedingNotice[0].id, 'old-archive');
  assert.equal(archiveBucket.deliveredNeedingNotice[0].correction.statement.revocationId, 'rev-test-01');
  const legacyBucket = status.routes.find(route => route.stream === 'legacy');
  assert.equal(legacyBucket.deliveredNeedingNotice.length, 1);
  assert.equal(legacyBucket.deliveredNeedingNotice[0].correction.digest, unknown.correction.digest);

  assert.deepEqual(gw.audit().issues, []);
  assert.deepEqual(gw.auditSecurity().issues, []);
  assert.deepEqual(gw.auditStream('factory', 'mix').issues, []);
});

test('撤回在复用中的 TLS 连接上立即生效，旧连接不能继续放行受影响来件', async t => {
  const f = fixture(t, true);
  const server = createTransport(f.gateway, f.pins.server);
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const port = server.address().port;
  const agent = new HttpsAgent({ keepAlive: true, maxSockets: 2 });
  t.after(() => agent.destroy());

  const post = payload => new Promise((resolve, reject) => {
    const body = Buffer.from(JSON.stringify(payload));
    const req = httpsRequest({
      hostname: '127.0.0.1', port, path: '/v1/frames', method: 'POST', agent,
      key: f.pins.factory.key, cert: f.pins.factory.cert, ca: f.pins.factory.ca,
      minVersion: 'TLSv1.3', rejectUnauthorized: true, servername: 'localhost',
      checkServerIdentity: (hostname, certificate) => checkServerIdentity(hostname, certificate),
      headers: { 'content-type': 'application/json', 'content-length': body.length }
    }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => resolve({
        status: response.statusCode, json: JSON.parse(Buffer.concat(chunks).toString()), socket: response.socket
      }));
    });
    req.on('error', reject);
    req.setTimeout(8000, () => req.destroy(new Error('timeout')));
    req.end(body);
  });

  const first = await post(enc(f.factory));
  assert.equal(first.status, 200);
  assert.equal(first.json.data.receipt.statement.kind, 'released');

  f.gateway.revoke(revocation([
    { station: 'factory', credential: 'signing', stream: 'design', fromSequence: 2 }
  ], { id: 'rev-tls-01' }));

  const secondRaw = enc(f.factory, {
    seq: 2, id: 'tls-revoked-second',
    prior: sha(canonical(enc(f.factory).claims))
  });
  const second = await post(secondRaw);
  assert.equal(second.status, 202);
  assert.equal(second.json.data.receipt.statement.kind, 'held');
  assert.equal(second.json.data.receipt.statement.detail.revocation.id, 'rev-tls-01');
  assert.equal(second.json.data.watermark, 1);
  assert.equal(second.socket, first.socket, '第二次请求复用了既有 TLS 连接');

  const queried = await new Promise((resolve, reject) => {
    const req = httpsRequest({
      hostname: '127.0.0.1', port,
      path: '/v1/receipts/design/tls-revoked-second', method: 'GET', agent,
      key: f.pins.factory.key, cert: f.pins.factory.cert, ca: f.pins.factory.ca,
      minVersion: 'TLSv1.3', rejectUnauthorized: true, servername: 'localhost',
      checkServerIdentity: (hostname, certificate) => checkServerIdentity(hostname, certificate)
    }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => resolve({ status: response.statusCode, json: JSON.parse(Buffer.concat(chunks).toString()) }));
    });
    req.on('error', reject);
    req.end();
  });
  assert.equal(queried.status, 200);
  assert.equal(queried.json.data.receipt.statement.kind, 'held');
});

test('撤回 CLI 在独立进程中完成登记、列表、状态与安全审计，别名与幂等可用', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'revoke-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const seal = sampleKeys();
  const signing = sampleKeys();
  writeFileSync(join(dir, 'seal.pem'), seal.privatePem, { mode: 0o600 });
  const trust = multiTrust(signing, sampleKeys(), seal, ['design']);
  const configPath = join(dir, 'receive.json');
  writeFileSync(configPath, JSON.stringify({
    trust, database: 'cli.sqlite', sealKey: 'seal.pem',
    tls: { key: 'unused-key.pem', cert: 'unused-cert.pem', ca: 'unused-ca.pem' }, port: 0
  }), { mode: 0o600 });
  const revokePath = join(dir, 'revoke.json');
  writeFileSync(revokePath, JSON.stringify({
    id: 'cli-rev-1', operator: 'security-duty', reason: 'CLI 撤回登记验证',
    targets: [{ station: 'factory', credential: 'signing', stream: 'design', fromSequence: 2 }]
  }), { mode: 0o600 });
  const gatewayBin = join(import.meta.dirname, '..', 'bin', 'gateway.js');
  async function cli(...args) {
    const { stdout } = await exec(process.execPath, [gatewayBin, ...args], { timeout: 15000 });
    return JSON.parse(stdout);
  }

  const registered = await cli('revoke', configPath, revokePath);
  assert.equal(registered.revocation.statement.id, 'cli-rev-1');
  assert.equal(registered.replayed, false);
  const repeated = await cli('revocation', configPath, revokePath);
  assert.equal(repeated.replayed, true);
  const listed = await cli('revocations', configPath);
  assert.equal(listed.revocations.length, 1);
  assert.equal(listed.revocations[0].targets[0].fromSequence, 2);
  const status = await cli('security-status', configPath, 'factory');
  assert.equal(status.routes.length, 1);
  assert.equal(status.routes[0].route, 'factory/design');
  const securityAudit = await cli('audit-security', configPath);
  assert.deepEqual(securityAudit.issues, []);
  const help = await exec(process.execPath, [gatewayBin, '--help'], { timeout: 15000 });
  assert.ok(JSON.parse(help.stdout).commands.some(line => line.startsWith('revoke ')));
});

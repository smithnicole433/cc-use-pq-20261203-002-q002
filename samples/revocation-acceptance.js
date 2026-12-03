import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { createPublicKey, sign } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { localAuthority, sampleKeys } from './local-authority.js';
import { createLink } from '../delivery/link.js';
import { verifyReceipt } from '../ledger/receipt.js';
import { ZERO } from '../wire/envelope.js';
import { canonical, sha } from '../wire/value.js';

const exec = promisify(execFile);
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const now = '2026-12-03T07:10:00.000Z';

async function write(dir, name, value) {
  const path = join(dir, name);
  await writeFile(path, typeof value === 'string' ? value : JSON.stringify(value, null, 2), { mode: 0o600 });
  return path;
}

async function cli(tool, ...args) {
  const result = await exec(process.execPath, [join(root, 'bin', `${tool}.js`), ...args], {
    cwd: root, timeout: 20000, maxBuffer: 1 << 20
  });
  return JSON.parse(result.stdout);
}

function multiKeyRegistry(pki, signing, rotate, seal) {
  const key = (id, pair) => ({
    id, publicKey: pair.publicPem,
    notBefore: '2025-01-01T00:00:00.000Z', notAfter: '2030-01-01T00:00:00.000Z'
  });
  return {
    localStation: 'receiving',
    maxAgeSeconds: 1800,
    futureSeconds: 20,
    stations: [{
      id: 'factory',
      certificatePins: [pki.factory.pin],
      messageKeys: [key('signing', signing), key('rotate', rotate)]
    }],
    routes: ['design', 'mix', 'archive', 'legacy'].map(stream => ({
      from: 'factory', stream, maxAhead: 8, mediaTypes: ['text/plain']
    })),
    receiptSeal: { id: 'receipt-seal', publicKey: seal.publicPem }
  };
}

function signedFrame(pair, keyId, spec, body) {
  const bytes = Buffer.from(body);
  const claims = {
    version: 1, from: 'factory', to: 'receiving', keyId, mediaType: 'text/plain',
    handling: 'routine', sentAt: now, payloadDigest: sha(bytes),
    prior: ZERO, ...spec
  };
  const signature = sign(null, Buffer.from(canonical(claims)), pair.privatePem).toString('base64');
  return { raw: { claims, signature, content: bytes.toString('base64') }, digest: sha(canonical(claims)) };
}

const dir = await mkdtemp(join(tmpdir(), 'revocation-walk-'));
let server;
let stopped;
const report = { steps: [] };
function note(step, detail) {
  report.steps.push({ step, ...detail });
  console.log(JSON.stringify({ step, ...detail }, null, 2));
}

try {
  const pki = localAuthority(dir);
  const signing = sampleKeys();   // 被撤回的旧签发凭据 K1
  const rotate = sampleKeys();    // 同一站点仍合格的轮换凭据 K2
  const seal = sampleKeys();      // 接收站回执印鉴
  const receiptKey = await write(dir, 'receipt-key.pem', seal.privatePem);
  const receiptPublic = await write(dir, 'receipt-public.pem', seal.publicPem);
  const signingKey = await write(dir, 'signing-key.pem', signing.privatePem);
  const receiveConfig = await write(dir, 'receive.json', {
    trust: multiKeyRegistry(pki, signing, rotate, seal),
    database: 'receiver.sqlite',
    sealKey: receiptKey,
    tls: pki.server.paths,
    port: 0
  });
  server = spawn(process.execPath, [join(root, 'bin', 'gateway.js'), 'serve', receiveConfig], {
    cwd: root, stdio: ['ignore', 'pipe', 'pipe']
  });
  stopped = once(server, 'exit');
  let ready = '';
  let diagnostic = '';
  server.stdout.on('data', chunk => { ready += chunk; });
  server.stderr.on('data', chunk => { diagnostic += chunk; });
  const deadline = Date.now() + 8000;
  while (!ready.includes('HTTPS/mTLS') && server.exitCode === null && Date.now() < deadline) {
    await delay(20);
  }
  assert.ok(ready.includes('HTTPS/mTLS'), diagnostic);
  const endpoint = JSON.parse(ready.slice(ready.indexOf('{')));
  const sendConfig = await write(dir, 'send.json', {
    identity: { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['design', 'archive', 'legacy'] },
    database: 'factory.sqlite',
    signKey: signingKey,
    receiverSeal: { id: 'receipt-seal', publicKey: receiptPublic },
    tls: pki.factory.paths,
    serverPin: pki.server.pin,
    port: endpoint.port
  });
  const link = createLink({ ...pki.factory, serverPin: pki.server.pin, port: endpoint.port });
  const sealView = { id: 'receipt-seal', key: createPublicKey(seal.publicPem) };
  const keyFingerprint = sha(createPublicKey(signing.publicPem).export({ type: 'spki', format: 'der' }));

  // ---------- 合成材料与撤回前的历史交付 ----------
  const bodyHead = await write(dir, 'body-design-head.txt', '设计流首件：撤回起点 2 之前的正常签发');
  const bodyLate = await write(dir, 'body-design-late.txt', '设计流后件：序号 2，属于撤回范围');
  const bodyArchive = await write(dir, 'body-archive.txt', '发现问题前已正式交付的归档件副本');
  const bodyLegacy = await write(dir, 'body-legacy.txt', '旧流程取走、未登记去向的副本');
  const bodyNew = await write(dir, 'body-design-new.txt', '撤回登记后用旧凭据新提交的来件');

  const stagedHead = await cli('sender', 'stage', sendConfig, 'design', 'rev-head', 'text/plain', 'routine', bodyHead);
  const stagedLate = await cli('sender', 'stage', sendConfig, 'design', 'rev-late', 'text/plain', 'routine', bodyLate);
  const stagedArchive = await cli('sender', 'stage', sendConfig, 'archive', 'old-archive', 'text/plain', 'routine', bodyArchive);
  const stagedLegacy = await cli('sender', 'stage', sendConfig, 'legacy', 'old-legacy', 'text/plain', 'routine', bodyLegacy);
  assert.equal(stagedHead.sequence, 1);
  assert.equal(stagedLate.sequence, 2);

  // 变序一的前半：设计流后件先到，暂存等待首件
  const lateSent = await cli('sender', 'send', sendConfig, 'design', 'rev-late');
  assert.equal(lateSent.state, 'buffered');
  note('pre-revocation', { designLateInitial: lateSent.state });

  // 发现问题前已取得正式回执的收件：归档件带交付去向导出；旧件不带去向
  const archiveSent = await cli('sender', 'send', sendConfig, 'archive', 'old-archive');
  assert.equal(archiveSent.state, 'released');
  const legacySent = await cli('sender', 'send', sendConfig, 'legacy', 'old-legacy');
  assert.equal(legacySent.state, 'released');

  const archiveExport = await cli('gateway', 'export', receiveConfig, 'factory', 'archive', '0', '10',
    'downstream-archive', 'security-duty');
  assert.deepEqual(archiveExport.items.map(item => item.id), ['old-archive']);
  const archiveItem = archiveExport.items[0];
  assert.equal(Buffer.from(archiveItem.content, 'base64').toString(), await readFile(bodyArchive, 'utf8'));
  assert.equal(verifyReceipt(archiveItem.receipt, sealView), true);
  const originalArchiveReceipt = archiveItem.receipt;

  const legacyExport = await cli('gateway', 'export', receiveConfig, 'factory', 'legacy');
  assert.deepEqual(legacyExport.items.map(item => item.id), ['old-legacy']);
  assert.deepEqual((await cli('gateway', 'export', receiveConfig, 'factory', 'design')).items, []);

  // 变序二的前半：同一 mix 流中，K2 合格首件尚未发送；K1 撤回凭据的序号 2 后件先到
  const mixHead = signedFrame(rotate, 'rotate', {
    stream: 'mix', id: 'mix-head', seq: 1, prior: ZERO
  }, '混流中仍合格的轮换凭据首件');
  const mixTail = signedFrame(signing, 'signing', {
    stream: 'mix', id: 'mix-tail', seq: 2, prior: mixHead.digest
  }, '混流中被撤回旧凭据签发的后件');
  const mixTailReply = await link.transmit(mixTail.raw);
  assert.equal(mixTailReply.status, 202);
  assert.equal(mixTailReply.data.receipt.statement.kind, 'buffered');
  note('pre-revocation', {
    archiveDelivered: archiveSent.state,
    legacyDelivered: legacySent.state,
    mixTailInitial: mixTailReply.data.receipt.statement.kind
  });

  // ---------- 撤回登记：一项记录写明站点、凭据、各流签发起点 ----------
  const revocationFile = await write(dir, 'revocation.json', {
    id: 'revoke-factory-signing-001',
    operator: 'security-duty',
    reason: '协作站紧急报告 factory 站 signing 报文签发资格异常；自各流指定签发起点起的材料全部纳入复核',
    targets: [
      { station: 'factory', credential: 'signing', stream: 'design', fromSequence: 2 },
      { station: 'factory', credential: 'signing', stream: 'mix', fromSequence: 1 },
      { station: 'factory', credential: 'signing', stream: 'archive', fromSequence: 1 },
      { station: 'factory', credential: 'signing', stream: 'legacy', fromSequence: 1 }
    ]
  });
  const revocation = await cli('gateway', 'revoke', receiveConfig, revocationFile);
  assert.equal(revocation.revocation.statement.id, 'revoke-factory-signing-001');
  assert.equal(revocation.replayed, false);
  assert.equal(revocation.effects.corrections.length, 2);
  assert.deepEqual(revocation.effects.corrections.map(item => item.id).sort(), ['old-archive', 'old-legacy']);
  assert.deepEqual(revocation.effects.pending.map(item => item.id), ['rev-late', 'mix-tail']);
  const revocationList = await cli('gateway', 'revocations', receiveConfig);
  assert.equal(revocationList.revocations.length, 1);
  note('revocation-registered', {
    id: revocation.revocation.statement.id,
    targets: revocation.revocation.statement.targets.length,
    corrections: revocation.effects.corrections,
    pending: revocation.effects.pending
  });

  // 重复提交同一撤回文件取回同一条登记
  const revocationAgain = await cli('gateway', 'revoke', receiveConfig, revocationFile);
  assert.equal(revocationAgain.replayed, true);

  // ---------- 两种变序的补齐时刻 ----------
  // 变序一：撤回后 design 首件（序号 1 < 起点 2，可证明不在范围）到达，正常放行；
  // 链条推进到 rev-late 时撤回校验生效，转为隔离，绝不按初收暂存决定放行。
  const headAfter = await cli('sender', 'send', sendConfig, 'design', 'rev-head');
  assert.equal(headAfter.state, 'released');
  const lateView = await cli('sender', 'receipt', sendConfig, 'design', 'rev-late');
  assert.equal(lateView.state, 'held');
  assert.deepEqual(lateView.receipt.statement.detail.reasons, ['credential_revoked']);
  assert.equal(lateView.receipt.statement.detail.revocation.id, 'revoke-factory-signing-001');

  // 变序二：仍合格的 K2 待补首件在这一刻到达并正常放行；
  // 同链上已暂存的 K1 撤回件只被隔离，没有被顺便放行。
  const mixHeadReply = await link.transmit(mixHead.raw);
  assert.equal(mixHeadReply.status, 200);
  assert.equal(mixHeadReply.data.watermark, 1);
  assert.equal(mixHeadReply.data.receipt.statement.kind, 'released');
  assert.equal(mixHeadReply.data.revocation, null);
  const mixTailView = await link.receipt('mix', 'mix-tail');
  assert.equal(mixTailView.status, 200);
  assert.equal(mixTailView.data.receipt.statement.kind, 'held');
  assert.equal(mixTailView.data.receipt.statement.detail.revocation.target.credential, 'signing');
  note('gap-fill-ordering', {
    designHeadOutOfScope: headAfter.state,
    designLateQuarantined: lateView.state,
    mixValidHeadReleased: mixHeadReply.data.receipt.statement.kind,
    mixRevokedTailQuarantined: mixTailView.data.receipt.statement.kind
  });

  // 值班员队列视图：保留待审 / 已交付待通知 / 仍可正常流转
  const designHoldings = await cli('gateway', 'holdings', receiveConfig, 'factory', 'design');
  assert.deepEqual(designHoldings.items.map(item => item.id), ['rev-late']);
  assert.equal(designHoldings.items[0].revocation.id, 'revoke-factory-signing-001');
  const mixHoldings = await cli('gateway', 'holdings', receiveConfig, 'factory', 'mix');
  assert.deepEqual(mixHoldings.items.map(item => item.id), ['mix-tail']);
  const statusBefore = await cli('gateway', 'security-status', receiveConfig, 'factory');
  const bucket = stream => statusBefore.routes.find(route => route.stream === stream);
  assert.deepEqual(bucket('design').pendingReview.map(item => item.id), ['rev-late']);
  assert.deepEqual(bucket('mix').pendingReview.map(item => item.id), ['mix-tail']);
  assert.equal(bucket('archive').deliveredNeedingNotice.length, 1);
  assert.equal(bucket('legacy').deliveredNeedingNotice.length, 1);
  note('officer-queue', {
    pendingReview: statusBefore.routes.flatMap(r => r.pendingReview.map(i => `${r.route}/${i.id}`)),
    deliveredNeedingNotice: statusBefore.routes.flatMap(r => r.deliveredNeedingNotice.map(i => `${r.route}/${i.id}`)),
    available: statusBefore.routes.flatMap(r => r.available.map(i => `${r.route}/${i.id}`))
  });

  // ---------- 隔离处置：复核拒绝，正式拒绝记录 + 可继续办理的水位 ----------
  const denyDesignFile = await write(dir, 'deny-design.json', {
    id: 'rev-late', digest: stagedLate.digest, decision: 'deny',
    operator: 'security-duty', reason: '复核确认该件由已撤回凭据在起点之后签发，拒绝处置'
  });
  const denyDesign = await cli('gateway', 'review', receiveConfig, 'factory', 'design', denyDesignFile);
  assert.equal(denyDesign.watermark, 2);
  assert.equal(denyDesign.reviewed.statement.kind, 'denied');
  assert.equal(denyDesign.reviewed.statement.detail.revocation.id, 'revoke-factory-signing-001');
  const denyDesignRepeat = await cli('gateway', 'review', receiveConfig, 'factory', 'design', denyDesignFile);
  assert.equal(denyDesignRepeat.replayed, true);

  const denyMixFile = await write(dir, 'deny-mix.json', {
    id: 'mix-tail', digest: mixTail.digest, decision: 'deny',
    operator: 'security-duty', reason: '混流复核：撤回凭据件拒绝，链上合格凭据件继续办理'
  });
  const denyMix = await cli('gateway', 'review', receiveConfig, 'factory', 'mix', denyMixFile);
  assert.equal(denyMix.watermark, 2);
  assert.equal(denyMix.reviewed.statement.kind, 'denied');
  note('review-deny', {
    designWatermark: denyDesign.watermark,
    designDeniedReceipt: denyDesign.reviewed.index,
    mixWatermark: denyMix.watermark,
    mixDeniedReceipt: denyMix.reviewed.index
  });

  // 拒绝之后水位继续：K2 合格后续件正常放行
  const mixNext = signedFrame(rotate, 'rotate', {
    stream: 'mix', id: 'mix-next', seq: 3, prior: mixTail.digest
  }, '拒绝撤回件之后的合格凭据续件');
  const mixNextReply = await link.transmit(mixNext.raw);
  assert.equal(mixNextReply.status, 200);
  assert.equal(mixNextReply.data.receipt.statement.kind, 'released');
  assert.equal(mixNextReply.data.watermark, 3);

  // 撤回后旧资格的新来件（真实新 TLS 进程/连接提交）立即进入隔离，不能进入放行流
  await cli('sender', 'stage', sendConfig, 'design', 'rev-new', 'text/plain', 'routine', bodyNew);
  const newAfter = await cli('sender', 'send', sendConfig, 'design', 'rev-new');
  assert.equal(newAfter.state, 'held');
  assert.equal(newAfter.receipt.statement.detail.reasons[0], 'credential_revoked');
  note('post-revocation-submission', { revNewState: newAfter.state });

  // ---------- 重新查询与导出：当前安全处置 ----------
  const designExport = await cli('gateway', 'export', receiveConfig, 'factory', 'design');
  assert.deepEqual(designExport.items.map(item => item.id), ['rev-head']);
  const mixExport = await cli('gateway', 'export', receiveConfig, 'factory', 'mix');
  assert.deepEqual(mixExport.items.map(item => item.id), ['mix-head', 'mix-next']);
  const archiveReExport = await cli('gateway', 'export', receiveConfig, 'factory', 'archive');
  assert.equal(archiveReExport.items[0].id, 'old-archive');
  assert.equal(archiveReExport.items[0].revocation.id, 'revoke-factory-signing-001');
  assert.ok(archiveReExport.items[0].correction);
  note('export-current-disposition', {
    design: designExport.items.map(i => i.id),
    mix: mixExport.items.map(i => i.id),
    archiveKeptAsHistoricalFact: archiveReExport.items.map(i => i.id)
  });

  // ---------- 交付去向与对应凭据核对；旧库未登记去向保持未知 ----------
  const deliveryArchive = await cli('gateway', 'deliveries', receiveConfig, 'factory', 'archive', 'old-archive');
  assert.equal(deliveryArchive.registered, true);
  assert.equal(deliveryArchive.destination, 'downstream-archive');
  assert.equal(deliveryArchive.credential.id, 'signing');
  assert.equal(deliveryArchive.credential.fingerprint, keyFingerprint);
  assert.equal(deliveryArchive.entries[0].receiptVerified, true);
  assert.equal(deliveryArchive.receipt.index, originalArchiveReceipt.index);

  const deliveryLegacy = await cli('gateway', 'deliveries', receiveConfig, 'factory', 'legacy', 'old-legacy');
  assert.equal(deliveryLegacy.registered, false);
  assert.equal(deliveryLegacy.destination, 'unknown');
  assert.equal(deliveryLegacy.entries.length, 0);
  assert.equal(deliveryLegacy.credential.fingerprint, keyFingerprint);
  assert.ok(deliveryLegacy.correction);
  note('delivery-trace', {
    archive: { destination: deliveryArchive.destination, credential: deliveryArchive.credential.id, receiptVerified: deliveryArchive.entries[0].receiptVerified },
    legacy: { destination: deliveryLegacy.destination, registered: false }
  });

  // ---------- 旧正式回执独立核验；已取走的接收者取得与原回执对应的更正提示 ----------
  const audit = await cli('gateway', 'audit', receiveConfig);
  assert.deepEqual(audit.issues, []);
  const auditStreamDesign = await cli('gateway', 'audit-stream', receiveConfig, 'factory', 'design');
  assert.deepEqual(auditStreamDesign.issues, []);
  assert.equal(auditStreamDesign.stream.sequence, 2);
  const auditStreamMix = await cli('gateway', 'audit-stream', receiveConfig, 'factory', 'mix');
  assert.deepEqual(auditStreamMix.issues, []);
  assert.equal(auditStreamMix.stream.sequence, 3);
  const securityAudit = await cli('gateway', 'audit-security', receiveConfig);
  assert.deepEqual(securityAudit.issues, []);
  assert.equal(securityAudit.revocations, 1);
  assert.equal(securityAudit.corrections, 2);

  // 发送簿（此前已取走正式回执的接收者）重新查询，获得与原回执绑定的更正提示
  const archiveNotice = await cli('sender', 'receipt', sendConfig, 'archive', 'old-archive');
  assert.equal(archiveNotice.state, 'released');
  assert.ok(archiveNotice.correction);
  assert.equal(verifyReceipt(archiveNotice.correction, sealView), true);
  assert.equal(archiveNotice.correction.statement.kind, 'correction');
  assert.equal(archiveNotice.correction.statement.original.index, originalArchiveReceipt.index);
  assert.equal(archiveNotice.correction.statement.revocationId, 'revoke-factory-signing-001');
  const archiveNoticeAgain = await cli('sender', 'receipt', sendConfig, 'archive', 'old-archive');
  assert.equal(archiveNoticeAgain.correctionReplayed, true);

  const finalStatus = await cli('gateway', 'security-status', receiveConfig, 'factory');
  const finalBucket = stream => finalStatus.routes.find(route => route.stream === stream);
  report.summary = {
    revocationId: 'revoke-factory-signing-001',
    oldReceiptsIndependentlyVerified: verifyReceipt(originalArchiveReceipt, sealView),
    receiptChainIssues: audit.issues.length,
    securityChain: { tail: securityAudit.tail, issues: securityAudit.issues.length, corrections: securityAudit.corrections },
    categories: {
      retainedPendingReview: finalStatus.routes.flatMap(r => r.pendingReview.map(i => `${r.route}/${i.id}`)),
      deliveredNeedingDownstreamNotice: finalStatus.routes.flatMap(r =>
        r.deliveredNeedingNotice.map(i => `${r.route}/${i.id}->${i.correction?.index ?? '?'}`)),
      deniedWithWatermark: finalStatus.routes.flatMap(r => r.denied.map(i => `${r.route}/${i.id}`)),
      stillUsable: finalStatus.routes.flatMap(r => r.available.map(i => `${r.route}/${i.id}`))
    },
    deliveryDestinations: {
      'archive/old-archive': deliveryArchive.destination,
      'legacy/old-legacy': deliveryLegacy.destination
    }
  };
  assert.deepEqual(report.summary.categories.retainedPendingReview, ['factory/design/rev-new']);
  assert.deepEqual(report.summary.categories.deliveredNeedingDownstreamNotice.sort(),
    ['factory/archive/old-archive->2', 'factory/legacy/old-legacy->3']);
  assert.deepEqual(report.summary.categories.deniedWithWatermark.sort(),
    ['factory/design/rev-late', 'factory/mix/mix-tail']);
  console.log(JSON.stringify(report.summary, null, 2));
  console.log(JSON.stringify({ ok: true, dir }, null, 2));
} finally {
  if (server && server.exitCode === null) {
    server.kill('SIGTERM');
    await stopped;
  }
  await rm(dir, { recursive: true, force: true });
}

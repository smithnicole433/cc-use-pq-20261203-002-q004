import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { localAuthority, registry, sampleKeys } from './local-authority.js';

const exec = promisify(execFile);

async function command(tool, ...args) {
  const result = await exec(process.execPath, [`bin/${tool}.js`, ...args], { timeout: 7000 });
  return JSON.parse(result.stdout);
}

async function write(dir, name, value) {
  const path = join(dir, name);
  const payload = Buffer.isBuffer(value) || typeof value === 'string'
    ? value : JSON.stringify(value);
  await writeFile(path, payload, { mode: 0o600 });
  return path;
}

const dir = await mkdtemp(join(tmpdir(), 'station-exchange-'));
let receiver;
let stopped;
try {
  const pki = localAuthority(dir);
  const senderKeys = sampleKeys();
  const other = sampleKeys();
  const receiptKeys = sampleKeys();
  const receiptKey = await write(dir, 'receipt-key.pem', receiptKeys.privatePem);
  const receiptPublic = await write(dir, 'receipt-public.pem', receiptKeys.publicPem);
  const senderKey = await write(dir, 'signing-key.pem', senderKeys.privatePem);
  const receiveConfig = await write(dir, 'receive.json', {
    trust: registry(pki, senderKeys, other, receiptKeys),
    database: 'receiver.sqlite',
    sealKey: receiptKey,
    tls: pki.server.paths,
    port: 0
  });
  receiver = spawn(process.execPath, ['bin/gateway.js', 'serve', receiveConfig], { stdio: ['ignore', 'pipe', 'pipe'] });
  stopped = once(receiver, 'exit');
  let ready = '';
  let diagnostic = '';
  receiver.stdout.on('data', chunk => { ready += chunk; });
  receiver.stderr.on('data', chunk => { diagnostic += chunk; });
  const deadline = Date.now() + 6000;
  while (!ready.trim().endsWith('}') && receiver.exitCode === null && Date.now() < deadline) {
    await delay(20);
  }
  assert.ok(ready.includes('HTTPS/mTLS'), diagnostic);
  const endpoint = JSON.parse(ready);
  const sendConfig = await write(dir, 'send.json', {
    identity: { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['design'] },
    database: 'factory.sqlite',
    signKey: senderKey,
    receiverSeal: { id: 'receipt-seal', publicKey: receiptPublic },
    tls: pki.factory.paths,
    serverPin: pki.server.pin,
    port: endpoint.port
  });
  const a = await write(dir, 'body-a.txt', '合成设计说明 A');
  const b = await write(dir, 'body-b.txt', '合成外观标记说明 B');
  const one = await command('sender', 'stage', sendConfig, 'design', 'first', 'text/plain', 'review-required', a);
  const two = await command('sender', 'stage', sendConfig, 'design', 'second', 'text/plain', 'routine', b);
  assert.equal(one.sequence, 1);
  assert.equal(two.sequence, 2);

  const early = await command('sender', 'send', sendConfig, 'design', 'second');
  assert.equal(early.state, 'buffered');
  const first = await command('sender', 'send', sendConfig, 'design', 'first');
  assert.equal(first.state, 'held');
  assert.deepEqual((await command('gateway', 'export', receiveConfig, 'factory', 'design')).items, []);
  const review = await write(dir, 'review.json', { id: 'first', digest: first.digest,
    operator: 'local-auditor', decision: 'release', reason: '核对本地合成说明的提交用途' });
  const allowed = await command('gateway', 'review', receiveConfig, 'factory', 'design', review);
  assert.equal(allowed.watermark, 2);
  const receipt = await command('sender', 'receipt', sendConfig, 'design', 'second');
  assert.equal(receipt.state, 'released');
  const exported = await command('gateway', 'export', receiveConfig, 'factory', 'design');
  assert.deepEqual(exported.items.map(item => item.id), ['first', 'second']);
  assert.equal(Buffer.from(exported.items[1].content, 'base64').toString(), await readFile(b, 'utf8'));
  const audit = await command('gateway', 'audit', receiveConfig);
  assert.deepEqual(audit.issues, []);

  // ---- 分段整件：超过单帧的合成图纸，乱序/重传到完整校验、导出与正式回执 ----
  const drawing = Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.alloc(420000, 0x42), Buffer.from('\n%%EOF')]);
  const drawingFile = await write(dir, 'large-drawing.pdf', drawing);
  const staged = await command('sender', 'stage-bundle', sendConfig, 'design', 'drawing-large',
    'application/pdf', 'routine', drawingFile, '190000');
  assert.ok(staged.total >= 3, '图纸应被切成多段');
  const total = staged.total;

  // 末段先到，接收端展示缺段，不产生正式放行
  const lastReply = await command('sender', 'send-piece', sendConfig, 'design', 'drawing-large', String(total));
  assert.equal(lastReply.remote.bundle.state, 'buffered');
  assert.ok(lastReply.remote.bundle.missingPieces.includes(1));
  const holdingsDuring = await command('gateway', 'holdings', receiveConfig, 'factory', 'design');
  assert.deepEqual(holdingsDuring.items.filter(item => item.bundle).length, 1);
  assert.deepEqual((await command('gateway', 'export', receiveConfig, 'factory', 'design'))
    .items.filter(item => item.id === 'drawing-large'), []);

  // 乱序补发其余片段（跳过末段，最后补首段）
  for (let piece = total - 1; piece >= 2; piece -= 1) {
    const reply = await command('sender', 'send-piece', sendConfig, 'design', 'drawing-large', String(piece));
    assert.equal(reply.remote.bundle.state, 'buffered');
  }
  // 断线重传：同一末段再发，回执一致、份数不增加
  const replay = await command('sender', 'send-piece', sendConfig, 'design', 'drawing-large', String(total));
  assert.equal(replay.remote.bundle.receivedPieces.length, total - 1);
  assert.equal(replay.local.acknowledgedPieces.length, total - 1);

  // 首段补齐 -> 齐套、整件摘要与媒体校验通过、正式放行
  const closed = await command('sender', 'send-piece', sendConfig, 'design', 'drawing-large', '1');
  assert.equal(closed.local.state, 'released');
  assert.deepEqual(closed.remote.bundle.missingPieces, []);

  // 接收端与发送端状态查询一致
  const remoteStatus = await command('sender', 'bundle', sendConfig, 'design', 'drawing-large');
  assert.equal(remoteStatus.remote.bundle.state, 'released');
  assert.deepEqual(remoteStatus.local.pendingPieces, []);
  const localView = await command('gateway', 'bundles', receiveConfig, 'factory', 'design', 'drawing-large');
  assert.equal(localView.bundle.phase, 'released');

  // 导出入口只给整件，正文可还原为原图纸
  const bundleExport = await command('gateway', 'export', receiveConfig, 'factory', 'design');
  const exportedBundle = bundleExport.items.find(item => item.id === 'drawing-large');
  assert.ok(exportedBundle, '齐套整件应能导出');
  assert.ok(Buffer.from(exportedBundle.content, 'base64').equals(drawing));
  assert.equal(exportedBundle.receipt.statement.kind, 'released');

  // ---- 待人工复核的分段整件：齐套后进入 held，复核放行才进入导出 ----
  const reviewedDrawing = Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.alloc(260000, 0x44),
    Buffer.from('\n%%EOF')]);
  const reviewedFile = await write(dir, 'reviewed-drawing.pdf', reviewedDrawing);
  const reviewedStaged = await command('sender', 'stage-bundle', sendConfig, 'design', 'drawing-review',
    'application/pdf', 'review-required', reviewedFile, '190000');
  for (let piece = 1; piece <= reviewedStaged.total; piece += 1) {
    await command('sender', 'send-piece', sendConfig, 'design', 'drawing-review', String(piece));
  }
  const heldView = await command('gateway', 'bundles', receiveConfig, 'factory', 'design', 'drawing-review');
  assert.equal(heldView.bundle.state, 'held');
  assert.deepEqual((await command('gateway', 'export', receiveConfig, 'factory', 'design'))
    .items.filter(item => item.id === 'drawing-review'), []);
  const bundleReview = await write(dir, 'bundle-review.json', {
    id: 'drawing-review', digest: heldView.bundle.manifest, decision: 'release',
    operator: 'local-auditor', reason: '核对分段图纸的提交用途'
  });
  const bundleReviewed = await command('gateway', 'review', receiveConfig, 'factory', 'design', bundleReview);
  assert.equal(bundleReviewed.reviewed.statement.kind, 'released');
  const reviewedExport = await command('gateway', 'export', receiveConfig, 'factory', 'design');
  const reviewedItem = reviewedExport.items.find(item => item.id === 'drawing-review');
  assert.ok(reviewedItem && Buffer.from(reviewedItem.content, 'base64').equals(reviewedDrawing));

  // ---- abort：整件未成立时结束传输、释放暂存，后续无关来件继续保持安全顺序 ----
  const partial = Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.alloc(300000, 0x43), Buffer.from('\n%%EOF')]);
  const partialFile = await write(dir, 'partial.pdf', partial);
  const openBundle = await command('sender', 'stage-bundle', sendConfig, 'design', 'drawing-open',
    'application/pdf', 'routine', partialFile, '190000');
  await command('sender', 'send-piece', sendConfig, 'design', 'drawing-open', '1');
  const beforeAbort = await command('gateway', 'bundles', receiveConfig, 'factory', 'design', 'drawing-open');
  assert.equal(beforeAbort.bundle.phase, 'collecting');

  const followUp = await write(dir, 'follow-up.txt', '放弃后的独立来件');
  const follow = await command('sender', 'stage', sendConfig, 'design', 'after-abort',
    'text/plain', 'routine', followUp);
  const followBuffered = await command('sender', 'send', sendConfig, 'design', 'after-abort');
  assert.equal(followBuffered.state, 'buffered');

  const abandoned = await command('sender', 'abort-bundle', sendConfig, 'design', 'drawing-open');
  assert.equal(abandoned.state, 'abandoned');
  const openRecord = await command('gateway', 'bundles', receiveConfig, 'factory', 'design', 'drawing-open');
  assert.equal(openRecord.bundle.state, 'denied');
  assert.ok(openRecord.rejections.some(r => r.code === 'abandoned'));

  const followReceipt = await command('sender', 'receipt', sendConfig, 'design', 'after-abort');
  assert.equal(followReceipt.state, 'released');
  const finalExport = await command('gateway', 'export', receiveConfig, 'factory', 'design');
  assert.ok(!finalExport.items.some(item => item.id === 'drawing-open'), '放弃整件不能导出');
  assert.ok(finalExport.items.some(item => item.id === 'after-abort'));

  const finalAudit = await command('gateway', 'audit', receiveConfig);
  assert.deepEqual(finalAudit.issues, []);
  const finalStream = await command('gateway', 'audit-stream', receiveConfig, 'factory', 'design');
  assert.deepEqual(finalStream.issues, []);

  console.log(JSON.stringify({
    transport: endpoint.protocol,
    outOfOrder: early.state,
    firstDisposition: first.state,
    watermark: allowed.watermark,
    signedDelivery: receipt.state,
    exported: exported.items.map(item => item.id),
    bundlePieces: total,
    bundleReleased: closed.local.state,
    bundleExported: exportedBundle.id,
    abandonedBundle: abandoned.state,
    followUpReleased: followReceipt.state,
    receiptsVerified: finalAudit.through
  }, null, 2));
} finally {
  if (receiver && receiver.exitCode === null) {
    receiver.kill('SIGTERM');
    await stopped;
  }
  await rm(dir, { force: true, recursive: true });
}

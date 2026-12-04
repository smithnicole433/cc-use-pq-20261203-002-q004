import assert from 'node:assert/strict';
import { createPrivateKey, sign } from 'node:crypto';
import test from 'node:test';
import { code, fixture } from './setup.js';
import { canonical, sha } from '../wire/value.js';

const pdf = (filler, times = 2500) => Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.alloc(times, filler),
  Buffer.from('\n%%EOF')]);

function stageBundle(f, stream, id, content, pieceBytes = 1000, handling = 'routine', mediaType = 'application/pdf') {
  return f.sendStation('factory').stageBundle(stream, { id, mediaType, handling }, content, pieceBytes);
}

test('分段整件乱序到齐才放行：末段先到但缺段不算整件，导出不混出半件', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const sender = f.sendStation('factory');
  const drawing = pdf(0x41, 3000);
  const staged = stageBundle(f, 'design', 'large-a', drawing);
  assert.ok(staged.total >= 3);

  const pieces = Object.fromEntries(
    Array.from({ length: staged.total }, (_, i) => [i + 1, sender.piece('design', 'large-a', i + 1)]));

  // 先建立 seq 水位（首段）
  const first = f.gateway.receive(pin, pieces[1]);
  assert.equal(first.bundle.phase, 'collecting');
  assert.deepEqual(first.bundle.receivedPieces, [1]);
  assert.equal(f.gateway.verifyPieceReceipt(first.pieceReceipt), true);
  assert.deepEqual(f.gateway.export('factory', 'design').items, []);

  // 末段先于其余中间段到达，但仍有缺口，整件不成立、水位不推进
  const last = f.gateway.receive(pin, pieces[staged.total]);
  assert.equal(last.bundle.phase, 'collecting');
  assert.equal(last.watermark, 0);
  assert.ok(last.bundle.missingPieces.includes(2));
  assert.deepEqual(f.gateway.export('factory', 'design').items, []);

  // 再到一个中间段，已收片段递增，仍未齐套
  const middle = f.gateway.receive(pin, pieces[2]);
  assert.equal(middle.bundle.phase, 'collecting');
  assert.equal(middle.bundle.receivedPieces.length, 3);

  // 补齐其余分段 -> 齐套、摘要校验、放行
  for (let piece = 3; piece <= staged.total; piece += 1) {
    f.gateway.receive(pin, pieces[piece]);
  }
  const head = f.gateway.localBundle('factory', 'design', 'large-a').bundle;
  assert.equal(head.state, 'released');
  assert.equal(f.gateway.auditStream('factory', 'design').stream.sequence, 1);
  const exported = f.gateway.export('factory', 'design');
  assert.equal(exported.items.length, 1);
  assert.ok(Buffer.from(exported.items[0].content, 'base64').equals(drawing));
  assert.deepEqual(f.gateway.audit().issues, []);
  assert.deepEqual(f.gateway.auditStream('factory', 'design').issues, []);
});

test('同一段可乱序重传且幂等，不为同一片段另建正式收件', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const sender = f.sendStation('factory');
  const staged = stageBundle(f, 'design', 'dup-a', pdf(0x42));
  const env = sender.piece('design', 'dup-a', 1);
  const first = f.gateway.receive(pin, env);
  const again = f.gateway.receive(pin, env);
  assert.equal(again.pieceReceipt.digest, first.pieceReceipt.digest);
  assert.equal(again.bundle.receivedPieces.length, 1);
  assert.equal(f.gateway.localBundle('factory', 'design', 'dup-a').bundle.total, staged.total);
});

test('整件未完成时暂存占位，abort 释放后下一个有效件按安全顺序继续', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const sender = f.sendStation('factory');
  const staged = stageBundle(f, 'design', 'open-a', pdf(0x43, 3000));
  f.gateway.receive(pin, sender.piece('design', 'open-a', 1));
  assert.deepEqual(f.gateway.export('factory', 'design').items, []);

  const next = sender.stage('design', { id: 'after-open', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('后续独立件'));
  assert.equal(next.sequence, 2);
  const buffered = f.gateway.receive(pin, sender.pending('design', 'after-open'));
  assert.equal(buffered.receipt.statement.kind, 'buffered');
  assert.equal(buffered.watermark, 0);

  const abort = f.gateway.receive(pin, sender.abort('design', 'open-a'));
  assert.equal(abort.receipt.statement.detail.code, 'abandoned');
  assert.equal(abort.bundle.state, 'denied');
  assert.deepEqual(abort.bundle.receivedPieces, []);
  assert.equal(abort.watermark, 2);
  assert.deepEqual(f.gateway.export('factory', 'design').items.map(i => i.id), ['after-open']);
  assert.ok(f.gateway.localBundle('factory', 'design', 'open-a').rejections
    .some(r => r.code === 'abandoned'));
  assert.deepEqual(f.gateway.audit().issues, []);
});

test('不同声明对应同一整件编号、份号冲突、媒体不符均保留可复查拒绝依据且不冻结整流', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const sender = f.sendStation('factory');
  const key = createPrivateKey(f.factory.privatePem);
  const signWith = claims => sign(null, Buffer.from(canonical(claims)), key).toString('base64');

  // 媒体不被路由接纳
  sender.stageBundle('identity', { id: 'bad-media', mediaType: 'application/pdf', handling: 'routine' },
    pdf(0x44), 1000);
  const media = f.gateway.receive(pin, sender.piece('identity', 'bad-media', 1));
  assert.equal(media.errorCode, 'piece_media_rejected');
  assert.equal(media.status, 415);
  assert.ok(f.gateway.localBundle('factory', 'identity', 'bad-media').rejections
    .some(r => r.code === 'piece_media_rejected'));
  // 同流后续件不受影响
  const fine = sender.stage('identity', { id: 'fine', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('合规'));
  assert.equal(f.gateway.receive(pin, sender.pending('identity', 'fine')).watermark, 2);

  // 同一整件编号出现不同声明
  stageBundle(f, 'design', 'conflict-id', pdf(0x45));
  f.gateway.receive(pin, sender.piece('design', 'conflict-id', 1));
  const other = {
    version: 2, from: 'factory', to: 'receiving', stream: 'design', id: 'conflict-id', seq: 3,
    prior: '0'.repeat(64), sentAt: '2026-12-03T01:00:00.000Z', keyId: 'signing',
    mediaType: 'application/pdf', handling: 'routine',
    payloadDigest: sha(Buffer.from('x')), assembly: { piece: 1, total: 2, assemblyDigest: sha(Buffer.from('y')) }
  };
  const conflict = f.gateway.receive(pin,
    { claims: other, signature: signWith(other), content: Buffer.from('x').toString('base64') });
  assert.equal(conflict.errorCode, 'declaration_conflict');
  assert.ok(f.gateway.localBundle('factory', 'design', 'conflict-id').rejections
    .some(r => r.code === 'declaration_conflict'));
  assert.equal(f.gateway.localBundle('factory', 'design', 'conflict-id').bundle.state, 'denied');
  assert.equal(f.gateway.holdings('factory', 'design').stream.frozen, false);

  // 份号冲突
  stageBundle(f, 'design', 'piece-clash', pdf(0x46));
  f.gateway.receive(pin, sender.piece('design', 'piece-clash', 1));
  const original = sender.piece('design', 'piece-clash', 1).claims;
  const tampered = { ...original, payloadDigest: sha(Buffer.from('z')) };
  const clash = f.gateway.receive(pin,
    { claims: tampered, signature: signWith(tampered), content: Buffer.from('z').toString('base64') });
  assert.equal(clash.errorCode, 'piece_conflict');
  assert.ok(f.gateway.localBundle('factory', 'design', 'piece-clash').rejections
    .some(r => r.code === 'piece_conflict'));
});

test('齐套但重组摘要不符的整件被硬拒绝，不能人工放行也不导出，后续来件继续', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const sender = f.sendStation('factory');
  const key = createPrivateKey(f.factory.privatePem);
  const staged = stageBundle(f, 'design', 'tamper', pdf(0x47));
  const lastNo = staged.total;
  for (let piece = 1; piece < lastNo; piece += 1) {
    f.gateway.receive(pin, sender.piece('design', 'tamper', piece));
  }
  const original = sender.piece('design', 'tamper', lastNo);
  const evilBytes = Buffer.concat([Buffer.from(original.content, 'base64'), Buffer.from('Q')]);
  const evilClaims = { ...original.claims, payloadDigest: sha(evilBytes) };
  const result = f.gateway.receive(pin, {
    claims: evilClaims,
    signature: sign(null, Buffer.from(canonical(evilClaims)), key).toString('base64'),
    content: evilBytes.toString('base64')
  });
  assert.equal(result.status, 422);
  const record = f.gateway.localBundle('factory', 'design', 'tamper');
  assert.equal(record.bundle.state, 'denied');
  assert.ok(record.rejections.some(r => r.code === 'assembly_failed'));
  assert.deepEqual(f.gateway.export('factory', 'design').items, []);
  assert.throws(() => f.gateway.review('factory', 'design', {
    id: 'tamper', digest: record.bundle.manifest, decision: 'release', operator: 'a', reason: 'x'
  }), code('review_stale', 409));

  const next = sender.stage('design', { id: 'post-tamper', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('后续'));
  assert.equal(next.sequence, 2);
  assert.equal(f.gateway.receive(pin, sender.pending('design', 'post-tamper')).watermark, 2);
  assert.deepEqual(f.gateway.audit().issues, []);
});

test('待人工复核的整件齐套后进入 held，复核放行才进入导出', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const sender = f.sendStation('factory');
  const staged = stageBundle(f, 'design', 'reviewed', pdf(0x48), 1000, 'review-required');
  for (let piece = 1; piece <= staged.total; piece += 1) {
    f.gateway.receive(pin, sender.piece('design', 'reviewed', piece));
  }
  const status = f.gateway.localBundle('factory', 'design', 'reviewed');
  assert.equal(status.bundle.state, 'held');
  assert.deepEqual(f.gateway.export('factory', 'design').items, []);
  const decided = f.gateway.review('factory', 'design', {
    id: 'reviewed', digest: status.bundle.manifest, decision: 'release', operator: 'auditor',
    reason: '核对完成'
  });
  assert.equal(decided.reviewed.statement.kind, 'released');
  assert.equal(f.gateway.export('factory', 'design').items.length, 1);
});

test('发送端可核对缺段并补发，整件状态在本地与接收端一致', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const sender = f.sendStation('factory');
  const staged = stageBundle(f, 'design', 'tracked', pdf(0x49, 3000));
  const reply = f.gateway.receive(pin, sender.piece('design', 'tracked', 1));
  sender.observePiece('design', 'tracked', 1, reply.pieceReceipt);
  const local = sender.bundle('design', 'tracked');
  assert.deepEqual(local.pendingPieces, Array.from({ length: staged.total - 1 }, (_, i) => i + 2));
  const remote = f.gateway.localBundle('factory', 'design', 'tracked').bundle;
  assert.deepEqual(remote.missingPieces, local.pendingPieces);
});

import { sign } from 'node:crypto';
import { manifestDigest, splitContent } from '../wire/assembly.js';
import { ZERO } from '../wire/envelope.js';
import { canonical, demand, instant, label, member, safeNum, sha, shape } from '../wire/value.js';
import { verifyFragmentReceipt, verifyReceipt } from '../ledger/receipt.js';
import { LABELS, MEDIA_TYPES } from '../wire/envelope.js';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS bundles (
  stream TEXT NOT NULL,
  id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  manifest TEXT NOT NULL,
  total INTEGER NOT NULL,
  assembly_digest TEXT NOT NULL,
  media_type TEXT NOT NULL,
  handling TEXT NOT NULL,
  content BLOB NOT NULL,
  sent_at TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'staged'
    CHECK (state IN ('staged','collecting','held','released','denied','frozen','abandoned')),
  observed TEXT,
  observed_idx INTEGER,
  PRIMARY KEY (stream,id),
  UNIQUE (stream,seq)
) STRICT;
CREATE TABLE IF NOT EXISTS bundle_pieces (
  stream TEXT NOT NULL,
  id TEXT NOT NULL,
  piece INTEGER NOT NULL,
  payload BLOB NOT NULL,
  document TEXT NOT NULL,
  observed TEXT,
  PRIMARY KEY (stream,id,piece)
) STRICT;
`;

export function ensureBundleTables(db) {
  db.exec(SCHEMA);
}

export function nextSequence(db, route) {
  const lastSingle = db.prepare('SELECT seq FROM outgoing WHERE stream=? ORDER BY seq DESC LIMIT 1').get(route);
  const lastBundle = db.prepare('SELECT seq FROM bundles WHERE stream=? ORDER BY seq DESC LIMIT 1').get(route);
  return Math.max(lastSingle?.seq ?? 0, lastBundle?.seq ?? 0) + 1;
}

export function chainAnchor(db, route, seq) {
  if (seq === 1) {
    return ZERO;
  }
  const single = db.prepare('SELECT digest FROM outgoing WHERE stream=? AND seq=?').get(route, seq - 1);
  if (single) {
    return single.digest;
  }
  return db.prepare('SELECT manifest AS digest FROM bundles WHERE stream=? AND seq=?').get(route, seq - 1).digest;
}

export function getBundleRow(db, route, id) {
  return db.prepare('SELECT * FROM bundles WHERE stream=? AND id=?').get(route, id);
}

export function requireBundle(db, route, id) {
  const row = getBundleRow(db, route, id);
  demand(row, 'bundle_not_staged', '整件未在本地发送簿签发', 404);
  return row;
}

export function stageBundle(db, identity, now, scope, stream, info, content, pieceBytes) {
  shape(info, ['id', 'mediaType', 'handling']);
  const route = scope(stream);
  const id = label(info.id, '材料编号');
  const mediaType = member(info.mediaType, '媒体类型', MEDIA_TYPES);
  const handling = member(info.handling, '处置标记', LABELS);
  const size = safeNum(pieceBytes, '每段字节', 1);
  demand(Buffer.isBuffer(content) && content.length > 0, 'packet_size', '发送内容不能为空');
  const chunks = splitContent(content, size);
  const total = chunks.length;
  const assemblyDigest = sha(content);

  const prior = db.prepare('SELECT id,request_digest FROM outgoing WHERE stream=? AND id=?').get(route, id);
  demand(!prior, 'packet_id_used', '材料编号已绑定单帧材料', 409);
  const existing = getBundleRow(db, route, id);
  if (existing) {
    const sameRequest = existing.assembly_digest === assemblyDigest && existing.total === total
      && existing.media_type === mediaType && existing.handling === handling;
    demand(sameRequest, 'packet_id_used', '材料编号已绑定另一份正文或声明', 409);
    return bundleSummary(db, route, id);
  }

  const seq = nextSequence(db, route);
  const priorDigest = chainAnchor(db, route, seq);
  const sentAt = now();
  instant(sentAt, '签发时间');
  const base = {
    version: 2, from: identity.source, to: identity.destination, stream: route,
    id, seq, prior: priorDigest, sentAt, keyId: identity.keyId, mediaType, handling
  };
  const firstClaims = { ...base, payloadDigest: sha(chunks[0]), assembly: { piece: 1, total, assemblyDigest } };
  const manifest = manifestDigest(firstClaims);

  db.prepare(`INSERT INTO bundles
    (stream,id,seq,manifest,total,assembly_digest,media_type,handling,content,sent_at)
    VALUES (?,?,?,?,?,?,?,?,?,?)`).run(
    route, id, seq, manifest, total, assemblyDigest, mediaType, handling, content, sentAt);

  chunks.forEach((bytes, index) => {
    const piece = index + 1;
    const claims = { ...base, payloadDigest: sha(bytes), assembly: { piece, total, assemblyDigest } };
    const signed = Buffer.from(canonical(claims));
    const signature = sign(null, signed, identity.key).toString('base64');
    db.prepare('INSERT INTO bundle_pieces(stream,id,piece,payload,document) VALUES(?,?,?,?,?)')
      .run(route, id, piece, bytes, JSON.stringify({ claims, signature }));
  });
  return bundleSummary(db, route, id);
}

export function pieceEnvelope(db, route, id, piece) {
  const pieceNo = safeNum(piece, '份号', 1);
  const row = db.prepare('SELECT * FROM bundle_pieces WHERE stream=? AND id=? AND piece=?')
    .get(route, id, pieceNo);
  demand(row, 'piece_not_staged', '该分段未在本地签发', 404);
  return { ...JSON.parse(row.document), content: Buffer.from(row.payload).toString('base64') };
}

export function abortEnvelope(db, identity, route, id) {
  const row = requireBundle(db, route, id);
  const head = db.prepare('SELECT document FROM bundle_pieces WHERE stream=? AND id=? AND piece=1')
    .get(route, id);
  const original = JSON.parse(head.document).claims;
  const claims = {
    version: 2, from: identity.source, to: identity.destination, stream: route,
    id, seq: row.seq, prior: original.prior, sentAt: row.sent_at,
    keyId: identity.keyId, mediaType: row.media_type, handling: row.handling,
    payloadDigest: row.assembly_digest,
    assembly: { total: row.total, assemblyDigest: row.assembly_digest }
  };
  const signed = Buffer.from(canonical(claims));
  const signature = sign(null, signed, identity.key).toString('base64');
  return { claims, signature, content: '' };
}

export function observePiece(db, receiptSeal, route, id, piece, proof) {
  demand(proof && verifyFragmentReceipt(proof, receiptSeal), 'unverified_receipt', '分段回执无法验证', 409);
  const note = proof.statement;
  const row = db.prepare('SELECT * FROM bundle_pieces WHERE stream=? AND id=? AND piece=?')
    .get(route, id, piece);
  const bundle = requireBundle(db, route, id);
  demand(row && note.id === id && note.piece === piece && note.stream === route
    && note.manifest === bundle.manifest && note.payloadDigest === sha(Buffer.from(row.payload)),
  'receipt_binding', '分段回执不属于本地签发分段', 409);
  db.prepare('UPDATE bundle_pieces SET observed=? WHERE stream=? AND id=? AND piece=?')
    .run(JSON.stringify(proof), route, id, piece);
  if (bundle.state === 'staged') {
    db.prepare(`UPDATE bundles SET state='collecting' WHERE stream=? AND id=? AND state='staged'`)
      .run(route, id);
  }
  return bundleSummary(db, route, id);
}

export function observeBundleDisposition(db, identity, receiptSeal, route, id, proof) {
  demand(proof && verifyReceipt(proof, receiptSeal), 'unverified_receipt', '接收端签收凭据无法验证', 409);
  const note = proof.statement;
  const bundle = requireBundle(db, route, id);
  demand(note.receiver === identity.destination && note.from === identity.source
    && note.stream === route && note.id === id && note.sequence === bundle.seq
    && note.messageDigest === bundle.manifest && note.payloadDigest === bundle.assembly_digest,
  'receipt_binding', '回执不属于本地整件', 409);
  demand(['held', 'released', 'denied', 'frozen'].includes(note.kind),
    'receipt_disposition', '回执处置类型无效', 409);
  if (bundle.observed_idx !== null && bundle.observed_idx > proof.index) {
    return bundleSummary(db, route, id);
  }
  const state = note.kind === 'denied' && note.detail?.code === 'abandoned' ? 'abandoned' : note.kind;
  db.prepare('UPDATE bundles SET observed=?,observed_idx=?,state=? WHERE stream=? AND id=?')
    .run(JSON.stringify(proof), proof.index, state, route, id);
  return bundleSummary(db, route, id);
}

export function bundleSummary(db, route, id) {
  const row = getBundleRow(db, route, id);
  if (!row) {
    return null;
  }
  const pieces = db.prepare('SELECT piece,observed FROM bundle_pieces WHERE stream=? AND id=? ORDER BY piece')
    .all(route, id);
  return {
    id,
    stream: route,
    sequence: row.seq,
    manifest: row.manifest,
    total: row.total,
    assemblyDigest: row.assembly_digest,
    mediaType: row.media_type,
    handling: row.handling,
    acknowledgedPieces: pieces.filter(item => item.observed !== null).map(item => item.piece),
    pendingPieces: pieces.filter(item => item.observed === null).map(item => item.piece),
    state: row.state
  };
}

export function listBundleIds(db, route) {
  return db.prepare('SELECT id FROM bundles WHERE stream=? ORDER BY seq').all(route).map(row => row.id);
}

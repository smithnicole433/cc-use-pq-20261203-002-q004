import { ZERO } from '../wire/envelope.js';
import { demand } from '../wire/value.js';

export function stream(db, route, create = false) {
  if (create) {
    db.run(`INSERT OR IGNORE INTO streams (route, durable_digest) VALUES (?, ?)`, route, ZERO);
  }
  const row = db.one('SELECT * FROM streams WHERE route=?', route);
  if (!row) {
    return null;
  }
  return {
    route,
    sequence: row.durable_seq,
    digest: row.durable_digest,
    frozen: Boolean(row.frozen),
    freezeEvidence: row.freeze_evidence && JSON.parse(row.freeze_evidence)
  };
}

function unpack(row) {
  if (!row) {
    return null;
  }
  return {
    route: row.route,
    id: row.id,
    sequence: row.seq,
    digest: row.digest,
    prior: row.prior,
    state: row.state,
    claims: JSON.parse(row.claim_json),
    signature: row.signature,
    pin: row.pin,
    firstSeen: row.first_seen,
    holds: JSON.parse(row.holds_json),
    releasedAtIndex: row.release_order,
    total: row.total ?? null,
    assemblyDigest: row.assembly_digest ?? null,
    manifest: row.manifest ?? null,
    assembledBody: row.body ?? null
  };
}

const fields = 'route,id,seq,digest,prior,state,claim_json,signature,pin,first_seen,holds_json,release_order,total,assembly_digest,manifest,body';

export function getAt(db, route, sequence) {
  return unpack(db.one(`SELECT ${fields} FROM packets WHERE route=? AND seq=?`, route, sequence));
}

export function getId(db, route, id) {
  return unpack(db.one(`SELECT ${fields} FROM packets WHERE route=? AND id=?`, route, id));
}

export function buffered(db, route, after, limit) {
  return db.all(`SELECT ${fields} FROM packets WHERE route=? AND seq>? AND state IN ('buffered','held')
    ORDER BY seq LIMIT ?`, route, after, limit).map(unpack);
}

export function appendPacket(db, route, envelope, at, pin, reasons) {
  const { claims } = envelope;
  db.run(`INSERT INTO packets (route,id,seq,digest,prior,state,claim_json,signature,pin,first_seen,body,holds_json)
    VALUES (?,?,?,?,?,'buffered',?,?,?,?,?,?)`,
  route, claims.id, claims.seq, envelope.digest, claims.prior, JSON.stringify(claims), envelope.signature,
  pin, at, envelope.bytes, JSON.stringify(reasons));
  return getAt(db, route, claims.seq);
}

export function appendBundle(db, route, envelope, at, pin) {
  const { claims } = envelope;
  const manifest = envelope.manifest;
  db.run(`INSERT INTO packets (route,id,seq,digest,prior,state,claim_json,signature,pin,first_seen,body,holds_json,
      total,assembly_digest,manifest)
    VALUES (?,?,?,?,?,'buffered',?,?,?,?,?, '[]',?,?,?)`,
  route, claims.id, claims.seq, manifest, claims.prior, JSON.stringify(claims), envelope.signature,
  pin, at, Buffer.alloc(0), claims.assembly.total, claims.assembly.assemblyDigest, manifest);
  return getId(db, route, claims.id);
}

function unpackFragment(row) {
  if (!row) {
    return null;
  }
  return {
    route: row.route,
    id: row.id,
    piece: row.piece,
    sequence: row.seq,
    manifest: row.manifest,
    payloadDigest: row.payload_digest,
    claims: JSON.parse(row.claim_json),
    signature: row.signature,
    pin: row.pin,
    firstSeen: row.first_seen,
    bytes: Buffer.from(row.body)
  };
}

const fragmentFields = 'route,id,piece,seq,manifest,payload_digest,claim_json,signature,pin,first_seen,body';

export function getFragment(db, route, id, piece) {
  return unpackFragment(db.one(`SELECT ${fragmentFields} FROM fragments WHERE route=? AND id=? AND piece=?`,
    route, id, piece));
}

export function listFragments(db, route, id) {
  return db.all(`SELECT ${fragmentFields} FROM fragments WHERE route=? AND id=? ORDER BY piece`,
    route, id).map(unpackFragment);
}

export function insertFragment(db, route, envelope, at, pin) {
  const { claims } = envelope;
  db.run(`INSERT INTO fragments
    (route,id,piece,seq,manifest,payload_digest,claim_json,signature,pin,first_seen,body)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
  route, claims.id, claims.assembly.piece, claims.seq, envelope.manifest, claims.payloadDigest,
  JSON.stringify(claims), envelope.signature, pin, at, envelope.bytes);
  return getFragment(db, route, claims.id, claims.assembly.piece);
}

export function clearFragments(db, route, id) {
  db.run('DELETE FROM fragments WHERE route=? AND id=?', route, id);
}

export function storeAssembled(db, item, body, reasons) {
  db.run(`UPDATE packets SET body=?, holds_json=? WHERE route=? AND id=?`,
    body, JSON.stringify(reasons), item.route, item.id);
}

export function addRejection(db, route, id, code, at, evidence, receiptIndex = null) {
  db.run(`INSERT OR IGNORE INTO rejections (route,id,code,at,evidence_json,receipt_idx)
    VALUES (?,?,?,?,?,?)`, route, id, code, at, JSON.stringify(evidence), receiptIndex);
}

export function listRejections(db, route, id) {
  return db.all('SELECT code,at,evidence_json,receipt_idx FROM rejections WHERE route=? AND id=? ORDER BY rowid',
    route, id).map(row => ({
      code: row.code,
      at: row.at,
      receiptIndex: row.receipt_idx,
      evidence: JSON.parse(row.evidence_json)
    }));
}

export function setDisposition(db, item, state, ordering = null) {
  const row = db.run(`UPDATE packets SET state=?,release_order=? WHERE route=? AND seq=? AND state=?`,
    state, ordering, item.route, item.sequence, item.state);
  demand(row.changes === 1, 'stale_disposition', '材料处置状态已变化', 409);
}

export function advance(db, current, item) {
  const row = db.run(`UPDATE streams SET durable_seq=?, durable_digest=?
    WHERE route=? AND durable_seq=? AND durable_digest=? AND frozen=0`,
  item.sequence, item.digest, current.route, current.sequence, current.digest);
  demand(row.changes === 1, 'stale_watermark', '传输流水位已变化', 409);
}

export function freeze(db, route, evidence) {
  db.run(`UPDATE streams SET frozen=1, freeze_evidence=? WHERE route=? AND frozen=0`,
    JSON.stringify(evidence), route);
}

export function pageReleased(db, route, after, limit) {
  return db.all(`SELECT ${fields} FROM packets WHERE route=? AND release_order>?
    AND state='released' ORDER BY release_order LIMIT ?`, route, after, limit).map(unpack);
}

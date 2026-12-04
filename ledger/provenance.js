import { packet } from '../wire/envelope.js';
import { canonical, demand, instant, sha } from '../wire/value.js';
import { listFragments } from './state.js';

export function authenticateRetained(db, trust, item) {
  if (item.total !== null) {
    return authenticateBundle(db, trust, item);
  }
  const saved = db.one('SELECT body FROM packets WHERE route=? AND id=?', item.route, item.id);
  demand(saved?.body && Buffer.from(saved.body).length > 0, 'material_body_absent', '已留存材料缺少正文', 409);
  const raw = {
    claims: item.claims,
    signature: item.signature,
    content: Buffer.from(saved.body).toString('base64')
  };
  const verified = packet(raw);
  const route = trust.authenticate(trust.fromCertificate(item.pin), verified);
  demand(route.key === item.route && verified.digest === item.digest
    && verified.claims.prior === item.prior && verified.claims.id === item.id
    && verified.claims.seq === item.sequence && sha(verified.bytes) === verified.claims.payloadDigest,
  'retained_provenance', '已留存材料与原签发证据不一致', 409);
  trust.requireFresh(verified, item.firstSeen);
  return verified;
}

function authenticateBundle(db, trust, item) {
  const saved = db.one('SELECT body FROM packets WHERE route=? AND id=?', item.route, item.id);
  demand(saved?.body && Buffer.from(saved.body).length > 0, 'material_body_absent', '已留存整件缺少重组正文', 409);
  const fragments = listFragments(db, item.route, item.id);
  demand(fragments.length === item.total, 'assembly_incomplete', '整件留存分段不完整', 409);
  let assembled = Buffer.alloc(0);
  for (const fragment of fragments) {
    const raw = {
      claims: fragment.claims,
      signature: fragment.signature,
      content: fragment.bytes.toString('base64')
    };
    const verified = packet(raw);
    const route = trust.authenticate(trust.fromCertificate(fragment.pin), verified);
    demand(route.key === item.route && verified.mode === 'fragment'
      && verified.manifest === item.manifest && verified.claims.id === item.id
      && verified.claims.seq === item.sequence && verified.claims.assembly.piece === fragment.piece
      && sha(verified.bytes) === verified.claims.payloadDigest,
    'retained_provenance', '分段留存材料与原签发证据不一致', 409);
    trust.requireFresh(verified, fragment.firstSeen);
    assembled = Buffer.concat([assembled, fragment.bytes]);
  }
  demand(sha(assembled) === item.assemblyDigest
    && Buffer.from(saved.body).equals(assembled)
    && item.manifest === sha(canonical(manifestTuple(item.claims))),
  'retained_provenance', '重组整件与声明摘要不一致', 409);
  return { bytes: assembled, claims: item.claims, digest: item.digest, mode: 'fragment' };
}

function manifestTuple(claims) {
  return {
    version: claims.version,
    from: claims.from,
    to: claims.to,
    stream: claims.stream,
    id: claims.id,
    seq: claims.seq,
    prior: claims.prior,
    sentAt: claims.sentAt,
    keyId: claims.keyId,
    mediaType: claims.mediaType,
    handling: claims.handling,
    total: claims.assembly.total,
    assemblyDigest: claims.assembly.assemblyDigest
  };
}

function verifyHeader(trust, raw) {
  const claim = raw.claim;
  const signed = canonical(claim);
  const signatureBytes = Buffer.from(raw.signature, 'base64');
  demand(sha(signed) === raw.digest && signatureBytes.length === 64,
    'freeze_material_digest', '保全证据摘要不一致', 409);
  return trust.authenticate(trust.fromCertificate(raw.pin), {
    claims: claim, sentAt: instant(claim.sentAt, '保全报文签发时间'), signed, signatureBytes
  }).key;
}

export function verifyFreeze(trust, record, route, proof) {
  const { detail } = proof.statement;
  if (!record?.frozen || canonical(record.freezeEvidence) !== canonical(detail) || detail.at !== proof.statement.occurredAt) {
    return false;
  }
  try {
    const { proposed, originals, expectedPredecessor } = detail.facts;
    if (!proposed || proposed.digest !== proof.statement.messageDigest || verifyHeader(trust, proposed) !== route) {
      return false;
    }
    if (detail.kind === 'chain_disagreement') {
      return proposed.claim.prior !== expectedPredecessor;
    }
    if (detail.kind !== 'signed_conflict' || !Array.isArray(originals) || originals.length === 0) {
      return false;
    }
    return originals.every(original => original.digest !== proposed.digest
      && (original.claim.id === proposed.claim.id || original.claim.seq === proposed.claim.seq)
      && verifyHeader(trust, original) === route);
  } catch {
    return false;
  }
}

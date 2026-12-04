import { joinPieces } from '../wire/assembly.js';
import { matchesMedia } from '../wire/envelope.js';
import { demand, sha } from '../wire/value.js';
import {
  addRejection, appendBundle, clearFragments, getFragment, getId, insertFragment, listFragments,
  listRejections, storeAssembled
} from './state.js';
import { getFragmentReceipt, lastFor, signFragmentReceipt, signReceipt } from './receipt.js';

export function bundleView(item, fragments, rejections) {
  const present = new Set(fragments.map(fragment => fragment.piece));
  const missing = [];
  for (let piece = 1; piece <= item.total; piece += 1) {
    if (!present.has(piece)) {
      missing.push(piece);
    }
  }
  const phase = item.state === 'buffered'
    ? (missing.length ? 'collecting' : 'verifying')
    : item.state;
  return {
    id: item.id,
    sequence: item.sequence,
    manifest: item.manifest,
    state: item.state,
    phase,
    mediaType: item.claims.mediaType,
    handling: item.claims.handling,
    total: item.total,
    assemblyDigest: item.assemblyDigest,
    receivedPieces: [...present].sort((a, b) => a - b),
    missingPieces: missing,
    firstSeen: item.firstSeen,
    holds: item.holds,
    rejections
  };
}

export function describeBundle(db, item) {
  if (!item || item.total === null) {
    return null;
  }
  return bundleView(item, listFragments(db, item.route, item.id), listRejections(db, item.route, item.id));
}

function manifestFact(envelopeLike) {
  const claims = envelopeLike.claims;
  return {
    digest: envelopeLike.manifest,
    id: claims.id,
    seq: claims.seq,
    prior: claims.prior,
    total: claims.assembly?.total ?? envelopeLike.total,
    assemblyDigest: claims.assembly?.assemblyDigest ?? envelopeLike.assemblyDigest,
    mediaType: claims.mediaType,
    handling: claims.handling
  };
}

function fact(envelope, pin) {
  return { digest: envelope.digest, claim: envelope.claims, signature: envelope.signature, pin };
}

export function denyBundle(db, seal, item, at, code, evidence) {
  addRejection(db, item.route, item.id, code, at, evidence);
  const proof = signReceipt(db, seal, item, 'denied', at, { code, ...evidence });
  db.run(`UPDATE packets SET state='denied' WHERE route=? AND id=? AND state NOT IN ('released','denied')`,
    item.route, item.id);
  return proof;
}

function verifyComplete(db, seal, item, at) {
  const fragments = listFragments(db, item.route, item.id);
  if (fragments.length !== item.total) {
    return false;
  }
  const assembled = joinPieces(fragments, item.total);
  const reasons = [];
  if (sha(assembled) !== item.assemblyDigest) {
    reasons.push('assembly_digest');
  }
  if (!matchesMedia(item.claims.mediaType, assembled)) {
    reasons.push('media_mismatch');
  }
  if (item.claims.handling === 'review-required') {
    reasons.push('local_review');
  }
  storeAssembled(db, item, assembled, reasons);
  if (reasons.some(code => code !== 'local_review')) {
    denyBundle(db, seal, { ...item, holds: reasons }, at, 'assembly_failed', {
      reasons,
      manifest: manifestFact(item),
      computedDigest: sha(assembled)
    });
    return false;
  }
  return true;
}

export function receiveFragment(db, seal, route, envelope, pin, at) {
  const { claims } = envelope;
  const id = claims.id;
  const piece = claims.assembly.piece;
  const existing = getId(db, route.key, id);
  let item = existing;
  if (existing && existing.total === null) {
    addRejection(db, route.key, id, 'bundle_id_collision', at, {
      manifest: manifestFact(envelope), rejectedPiece: fact(envelope, pin)
    });
    return { status: 409, errorCode: 'bundle_id_collision',
      errorMessage: '材料编号已用于单帧来件，分段整件不能复用该编号',
      bundle: describeBundle(db, existing), denial: lastFor(db, existing.route, existing.id) };
  }
  if (existing) {
    if (existing.manifest !== envelope.manifest) {
      const denial = denyBundle(db, seal, existing, at, 'declaration_conflict', {
        storedManifest: existing.manifest,
        rejected: fact(envelope, pin)
      });
      return { status: 422, errorCode: 'declaration_conflict',
        errorMessage: '同一整件编号对应不同的发送站声明',
        bundle: describeBundle(db, getId(db, route.key, id)), denial };
    }
    if (existing.state !== 'buffered') {
      const duplicate = getFragment(db, route.key, id, piece);
      if (duplicate && duplicate.payloadDigest === claims.payloadDigest) {
        return { status: existing.state === 'released' ? 200 : 422,
          pieceReceipt: getFragmentReceipt(db, route.key, id, piece),
          bundle: describeBundle(db, existing),
          denial: lastFor(db, existing.route, existing.id) };
      }
      return { status: 409, errorCode: 'bundle_closed', errorMessage: '整件已结束，不能再接收新的分段',
        bundle: describeBundle(db, existing), denial: lastFor(db, existing.route, existing.id) };
    }
  } else {
    item = appendBundle(db, route.key, envelope, at, pin);
  }
  let pieceReceipt;
  const duplicate = getFragment(db, route.key, id, piece);
  if (duplicate) {
    if (duplicate.payloadDigest !== claims.payloadDigest || duplicate.manifest !== envelope.manifest) {
      addRejection(db, route.key, id, 'piece_conflict', at, {
        manifest: manifestFact(item),
        stored: { piece, payloadDigest: duplicate.payloadDigest, manifest: duplicate.manifest },
        rejectedPiece: fact(envelope, pin)
      });
      const current = getId(db, route.key, id);
      return { status: 422, errorCode: 'piece_conflict',
        errorMessage: '同一分段号出现互斥的有效签发',
        bundle: describeBundle(db, current), denial: lastFor(db, current.route, current.id) };
    }
    pieceReceipt = getFragmentReceipt(db, route.key, id, piece);
  } else {
    const fragment = insertFragment(db, route.key, envelope, at, pin);
    pieceReceipt = signFragmentReceipt(db, seal, fragment, at);
  }
  let current = getId(db, route.key, id);
  if (current.state === 'buffered' && listFragments(db, route.key, id).length === current.total) {
    verifyComplete(db, seal, current, at);
    current = getId(db, route.key, id);
  }
  return {
    status: current.state === 'denied' ? 422 : current.state === 'released' ? 200 : 202,
    errorCode: null,
    pieceReceipt,
    bundle: describeBundle(db, current),
    denial: current.state === 'denied' ? lastFor(db, current.route, current.id) : null
  };
}

export function rejectPieceMedia(db, seal, route, envelope, pin, at, reasons) {
  const { claims } = envelope;
  const id = claims.id;
  const existing = getId(db, route.key, id);
  let item = existing;
  if (existing && existing.total === null) {
    demand(false, 'bundle_id_collision', '材料编号已用于单帧来件，分段整件不能复用该编号', 409);
  }
  if (existing) {
    demand(existing.manifest === envelope.manifest, 'declaration_conflict',
      '同一整件编号对应不同的发送站声明', 422);
    demand(existing.state === 'buffered', 'bundle_closed', '整件已结束，不能再接收分段', 409);
  } else {
    item = appendBundle(db, route.key, envelope, at, pin);
  }
  const evidence = {
    reasons,
    manifest: manifestFact(item),
    rejectedPiece: fact(envelope, pin)
  };
  const proof = denyBundle(db, seal, item, at, 'piece_media_rejected', evidence);
  return { status: 415, bundle: describeBundle(db, getId(db, route.key, id)), denial: proof };
}

export function receiveAbort(db, seal, route, envelope, pin, at) {
  const { claims } = envelope;
  const item = getId(db, route.key, claims.id);
  demand(item && item.total !== null, 'abort_unknown', '没有可结束的暂存整件', 404);
  demand(item.manifest === envelope.manifest, 'declaration_conflict', '结束帧与整件声明不一致', 422);
  demand(item.state === 'buffered', 'bundle_closed', '整件已成立或已处置，不能结束传输', 409);
  const fragments = listFragments(db, item.route, item.id);
  clearFragments(db, item.route, item.id);
  const proof = signReceipt(db, seal, item, 'denied', at, {
    code: 'abandoned',
    manifest: manifestFact(item),
    receivedPieces: fragments.map(fragment => fragment.piece).sort((a, b) => a - b),
    abort: fact(envelope, pin)
  });
  db.run(`UPDATE packets SET state='denied', body=? WHERE route=? AND id=?`,
    Buffer.alloc(0), item.route, item.id);
  addRejection(db, item.route, item.id, 'abandoned', at, {
    manifest: manifestFact(item),
    abort: fact(envelope, pin)
  }, proof.index);
  return { status: 200, bundle: describeBundle(db, getId(db, item.route, item.id)), denial: proof };
}

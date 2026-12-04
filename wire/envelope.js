import { manifestDigest, readAssembly } from './assembly.js';
import { base64, canonical, demand, hashText, instant, label, member, safeNum, sha, shape } from './value.js';

export const ZERO = '0'.repeat(64);
export const MAX_PAYLOAD_BYTES = 196_608;
export const MAX_WIRE_BYTES = 267_000;
export const MEDIA_TYPES = ['text/plain', 'application/pdf', 'image/png'];
export const LABELS = ['routine', 'review-required'];
const CLAIM_KEYS = ['version', 'from', 'to', 'stream', 'id', 'seq', 'prior', 'sentAt', 'keyId',
  'mediaType', 'handling', 'payloadDigest'];
const OPTIONAL_CLAIM_KEYS = ['assembly'];

export function packet(decoded) {
  const { claims: raw, signature, content } = shape(decoded, ['claims', 'signature', 'content']);
  shape(raw, CLAIM_KEYS, OPTIONAL_CLAIM_KEYS);
  const version = safeNum(raw.version, '协议版本', 1, 2);
  const claims = {
    version,
    from: label(raw.from, '来源站'),
    to: label(raw.to, '目的站'),
    stream: label(raw.stream, '传输流'),
    id: label(raw.id, '材料编号'),
    seq: safeNum(raw.seq, '序号', 1, 2_147_483_647),
    prior: hashText(raw.prior, '前帧摘要'),
    sentAt: raw.sentAt,
    keyId: label(raw.keyId, '签名密钥编号'),
    mediaType: member(raw.mediaType, '媒体类型', MEDIA_TYPES),
    handling: member(raw.handling, '处置标记', LABELS),
    payloadDigest: hashText(raw.payloadDigest, '正文摘要')
  };
  let mode = 'single';
  if (version === 2) {
    demand(raw.control === undefined, 'invalid_choice', '结束传输由无份号的分段声明表达');
    if (raw.assembly !== undefined) {
      claims.assembly = readAssembly(raw.assembly);
      mode = claims.assembly.piece === undefined ? 'abort' : 'fragment';
      if (mode === 'abort') {
        demand(claims.payloadDigest === claims.assembly.assemblyDigest,
          'abort_binding', '结束帧正文摘要必须指向其整件摘要');
      }
    }
  } else {
    demand(raw.assembly === undefined, 'version_mismatch', '分段声明需要协议版本 2', 400);
  }
  const sentAt = instant(claims.sentAt, '签发时间');
  const signatureBytes = base64(signature, '签名', 64);
  demand(signatureBytes.length === 64, 'invalid_signature', '签名字节长度不符');
  if (mode === 'abort') {
    demand(content === '', 'invalid_bytes', '结束帧不应携带材料正文');
  }
  const bytes = content === '' ? Buffer.alloc(0)
    : base64(content, '材料正文', MAX_PAYLOAD_BYTES);
  const signed = canonical(claims);
  const envelope = { claims, bytes, sentAt, signature, signatureBytes, signed, digest: sha(signed), mode };
  if (mode === 'fragment' || mode === 'abort') {
    envelope.manifest = manifestDigest(claims);
  }
  return envelope;
}

export function holds(envelope, localRoute) {
  const reasons = [];
  if (envelope.mode !== 'abort' && sha(envelope.bytes) !== envelope.claims.payloadDigest) {
    reasons.push('payload_digest');
    return reasons;
  }
  const type = envelope.claims.mediaType;
  if (!localRoute.mediaTypes.includes(type)) {
    reasons.push('unapproved_media');
  }
  if (envelope.mode !== 'abort' && envelope.mode !== 'fragment' && !matchesMedia(type, envelope.bytes)) {
    reasons.push('media_mismatch');
  }
  if (envelope.claims.handling === 'review-required') {
    reasons.push('local_review');
  }
  return reasons;
}

export function matchesMedia(type, bytes) {
  if (type === 'image/png') {
    return bytes.length >= 8 && bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  }
  if (type === 'application/pdf') {
    return bytes.subarray(0, 5).toString('ascii') === '%PDF-';
  }
  try {
    const document = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(document);
  } catch {
    return false;
  }
}

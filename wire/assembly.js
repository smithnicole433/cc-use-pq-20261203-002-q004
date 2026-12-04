import { canonical, demand, hashText, safeNum, sha } from './value.js';

export const MAX_PIECES = 64;

export function readAssembly(raw) {
  demand(raw && typeof raw === 'object' && !Array.isArray(raw), 'bad_object', '分段声明应为对象');
  const total = safeNum(raw.total, '总份数', 1, MAX_PIECES);
  const assemblyDigest = hashText(raw.assemblyDigest, '整件摘要');
  if (raw.piece === undefined) {
    demand(Object.keys(raw).sort().join(',') === 'assemblyDigest,total',
      'unknown_property', '结束声明的分段属性无效');
    return { total, assemblyDigest };
  }
  const piece = safeNum(raw.piece, '份号', 1, total);
  demand(Object.keys(raw).sort().join(',') === 'assemblyDigest,piece,total',
    'unknown_property', '分段声明属性无效');
  return { piece, total, assemblyDigest };
}

const MANIFEST_KEYS = ['version', 'from', 'to', 'stream', 'id', 'seq', 'prior', 'sentAt',
  'keyId', 'mediaType', 'handling', 'total', 'assemblyDigest'];

export function manifestDigest(claims) {
  const tuple = {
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
  demand(MANIFEST_KEYS.every(key => tuple[key] !== undefined), 'bad_manifest', '分段清单字段不完整');
  return sha(canonical(tuple));
}

export function joinPieces(pieces, total) {
  demand(Array.isArray(pieces) && pieces.length === total, 'assembly_incomplete', '整件分段尚未齐备', 409);
  const ordered = [...pieces].sort((a, b) => a.piece - b.piece);
  for (let index = 0; index < total; index += 1) {
    demand(ordered[index]?.piece === index + 1, 'assembly_incomplete', '整件分段存在缺口', 409);
  }
  return Buffer.concat(ordered.map(item => item.bytes));
}

export function splitContent(content, pieceBytes) {
  const size = safeNum(pieceBytes, '每段字节', 1);
  demand(Buffer.isBuffer(content) && content.length > 0, 'packet_size', '发送内容不能为空');
  const pieces = [];
  for (let offset = 0; offset < content.length; offset += size) {
    pieces.push(content.subarray(offset, Math.min(offset + size, content.length)));
  }
  demand(pieces.length <= MAX_PIECES, 'too_many_pieces', `整件分段不能超过 ${MAX_PIECES} 份`);
  return pieces;
}

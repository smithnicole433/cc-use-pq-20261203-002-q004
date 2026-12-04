import { createPublicKey } from 'node:crypto';
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { createLink } from '../delivery/link.js';
import { openSender } from '../delivery/sender.js';
import { MAX_PAYLOAD_BYTES } from '../wire/envelope.js';
import { demand, label, parseJson, safeNum, shape } from '../wire/value.js';

async function bounded(file, limit) {
  const status = await stat(file);
  demand(status.isFile() && status.size <= limit, 'input_bounds', '输入文件不存在或太大');
  const bytes = await readFile(file);
  demand(bytes.length <= limit, 'input_bounds', '输入文件超过大小限制');
  return bytes;
}

const SINGLE_COMMANDS = ['stage', 'send', 'receipt'];
const BUNDLE_COMMANDS = ['stage-bundle', 'send-piece', 'piece-receipt', 'bundle', 'abort-bundle'];

async function main() {
  const [command, config, stream, id, ...extras] = process.argv.slice(2);
  demand([...SINGLE_COMMANDS, ...BUNDLE_COMMANDS].includes(command) && config && stream && id,
    'sender_usage', '用法见 node bin/sender.js --help');
  const settings = parseJson(await bounded(config, 32_768));
  shape(settings, ['identity', 'database', 'signKey', 'receiverSeal', 'tls'],
    ['port', 'serverPin', 'servername']);
  shape(settings.tls, ['key', 'cert', 'ca']);
  shape(settings.receiverSeal, ['id', 'publicKey']);
  const directory = dirname(resolve(config));
  const file = pathname => resolve(directory, pathname);
  const key = createPublicKey(await bounded(file(settings.receiverSeal.publicKey), 8192));
  const receiver = { id: label(settings.receiverSeal.id, '接收章编号'), key };
  const database = file(settings.database);
  await mkdir(dirname(database), { recursive: true, mode: 0o700 });
  const sender = openSender(database, settings.identity, await bounded(file(settings.signKey), 8192), receiver);

  try {
    if (command === 'stage') {
      demand(extras.length === 3, 'sender_usage', '签发需要指定媒体类型、处置标记和文件');
      const [mediaType, handling, input] = extras;
      const bytes = await bounded(input, MAX_PAYLOAD_BYTES);
      console.log(JSON.stringify(sender.stage(stream, { id, mediaType, handling }, bytes), null, 2));
      return;
    }
    if (command === 'stage-bundle') {
      demand(extras.length >= 3 && extras.length <= 4, 'sender_usage',
        '分段签发用法：媒体类型 处置标记 文件 [每段字节]');
      const [mediaType, handling, input, pieceSize] = extras;
      const pieceBytes = pieceSize === undefined ? MAX_PAYLOAD_BYTES : safeNum(Number(pieceSize), '每段字节', 1);
      const bytes = await bounded(input, 64 * MAX_PAYLOAD_BYTES);
      const stagedBundle = sender.stageBundle(stream, { id, mediaType, handling }, bytes, pieceBytes);
      console.log(JSON.stringify(stagedBundle, null, 2));
      return;
    }
    if (command === 'bundle') {
      demand(extras.length === 0, 'sender_usage', '整件查询无额外参数');
      const link = await createTlsLink(settings, file);
      const result = await link.bundle(stream, id);
      demand(!result.error && result.data?.bundle, result.error?.code ?? 'bundle_missing',
        result.error?.message ?? '网关未返回整件状态', result.status);
      const local = sender.bundle(stream, id);
      console.log(JSON.stringify({ local, remote: result.data }, null, 2));
      return;
    }
    if (command === 'abort-bundle') {
      demand(extras.length === 0, 'sender_usage', '结束传输无额外参数');
      const link = await createTlsLink(settings, file);
      const result = await link.transmit(sender.abort(stream, id));
      demand(!result.error && (result.data?.receipt || result.data?.alert),
        result.error?.code ?? 'receipt_missing', result.error?.message ?? '网关未返回可验证凭据',
        result.status);
      const recorded = sender.observeBundle(stream, id, result.data.alert ?? result.data.receipt);
      console.log(JSON.stringify(recorded, null, 2));
      return;
    }
    if (command === 'send-piece' || command === 'piece-receipt') {
      demand(extras.length === 1, 'sender_usage', '需要指定份号');
      const piece = safeNum(Number(extras[0]), '份号', 1);
      const link = await createTlsLink(settings, file);
      if (command === 'send-piece') {
        const result = await link.transmit(sender.piece(stream, id, piece));
        if (result.error) {
          if (result.data?.pieceReceipt) {
            sender.observePiece(stream, id, piece, result.data.pieceReceipt);
          }
          demand(false, result.error.code, result.error.message, result.status);
        }
        demand(result.data?.pieceReceipt, 'piece_receipt_missing', '网关未返回分段回执', result.status);
        let local = sender.observePiece(stream, id, piece, result.data.pieceReceipt);
        if (result.data.denial) {
          local = sender.observeBundle(stream, id, result.data.denial);
        } else if (result.data.receipt) {
          local = sender.observeBundle(stream, id, result.data.receipt);
        }
        console.log(JSON.stringify({ local, remote: result.data }, null, 2));
        return;
      }
      const result = await link.bundle(stream, id);
      demand(!result.error, result.error?.code, result.error?.message, result.status);
      console.log(JSON.stringify({ local: sender.bundle(stream, id), remote: result.data }, null, 2));
      return;
    }

    demand(extras.length === 0, 'sender_usage', '发件与查回执无额外参数');
    const link = await createTlsLink(settings, file);
    const result = command === 'send' ? await link.transmit(sender.pending(stream, id))
      : await link.receipt(stream, id);
    demand(!result.error && (result.data?.receipt || result.data?.alert),
      result.error?.code ?? 'receipt_missing', result.error?.message ?? '网关未返回可验证凭据', result.status);
    const note = result.data.alert ?? result.data.receipt;
    const recorded = sender.observe(stream, id, note);
    console.log(JSON.stringify(recorded, null, 2));
  } finally {
    sender.close();
  }
}

async function createTlsLink(settings, file) {
  const read = pathname => bounded(pathname, 65_536);
  return createLink({
    port: settings.port,
    serverPin: settings.serverPin,
    servername: settings.servername,
    key: await read(file(settings.tls.key)),
    cert: await read(file(settings.tls.cert)),
    ca: await read(file(settings.tls.ca))
  });
}

main().catch(error => {
  console.error(JSON.stringify({ error: { code: error.code ?? 'sender_failure', message: error.message,
    status: error.status } }));
  process.exitCode = 1;
});

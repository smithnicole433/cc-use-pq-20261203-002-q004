import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { join } from 'node:path';
import test from 'node:test';
import { connect } from '../ledger/database.js';
import { openGateway } from '../gateway/application.js';
import { openSender } from '../delivery/sender.js';
import { buildTrust } from '../trust/registry.js';
import { code, enc, fixture } from './setup.js';

const V1_PACKETS = `CREATE TABLE packets (
  route TEXT NOT NULL REFERENCES streams(route),
  id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  digest TEXT NOT NULL,
  prior TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('buffered','held','released','denied')),
  claim_json TEXT NOT NULL,
  signature TEXT NOT NULL,
  pin TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  body BLOB NOT NULL,
  holds_json TEXT NOT NULL,
  release_order INTEGER,
  PRIMARY KEY (route, seq),
  UNIQUE (route, id),
  UNIQUE (release_order)
) STRICT`;

test('v1 传输库可原地迁移到分段版，既有散件与新分段都可用', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const fingerprint = buildTrust(f.settings.trust).fingerprint;
  const legacyPath = join(f.dir, 'legacy.sqlite');
  // 先用旧 schema 手工建一个 v1 库
  const legacy = new DatabaseSync(legacyPath);
  legacy.exec('PRAGMA journal_mode=WAL; BEGIN IMMEDIATE;');
  legacy.exec(`CREATE TABLE bindings (id INTEGER PRIMARY KEY CHECK (id=1), fingerprint TEXT NOT NULL) STRICT;
    CREATE TABLE streams (route TEXT PRIMARY KEY, durable_seq INTEGER NOT NULL DEFAULT 0,
      durable_digest TEXT NOT NULL, frozen INTEGER NOT NULL DEFAULT 0 CHECK (frozen IN (0,1)),
      freeze_evidence TEXT, CHECK ((frozen=1)=(freeze_evidence IS NOT NULL))) STRICT;
    ${V1_PACKETS};
    CREATE INDEX packet_by_state ON packets(route,state,seq);
    CREATE TABLE signed_receipts (idx INTEGER PRIMARY KEY, route TEXT NOT NULL REFERENCES streams(route),
      seq INTEGER NOT NULL, id TEXT NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('buffered','held','released','denied','frozen')),
      at TEXT NOT NULL, prior TEXT NOT NULL, digest TEXT NOT NULL UNIQUE,
      body_json TEXT NOT NULL, signature TEXT NOT NULL, seal TEXT NOT NULL) STRICT;
    CREATE INDEX receipts_by_packet ON signed_receipts(route,id,idx);
    INSERT INTO bindings(id,fingerprint) VALUES(1,'${fingerprint}');
    PRAGMA user_version=1; COMMIT;`);
  legacy.close();

  // 用独立网关打开触发迁移
  const gateway = openGateway({ ...f.settings, database: legacyPath }, () => '2026-12-03T01:00:00.000Z');
  t.after(() => gateway.close());
  const probe = new DatabaseSync(legacyPath);
  assert.equal(probe.prepare('PRAGMA user_version').get().user_version, 2);
  const columns = probe.prepare('PRAGMA table_info(packets)').all().map(c => c.name);
  for (const name of ['total', 'assembly_digest', 'manifest']) {
    assert.ok(columns.includes(name), `缺少迁移列 ${name}`);
  }
  for (const name of ['fragments', 'fragment_receipts', 'rejections']) {
    assert.ok(probe.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name=?").get(name));
  }
  probe.close();

  // 迁移后散件照常
  const sender = openSender(join(f.dir, 'legacy-sender.sqlite'),
    { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['design'] },
    f.factory.privatePem, { id: 'receipt-seal', key: f.seal.publicKey }, () => '2026-12-03T01:00:00.000Z');
  t.after(() => sender.close());
  const staged = sender.stage('design',
    { id: 'after-migration', mediaType: 'text/plain', handling: 'routine' }, Buffer.from('迁移后散件'));
  const out = gateway.receive(pin, sender.pending('design', 'after-migration'));
  assert.equal(out.receipt.statement.kind, 'released');
  assert.equal(out.receipt.statement.sequence, staged.sequence);
  assert.deepEqual(gateway.audit().issues, []);

  // 迁移后的库也能接收分段整件
  const bundle = sender.stageBundle('design',
    { id: 'post-migration-bundle', mediaType: 'application/pdf', handling: 'routine' },
    Buffer.from('%PDF-1.4\n' + 'M'.repeat(2500) + '\n%%EOF'), 1000);
  for (let piece = 1; piece <= bundle.total; piece += 1) {
    gateway.receive(pin, sender.piece('design', 'post-migration-bundle', piece));
  }
  assert.equal(gateway.localBundle('factory', 'design', 'post-migration-bundle').bundle.state, 'released');
});

test('不支持的库版本被拒绝；旧版散件报文仍按 v1 解析放行', t => {
  const f = fixture(t);
  const file = f.settings.database + '.future';
  const db = new DatabaseSync(file);
  db.exec('PRAGMA user_version=99');
  db.close();
  assert.throws(() => connect(file, f.settings.trust.fingerprint), code('unsupported_store', 500));
  // v1 报文（无 assembly）仍可解析放行
  const out = f.gateway.receive(f.pins.factory.pin, enc(f.factory));
  assert.equal(out.receipt.statement.kind, 'released');
});

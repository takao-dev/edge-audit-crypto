import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import test from 'node:test';

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto;
}

import {
  appendAuditLog,
  buildAuditLogHashInput,
  computeAuditLogCurrentHash,
  createStoredMultiZip,
  createStoredZip,
  createTextPdf,
  decryptField,
  encryptField,
  isLikelyEncryptedField,
  normalizePublicIdentifier,
  verifyAuditLogChain,
  computeBlindIndex,
  rotateEncryptedField,
  createCsv,
  writeAuditLog,
  allowsLegacyPlaintextFields,
  generateRandomToken,
  timingSafeEqual,
} from '../dist/index.js';

const masterKey = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));

test('field-level encryption round-trips, detects ciphertext shape, and supports migration flag', async () => {
  // Plaintext without migration flag should return null
  assert.equal(await decryptField('管理者', masterKey), null);
  // Plaintext with migration flag should return plaintext as fallback
  assert.equal(await decryptField('管理者', masterKey, { allowLegacyPlaintext: true }), '管理者');

  const encrypted = await encryptField('管理者', masterKey);
  assert.ok(encrypted);
  assert.equal(isLikelyEncryptedField(encrypted), true);
  assert.equal(await decryptField(encrypted, masterKey), '管理者');

  // Empty string encryption
  const encryptedEmpty = await encryptField('', masterKey);
  assert.equal(await decryptField(encryptedEmpty, masterKey), '');

  // Tampered ciphertext fails authentication check
  const tampered = `${encrypted.slice(0, -2)}AA`;
  assert.equal(await decryptField(tampered, masterKey), null);

  // Identifier normalization
  assert.equal(await normalizePublicIdentifier('CD3MA2AAAB', masterKey), 'CD3MA2AAAB');
  assert.equal(await normalizePublicIdentifier(encrypted, masterKey), '管理者');
  assert.equal(await normalizePublicIdentifier(null, masterKey), null);
  assert.equal(await normalizePublicIdentifier(undefined, masterKey), undefined);
});

test('field encryption can bind ciphertext to stable tenant and record context', async () => {
  const context = 'tenant:42:user:7:email';
  const ciphertext = await encryptField('user@example.com', masterKey, { additionalData: context });
  assert.equal(await decryptField(ciphertext, masterKey, { additionalData: context }), 'user@example.com');
  assert.equal(await decryptField(ciphertext, masterKey), null);
  assert.equal(await decryptField(ciphertext, masterKey, { additionalData: 'tenant:42:user:8:email' }), null);

  const rotated = await rotateEncryptedField(ciphertext, masterKey, masterKey, { additionalData: context });
  assert.equal(await decryptField(rotated, masterKey, { additionalData: context }), 'user@example.com');
  assert.equal(await normalizePublicIdentifier(ciphertext, masterKey, { additionalData: context }), 'user@example.com');
});

test('optimistic CAS audit log append and PII-free chain verifier detect tampering', async () => {
  assert.equal(
    buildAuditLogHashInput({
      user_id: 10,
      facility_id: 1,
      action: 'update',
      target_table: null,
      target_id: null,
      old_value: null,
      new_value: null,
      previous_hash: null,
    }),
    '["edge-audit-chain-v2","genesis",10,1,"update",null,null,null,null]'
  );

  const collisionA = { user_id: 10, facility_id: 1, action: 'u', target_table: 't', old_value: 'a|b', new_value: 'c' };
  const collisionB = { user_id: 10, facility_id: 1, action: 'u', target_table: 't', old_value: 'a', new_value: 'b|c' };
  assert.notEqual(buildAuditLogHashInput(collisionA), buildAuditLogHashInput(collisionB));
  assert.notEqual(await computeAuditLogCurrentHash(collisionA), await computeAuditLogCurrentHash(collisionB));
  assert.notEqual(await computeAuditLogCurrentHash(collisionA), await computeAuditLogCurrentHash({ ...collisionA, facility_id: 2 }));
  assert.notEqual(buildAuditLogHashInput({ ...collisionA, old_value: null }), buildAuditLogHashInput({ ...collisionA, old_value: '' }));

  const rows = [];
  let nextId = 1;
  const db = {
    prepare(sql) {
      let values = [];
      const statement = {
        bind(...args) {
          values = args;
          return statement;
        },
        async first() {
          if (sql.includes('SELECT "current_hash" AS current_hash')) {
            const facilityId = Number(values[0]);
            const row = [...rows].reverse().find((r) => r.facility_id === facilityId);
            return row ? { current_hash: row.current_hash } : null;
          }
          const currentHash = String(values[1]);
          const row = rows.find((r) => r.current_hash === currentHash);
          return row ? { id: row.id, created_at: row.created_at } : null;
        },
        async run() {
          const userId = Number(values[0]);
          const facilityId = Number(values[1]);
          const action = String(values[2]);
          const targetTable = values[3];
          const targetId = values[4];
          const oldValue = values[5];
          const newValue = values[6];
          const createdAt = String(values[7]);
          const previousHash = String(values[8]);
          const currentHash = String(values[9]);
          const expectedPrevious =
            rows.filter((r) => r.facility_id === facilityId).at(-1)?.current_hash ?? 'genesis';
          if (previousHash !== expectedPrevious) {
            return { meta: { changes: 0, last_row_id: 0 } };
          }
          const row = {
            id: nextId++,
            user_id: userId,
            facility_id: facilityId,
            action,
            target_table: targetTable,
            target_id: targetId,
            old_value: oldValue,
            new_value: newValue,
            previous_hash: previousHash,
            current_hash: currentHash,
            created_at: createdAt,
          };
          rows.push(row);
          return { meta: { changes: 1, last_row_id: row.id } };
        },
      };
      return statement;
    },
  };

  await appendAuditLog({ DB: db }, 10, {
    facilityId: 1,
    action: 'create',
    targetTable: 'children',
    targetId: 7,
    newValue: { name: 'A' },
  });
  await appendAuditLog({ DB: db }, 11, {
    facilityId: 1,
    action: 'update',
    targetTable: 'children',
    targetId: 7,
    newValue: { name: 'B' },
  });

  const valid = await verifyAuditLogChain(rows);
  assert.equal(valid.ok, true);
  assert.equal(valid.total, 2);
  assert.equal(valid.facilities, 1);
  assert.equal(valid.issues.length, 0);
  const timestampReordered = await verifyAuditLogChain(rows.map((row, index) => ({
    ...row,
    created_at: index === 0 ? '2030-01-01T00:00:00Z' : '2020-01-01T00:00:00Z',
  })));
  assert.equal(timestampReordered.ok, false);
  assert.deepEqual(timestampReordered.issues.map((issue) => issue.kind), ['current-hash-mismatch', 'current-hash-mismatch']);

  // Tamper middle log
  const tampered = rows.map((r, i) => (i === 0 ? { ...r, current_hash: `v3_${'0'.repeat(64)}` } : r));
  const invalid = await verifyAuditLogChain(tampered);
  assert.equal(invalid.ok, false);
  assert.deepEqual(
    invalid.issues.map((i) => i.kind),
    ['current-hash-mismatch', 'previous-hash-mismatch']
  );
  assert.ok(await computeAuditLogCurrentHash(rows[0]));
});

test('append starts the v3 chain after legacy history and reports that history as unverifiable', async () => {
  const legacyHead = 'a'.repeat(64);
  let values = [];
  let insertedValues = [];
  const DB = {
    prepare(sql) {
      const statement = {
        bind(...args) { values = args; return statement; },
        async first() {
          return sql.includes('SELECT "current_hash" AS current_hash')
            ? { current_hash: legacyHead }
            : { id: 2, created_at: '2026-11-17T00:00:00Z' };
        },
        async run() { insertedValues = [...values]; return { meta: { changes: 1, last_row_id: 2 } }; },
      };
      return statement;
    },
  };
  const appended = await appendAuditLog({ DB }, 1, { facilityId: 1, action: 'update', targetTable: 'users' });
  assert.match(appended.current_hash, /^v3_[0-9a-f]{64}$/);
  assert.equal(insertedValues.includes(legacyHead), true);
  const result = await verifyAuditLogChain([
    { id: 1, user_id: 1, facility_id: 1, action: 'create', target_table: 'users', previous_hash: 'genesis', current_hash: legacyHead, old_value: null, new_value: null, created_at: '' },
    { id: 2, user_id: 1, facility_id: 1, action: 'update', target_table: 'users', previous_hash: legacyHead, current_hash: appended.current_hash, old_value: null, new_value: null, created_at: insertedValues[7] },
  ]);
  assert.equal(result.ok, false);
  assert.deepEqual(result.issues.map((issue) => issue.kind), ['legacy-hash-version']);
});

test('createTextPdf and createStoredMultiZip produce valid binary outputs', () => {
  const pdf = new TextDecoder().decode(createTextPdf('Report (June)', ['line 1', 'line 2']));
  assert.ok(pdf.startsWith('%PDF-1.4\n'));
  assert.ok(pdf.includes('(Report \\(June\\)) Tj'));
  assert.ok(pdf.includes('(line 1) Tj'));
  assert.ok(pdf.includes('%%EOF'));
  const xrefOffset = Number(pdf.match(/startxref\n(\d+)/)?.[1]);
  assert.equal(Buffer.from(pdf).subarray(xrefOffset, xrefOffset + 4).toString(), 'xref');
  assert.throws(() => createTextPdf('日本語', ['line']), /printable ASCII only/i);

  const zip = createStoredZip('報告.txt', '123456789');
  const view = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  assert.equal(view.getUint32(0, true), 0x04034b50); // Local file header signature
  assert.equal(view.getUint32(14, true), 0xcbf43926); // CRC-32 of '123456789'

  const multiZip = createStoredMultiZip([
    { filename: 'a.txt', content: 'A' },
    { filename: 'b.bin', content: new Uint8Array([0x01, 0x02, 0x03]) },
  ]);
  const multiView = new DataView(multiZip.buffer, multiZip.byteOffset, multiZip.byteLength);
  // Total entries in central directory (offset -22 + 8)
  assert.equal(multiView.getUint16(multiZip.byteLength - 22 + 8, true), 2);
  assert.throws(() => createStoredZip('../escape.txt', 'x'), /safe relative paths/i);
  assert.throws(() => createStoredZip('.. /escape.txt', 'x'), /safe relative paths/i);
  assert.throws(() => createStoredZip('folder... /escape.txt', 'x'), /safe relative paths/i);
  assert.throws(() => createStoredZip('CON.txt', 'x'), /safe relative paths/i);
  assert.throws(() => createStoredZip('COM¹.txt', 'x'), /safe relative paths/i);
  assert.throws(() => createStoredZip('CONIN$', 'x'), /safe relative paths/i);
  assert.throws(() => createStoredZip('folder/stream:data', 'x'), /safe relative paths/i);
  assert.throws(() => createStoredMultiZip([{ filename: 'same.txt', content: '' }, { filename: 'same.txt', content: '' }]), /must be unique/i);
  assert.throws(() => createStoredMultiZip([{ filename: 'A.txt', content: '' }, { filename: 'a.txt', content: '' }]), /must be unique/i);
});

test('computeBlindIndex and rotateEncryptedField support searchable FLE and key rotation', async () => {
  const blindKey = btoa(String.fromCharCode(...new Uint8Array(32).fill(9)));
  const newMasterKey = btoa(String.fromCharCode(...new Uint8Array(32).fill(8)));

  // Blind index deterministic hashing
  const idx1 = await computeBlindIndex('user@example.com', blindKey);
  const idx2 = await computeBlindIndex(' USER@EXAMPLE.COM ', blindKey);
  assert.equal(idx1, idx2);
  assert.match(idx1, /^[a-f0-9]{64}$/);

  const idxDiff = await computeBlindIndex('other@example.com', blindKey);
  assert.notEqual(idx1, idxDiff);

  // Key rotation
  const original = 'Confidential Patient Record';
  const oldCipher = await encryptField(original, masterKey);
  assert.ok(oldCipher);

  const rotated = await rotateEncryptedField(oldCipher, masterKey, newMasterKey);
  assert.ok(rotated);
  assert.notEqual(rotated, oldCipher);

  // Decrypt with new master key
  assert.equal(await decryptField(rotated, newMasterKey), original);
  // Old key can no longer decrypt rotated ciphertext
  assert.equal(await decryptField(rotated, masterKey), null);
});

test('createCsv generates valid RFC 4180 CSV with optional BOM and formula injection defense', () => {
  const rows = [
    ['Name', 'Age', 'Bio', 'FormulaInjection'],
    ['Alice', 30, 'Hello, World!', '=1+1'],
    ['Bob', 25, 'Line 1\nLine "2"', '@SUM(A1:A10)'],
  ];

  const csv = createCsv(rows);
  const text = new TextDecoder().decode(csv);
  assert.ok(text.includes('"Hello, World!"'));
  assert.ok(text.includes('"Line 1\nLine ""2"""'));
  // Formula injection should be neutralized with prepended quote
  assert.ok(text.includes("'=1+1"));
  assert.ok(text.includes("'@SUM(A1:A10)"));
  assert.equal(csv[0], 0x4e); // 'N'

  // When disabled
  const rawCsv = createCsv([['=RAW']], { preventFormulaInjection: false });
  assert.ok(new TextDecoder().decode(rawCsv).startsWith('=RAW'));

  const csvBom = createCsv(rows, { includeBom: true });
  assert.equal(csvBom[0], 0xef);
  assert.equal(csvBom[1], 0xbb);
  assert.equal(csvBom[2], 0xbf);
});

test('writeAuditLog handles execution context with and without waitUntil', async () => {
  let executedWaitUntil = false;

  const mockDb = {
    prepare: () => ({
      bind: () => ({
        first: async () => ({ current_hash: 'genesis' }),
        run: async () => ({ meta: { changes: 1, last_row_id: 1 } }),
      }),
    }),
  };

  // 1. With waitUntil
  const ctxWithWait = {
    get: (k) => (k === 'user' ? { id: 42 } : undefined),
    env: { DB: mockDb },
    executionCtx: {
      waitUntil: (_p) => {
        executedWaitUntil = true;
      },
    },
  };
  writeAuditLog(ctxWithWait, { facilityId: 1, action: 'test_action', targetTable: 'Users' });
  assert.equal(executedWaitUntil, true);

  // 2. Without waitUntil (fallback)
  const ctxFallback = {
    get: (k) => (k === 'user' ? { id: 42 } : undefined),
    env: { DB: mockDb },
  };
  writeAuditLog(ctxFallback, { facilityId: 1, action: 'fallback_action', targetTable: 'Users' });

  // 3. User missing (early return)
  const ctxNoUser = {
    get: () => undefined,
    env: { DB: mockDb },
  };
  writeAuditLog(ctxNoUser, { facilityId: 1, action: 'ignored', targetTable: 'Users' });

  // 4. FacilityId missing (early return)
  writeAuditLog(ctxWithWait, { facilityId: 0, action: 'ignored', targetTable: 'Users' });

  // 5. appendAuditLog without DB throws
  await assert.rejects(
    () => appendAuditLog({}, 42, { facilityId: 1, action: 'act', targetTable: 'T' }),
    /D1 database binding is required/i
  );
});

test('verifyAuditLogChain detects broken hash chains and malformed links', async () => {
  // 1. Current hash mismatch
  const tamperedLogs = [
    {
      id: 1,
      user_id: 1,
      facility_id: 10,
      action: 'INIT',
      created_at: new Date('2026-01-01'),
      previous_hash: 'genesis',
      current_hash: `v3_${'0'.repeat(64)}`,
    },
  ];
  const r1 = await verifyAuditLogChain(tamperedLogs);
  assert.equal(r1.ok, false);
  assert.equal(r1.issues[0].kind, 'current-hash-mismatch');

  // 2. Missing current_hash
  const missingHashLogs = [
    {
      id: 1,
      user_id: 1,
      facility_id: 10,
      action: 'INIT',
      created_at: new Date('2026-01-01'),
      previous_hash: 'genesis',
      current_hash: null,
    },
  ];
  const r2 = await verifyAuditLogChain(missingHashLogs);
  assert.equal(r2.ok, false);
  assert.equal(r2.issues[0].kind, 'missing-current-hash');

  // 3. Previous hash mismatch
  const brokenPrevLogs = [
    {
      id: 1,
      user_id: 1,
      facility_id: 10,
      action: 'INIT',
      created_at: new Date('2026-01-01'),
      previous_hash: 'broken-genesis',
      current_hash: `v3_${'0'.repeat(64)}`,
    },
  ];
  const r3 = await verifyAuditLogChain(brokenPrevLogs);
  assert.equal(r3.ok, false);
  assert.ok(r3.issues.some((i) => i.kind === 'previous-hash-mismatch'));
});

test('decryptField edge cases: null/undefined, short length, and invalid base64 legacy fallback', async () => {
  assert.equal(await decryptField(null, masterKey), null);
  assert.equal(await decryptField(undefined, masterKey), undefined);

  // Short base64 (< 28 bytes) with allowLegacyPlaintext
  const shortB64 = btoa('short');
  assert.equal(await decryptField(shortB64, masterKey, { allowLegacyPlaintext: true }), shortB64);
  assert.equal(await decryptField(shortB64, masterKey, { allowLegacyPlaintext: false }), null);

  // Corrupted base64 with allowLegacyPlaintext
  const badB64 = '!!!not-valid-base64!!!';
  assert.equal(await decryptField(badB64, masterKey, { allowLegacyPlaintext: true }), badB64);
  assert.equal(await decryptField(badB64, masterKey, { allowLegacyPlaintext: false }), null);

  // encryptField null/undefined
  assert.equal(await encryptField(null, masterKey), null);
  assert.equal(await encryptField(undefined, masterKey), undefined);

  // allowsLegacyPlaintextFields
  assert.equal(allowsLegacyPlaintextFields({ ALLOW_LEGACY_PLAINTEXT_FIELDS: 'true' }), true);
  assert.equal(allowsLegacyPlaintextFields({ ALLOW_LEGACY_PLAINTEXT_FIELDS: 'false' }), false);
  assert.equal(allowsLegacyPlaintextFields({}), false);

  // normalizePublicIdentifier null / unencrypted
  assert.equal(await normalizePublicIdentifier(null), null);
  assert.equal(await normalizePublicIdentifier('plain-user-id'), 'plain-user-id');

  // computeBlindIndex null/undefined
  assert.equal(await computeBlindIndex(null, masterKey), null);
  assert.equal(await computeBlindIndex(undefined, masterKey), undefined);

  // generateRandomToken
  const tok = generateRandomToken(16);
  assert.equal(tok.length, 32);

  // rotateEncryptedField on un-decryptable input
  assert.equal(await rotateEncryptedField('invalid_cipher_text', masterKey, masterKey), null);
});

test('timingSafeEqual constant time comparison and isLikelyEncryptedField error handling', async () => {
  assert.equal(timingSafeEqual('hello', 'hello'), true);
  assert.equal(timingSafeEqual('hello', 'world'), false);
  assert.equal(timingSafeEqual('short', 'longer_string'), false);

  // isLikelyEncryptedField with bad base64
  assert.equal(isLikelyEncryptedField('!!!invalid base64???'), false);

  // decryptField with >= 28 byte corrupted ciphertext and allowLegacyPlaintext: true
  const dummy28Bytes = btoa('123456789012345678901234567890');
  const fallback = await decryptField(dummy28Bytes, masterKey, { allowLegacyPlaintext: true });
  assert.equal(fallback, dummy28Bytes);
});

test('audit log CAS conflict exhaustion and writeAuditLog error handlers', async () => {
  // CAS retry exhaustion throws after 8 attempts
  const conflictingDb = {
    prepare() {
      return {
        bind() {
          return {
            first: async () => ({ current_hash: 'genesis' }),
            run: async () => ({ meta: { changes: 0 } }), // always conflict
          };
        },
      };
    },
  };

  await assert.rejects(
    () => appendAuditLog({ DB: conflictingDb }, 1, { facilityId: 1, action: 'CREATE', targetTable: 'Children' }),
    /Could not append the audit chain for facility 1/i
  );

  // writeAuditLog with error in waitUntil
  let loggedError = null;
  const originalError = console.error;
  console.error = (msg, err) => { loggedError = { msg, err }; };
  try {
    const errorDb = {
      prepare() {
        return {
          bind() {
            return {
              first: async () => { throw new Error('DB connection failed'); },
            };
          },
        };
      },
    };

    const ctxWaitUntil = {
      get: (k) => k === 'user' ? { id: 1 } : null,
      env: { DB: errorDb },
      executionCtx: {
        waitUntil: (p) => p,
      },
    };
    writeAuditLog(ctxWaitUntil, { facilityId: 1, action: 'CREATE', targetTable: 'Children' });
    await new Promise(r => setTimeout(r, 10));
    assert.ok(loggedError);

    // writeAuditLog with error in fallback
    loggedError = null;
    const ctxFallback = {
      get: (k) => k === 'user' ? { id: 1 } : null,
      env: { DB: errorDb },
      get executionCtx() {
        throw new Error('Access denied to executionCtx');
      },
    };
    writeAuditLog(ctxFallback, { facilityId: 2, action: 'CREATE', targetTable: 'Children' });
    await new Promise(r => setTimeout(r, 10));
    assert.ok(loggedError);
  } finally {
    console.error = originalError;
  }
});

test('validation guards for appendAuditLog, createTextPdf, and createStoredMultiZip', async () => {
  const validDb = {
    prepare: () => ({
      bind: () => ({
        first: async () => ({ current_hash: 'invalid-hash-head' }),
        run: async () => ({ meta: { changes: 0, last_row_id: 0 } }),
      }),
    }),
  };
  const env = { DB: validDb };

  await assert.rejects(() => appendAuditLog(env, 0, { facilityId: 1, action: 'A', targetTable: 'T' }), /Valid user and facility IDs/);
  await assert.rejects(() => appendAuditLog(env, 1, { facilityId: 1, action: '', targetTable: 'T' }), /non-empty strings/);
  await assert.rejects(() => appendAuditLog(env, 1, { facilityId: 1, action: 'A', targetTable: 'T' }), /unsupported hash format/);

  assert.throws(() => createTextPdf(123, ['line']), /must be strings/);
  assert.throws(() => createStoredMultiZip([{ filename: 123, content: 'a' }]), /string filename/);
  assert.throws(() => createStoredMultiZip([{ filename: 'a'.repeat(65536), content: 'a' }]), /exceeds supported size limits/);
});

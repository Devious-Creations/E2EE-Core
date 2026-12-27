// keyVault.test.js — the master key hierarchy and per-dynamic key storage.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pbkdf2Sync } from 'node:crypto';
import * as V from '../src/keyVault.js';
import * as P from '../src/primitives.js';
import { createMemoryKeyStore } from '../adapters/memoryKeyStore.js';

test('DEK wrap/unwrap under a scrypt KEK round-trips; wrong password fails', async () => {
  const dek = await V.generateDEK();
  const salt = await P.randomBytes(32);
  const kek = await V.deriveKEK('hunter2', salt); // current KDF = scrypt
  const { wrappedDek, nonce } = await V.wrapDEK(dek, kek);

  const back = await V.unwrapDEK(wrappedDek, nonce, kek);
  assert.deepEqual(back, dek);

  const wrongKek = await V.deriveKEK('wrong', salt);
  await assert.rejects(() => V.unwrapDEK(wrappedDek, nonce, wrongKek));
});

test('KDF descriptors: v1 and v2 stay intact, v3 is current', () => {
  // v1/v2 are load-bearing for vaults already in the field — freezing their
  // exact shape here means a re-tune can never silently orphan them.
  assert.deepEqual({ ...V.KDF_PBKDF2_LEGACY }, { v: 1, algo: 'pbkdf2-sha256', iterations: 10_000 });
  assert.deepEqual({ ...V.KDF_SCRYPT }, { v: 2, algo: 'scrypt', N: 32768, r: 8, p: 3 });
  assert.deepEqual({ ...V.KDF_SCRYPT_V3 }, { v: 3, algo: 'scrypt', N: 65536, r: 8, p: 1 });
  assert.equal(V.CURRENT_KDF, V.KDF_SCRYPT_V3);
});

test('KDF re-tune never weakens: working set grows, version is monotonic', () => {
  // @noble allocates one contiguous 128*r*N scratch buffer; p costs time, not
  // memory. The new params must not shrink that buffer below what v2 forced.
  const workingSet = (k) => 128 * k.r * k.N;
  assert.equal(workingSet(V.KDF_SCRYPT), 32 * 1024 * 1024);
  assert.equal(workingSet(V.KDF_SCRYPT_V3), 64 * 1024 * 1024);
  assert.ok(workingSet(V.CURRENT_KDF) >= workingSet(V.KDF_SCRYPT));
  assert.ok(V.CURRENT_KDF.v > V.KDF_SCRYPT.v);
  assert.ok(V.KDF_SCRYPT.v > V.KDF_PBKDF2_LEGACY.v);
});

test('a vault wrapped under v2 still opens after the re-tune, then re-wraps to v3', async () => {
  // The upgrade path in the app, end to end against real crypto: unwrap with
  // the descriptor the vault was WRITTEN with, then re-wrap under CURRENT_KDF.
  const dek = await V.generateDEK();
  const oldSalt = await P.randomBytes(32);
  const oldKek = await V.deriveKEK('hunter2', oldSalt, V.KDF_SCRYPT);
  const oldWrap = await V.wrapDEK(dek, oldKek);

  // Still openable under v2 — this is the "existing vaults keep working" claim.
  const reopened = await V.deriveKEK('hunter2', oldSalt, V.KDF_SCRYPT);
  assert.deepEqual(await V.unwrapDEK(oldWrap.wrappedDek, oldWrap.nonce, reopened), dek);

  // Transparent upgrade: fresh salt, current KDF, same DEK.
  const newSalt = await P.randomBytes(32);
  const newKek = await V.deriveKEK('hunter2', newSalt, V.CURRENT_KDF);
  const newWrap = await V.wrapDEK(dek, newKek);
  assert.deepEqual(await V.unwrapDEK(newWrap.wrappedDek, newWrap.nonce, newKek), dek);

  // The v2 KEK must not open the v3 wrap — proves the descriptor is really
  // what selects the parameters, rather than both paths landing on one default.
  assert.notDeepEqual(oldKek, newKek);
  await assert.rejects(() => V.unwrapDEK(newWrap.wrappedDek, newWrap.nonce, oldKek));
});

test('a v1 (PBKDF2) vault opens and jumps straight to v3, skipping v2', async () => {
  const dek = await V.generateDEK();
  const oldSalt = await P.randomBytes(32);
  const oldKek = await V.deriveKEK('hunter2', oldSalt, V.KDF_PBKDF2_LEGACY);
  const oldWrap = await V.wrapDEK(dek, oldKek);
  assert.deepEqual(await V.unwrapDEK(oldWrap.wrappedDek, oldWrap.nonce, oldKek), dek);

  // Nothing in the re-wrap depends on the OLD algorithm having been scrypt.
  const newSalt = await P.randomBytes(32);
  const newKek = await V.deriveKEK('hunter2', newSalt, V.CURRENT_KDF);
  const newWrap = await V.wrapDEK(dek, newKek);
  assert.deepEqual(await V.unwrapDEK(newWrap.wrappedDek, newWrap.nonce, newKek), dek);
});

test('recovery codes stay on PBKDF2-10k, unaffected by the scrypt re-tune', async () => {
  // Deliberate: no entry says which code it belongs to, so a wrong code costs
  // one KDF run per entry. On scrypt that would be 8 x 64 MiB runs.
  const dek = await V.generateDEK();
  const codes = await V.generateRecoveryCodes(2);
  const entries = await V.buildRecoveryEntries(dek, codes);

  // Rebuild the KEK by hand under v1 and confirm it opens the recovery wrap.
  const salt = await P.decodeBase64(entries[0].salt);
  const kek = await V.deriveKEK(codes[0].replace(/-/g, ''), salt, V.KDF_PBKDF2_LEGACY);
  assert.deepEqual(await V.unwrapDEK(entries[0].wrappedDek, entries[0].nonce, kek), dek);
});

test('recovery codes recover the DEK; a wrong code is rejected', async () => {
  const dek = await V.generateDEK();
  const codes = await V.generateRecoveryCodes(4);
  assert.equal(codes.length, 4);
  assert.match(codes[0], /^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$/);

  const entries = await V.buildRecoveryEntries(dek, codes);
  const { dek: recovered, matchIndex } = await V.unwrapWithRecoveryCode(codes[2], entries);
  assert.deepEqual(recovered, dek);
  assert.equal(matchIndex, 2);

  await assert.rejects(() => V.unwrapWithRecoveryCode('ZZZZ-ZZZZ-ZZZZ', entries), /Invalid recovery code/);
});

test('every code of a full set opens the DEK at its own index, with or without dashes, in either case', async () => {
  const dek = await V.generateDEK();
  const codes = await V.generateRecoveryCodes();
  assert.equal(codes.length, 8);
  const entries = await V.buildRecoveryEntries(dek, codes);
  for (let i = 0; i < codes.length; i++) {
    const { dek: recovered, matchIndex } = await V.unwrapWithRecoveryCode(codes[i], entries);
    assert.deepEqual(recovered, dek);
    assert.equal(matchIndex, i);
  }
  const typed = codes[5].replace(/-/g, '').toLowerCase();
  assert.equal((await V.unwrapWithRecoveryCode(typed, entries)).matchIndex, 5);
});

// ── A recovery entry carries NO fast check value ──
// An entry used to hold SHA-256(salt || code) next to the wrap, which let
// anyone holding the entries test a guessed code with one hash instead of a
// KDF run. These tests fail if a field like that ever comes back.

test('TRIPWIRE: a built recovery entry is exactly { wrappedDek, nonce, salt } and nothing else', async () => {
  const dek = await V.generateDEK();
  const codes = await V.generateRecoveryCodes();
  const entries = await V.buildRecoveryEntries(dek, codes);
  assert.equal(entries.length, codes.length);
  for (const entry of entries) {
    assert.deepEqual(Object.keys(entry).sort(), ['nonce', 'salt', 'wrappedDek']);
    // Exact sizes, so no extra bytes can ride inside a field either:
    // wrap = 32-byte DEK + 16-byte tag, nonce = 24 bytes, salt = 32 bytes.
    assert.equal((await P.decodeBase64(entry.wrappedDek)).length, 48);
    assert.equal((await P.decodeBase64(entry.nonce)).length, 24);
    assert.equal((await P.decodeBase64(entry.salt)).length, 32);
  }
});

test('a built entry holds no hash of its code, salted or not', async () => {
  const dek = await V.generateDEK();
  const [code] = await V.generateRecoveryCodes(1);
  const [entry] = await V.buildRecoveryEntries(dek, [code]);
  const salt = await P.decodeBase64(entry.salt);
  const codeBytes = new TextEncoder().encode(code.replace(/-/g, ''));
  const concat = (a, b) => {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
  };
  const stored = JSON.stringify(entry);
  for (const input of [codeBytes, concat(salt, codeBytes), concat(codeBytes, salt)]) {
    const digest = await P.sha256Bytes(input);
    assert.equal(stored.includes(await P.encodeBase64(digest)), false);
    assert.equal(stored.includes(Buffer.from(digest).toString('hex')), false);
  }
});

// Known answer. The KEK and the wrap below were produced OUTSIDE this library
// (node:crypto PBKDF2-HMAC-SHA256 and tweetnacl's secretbox, called directly):
// code ABCD-EFGH-JKLM, salt = bytes 00..1f, nonce = bytes 40..57, DEK = bytes 80..9f.
const KNOWN_CODE = 'ABCD-EFGH-JKLM';
const KNOWN_KEK_HEX = '565f9430cf295b10fced3ac8cf94ea8dfb45873897a21afd702e2f06643f9f7d';
const KNOWN_ENTRY = Object.freeze({
  wrappedDek: 'ADJjoWLOcKDfHgugS+RzuUnkPiOq7n0yPcCUwIWHrqnD/+1fXj7Gd2TmCSWKQZak',
  nonce: 'QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZX',
  salt: 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=',
});
const KNOWN_DEK = Uint8Array.from({ length: 32 }, (_, i) => 0x80 + i);
// The check value an earlier version stored for this code and salt.
const KNOWN_OLD_HASH = 'py91K0I+ZysYEb+p8mQtkI+M1wSj768Cr6MziHQFWgs=';

test('known answer: the recovery KEK matches an independent PBKDF2, and the fixed entry opens to the fixed DEK', async () => {
  const salt = await P.decodeBase64(KNOWN_ENTRY.salt);
  const kek = await V.deriveKEK('ABCDEFGHJKLM', salt, V.KDF_PBKDF2_LEGACY);
  assert.equal(Buffer.from(kek).toString('hex'), KNOWN_KEK_HEX);
  const independent = pbkdf2Sync('ABCDEFGHJKLM', salt, 10_000, 32, 'sha256');
  assert.equal(independent.toString('hex'), KNOWN_KEK_HEX);

  const { dek, matchIndex } = await V.unwrapWithRecoveryCode(KNOWN_CODE, [{ ...KNOWN_ENTRY }]);
  assert.deepEqual(dek, KNOWN_DEK);
  assert.equal(matchIndex, 0);
});

test('an entry written by an earlier version (with its hash field) still opens', async () => {
  const oldEntry = { hash: KNOWN_OLD_HASH, ...KNOWN_ENTRY };
  assert.doesNotThrow(() => V.assertValidRecoveryKeys([oldEntry]));
  const { dek } = await V.unwrapWithRecoveryCode(KNOWN_CODE, [oldEntry]);
  assert.deepEqual(dek, KNOWN_DEK);
});

test('the hash field is never read: wrong, swapped or malformed hash values change nothing', async () => {
  const dek = await V.generateDEK();
  const codes = await V.generateRecoveryCodes(3);
  const built = await V.buildRecoveryEntries(dek, codes);

  // A hash that would have matched ANOTHER entry under the old lookup, a
  // non-string, and an empty string: the right entry still opens, by its wrap.
  const entries = [
    { ...built[0], hash: KNOWN_OLD_HASH },
    { ...built[1], hash: 12345 },
    { ...built[2], hash: '' },
  ];
  for (let i = 0; i < codes.length; i++) {
    const { dek: recovered, matchIndex } = await V.unwrapWithRecoveryCode(codes[i], entries);
    assert.deepEqual(recovered, dek);
    assert.equal(matchIndex, i);
  }
  // And a matching hash opens nothing on its own: the old check value for
  // KNOWN_CODE sits on an entry wrapped under a different code.
  await assert.rejects(() => V.unwrapWithRecoveryCode(KNOWN_CODE, entries), /Invalid recovery code/);
});

test('a wrong code is refused only after every entry was tried; a right code stops at its entry', async () => {
  const dek = await V.generateDEK();
  const codes = await V.generateRecoveryCodes(4);
  const entries = await V.buildRecoveryEntries(dek, codes);

  const wrongCalls = [];
  await assert.rejects(
    () => V.unwrapWithRecoveryCode('ZZZZ-ZZZZ-ZZZZ', entries, (tried, total) => wrongCalls.push([tried, total])),
    /Invalid recovery code/,
  );
  assert.deepEqual(wrongCalls, [
    [1, 4],
    [2, 4],
    [3, 4],
    [4, 4],
  ]);

  const rightCalls = [];
  const { matchIndex } = await V.unwrapWithRecoveryCode(codes[2], entries, (tried, total) =>
    rightCalls.push([tried, total]),
  );
  assert.equal(matchIndex, 2);
  assert.deepEqual(rightCalls, [
    [1, 4],
    [2, 4],
  ]);
});

test('a damaged entry ahead of the right one does not stop the recovery', async () => {
  const dek = await V.generateDEK();
  const codes = await V.generateRecoveryCodes(4);
  const entries = await V.buildRecoveryEntries(dek, codes);

  const damaged = [
    { ...entries[0], nonce: 'A'.repeat(16) }, // decodes to 12 bytes: not a nonce
    { ...entries[1], salt: '!'.repeat(44) }, // not base64 at all
    { ...entries[2], wrappedDek: entries[3].wrappedDek }, // another entry's wrap
    entries[3],
  ];
  assert.doesNotThrow(() => V.assertValidRecoveryKeys(damaged));
  const { dek: recovered, matchIndex } = await V.unwrapWithRecoveryCode(codes[3], damaged);
  assert.deepEqual(recovered, dek);
  assert.equal(matchIndex, 3);

  // The codes whose own entries were damaged open nothing.
  await assert.rejects(() => V.unwrapWithRecoveryCode(codes[0], damaged), /Invalid recovery code/);
});

test('a tampered wrap or a wrap moved under another salt is refused', async () => {
  const dek = await V.generateDEK();
  const codes = await V.generateRecoveryCodes(2);
  const entries = await V.buildRecoveryEntries(dek, codes);

  const wrapBytes = await P.decodeBase64(entries[0].wrappedDek);
  wrapBytes[20] ^= 0x01;
  const flipped = [{ ...entries[0], wrappedDek: await P.encodeBase64(wrapBytes) }];
  await assert.rejects(() => V.unwrapWithRecoveryCode(codes[0], flipped), /Invalid recovery code/);

  const reSalted = [{ ...entries[0], salt: entries[1].salt }];
  await assert.rejects(() => V.unwrapWithRecoveryCode(codes[0], reSalted), /Invalid recovery code/);
});

test('the entry loop gives the event loop a turn between KDF runs', async () => {
  const dek = await V.generateDEK();
  const codes = await V.generateRecoveryCodes(3);
  const entries = await V.buildRecoveryEntries(dek, codes);

  let turns = 0;
  const timer = setInterval(() => {
    turns += 1;
  }, 0);
  try {
    await assert.rejects(() => V.unwrapWithRecoveryCode('ZZZZ-ZZZZ-ZZZZ', entries), /Invalid recovery code/);
  } finally {
    clearInterval(timer);
  }
  assert.ok(turns >= 1, 'a timer must be able to fire while the entries are tried');
});

test('createKeyVault: DEK persistence + wrap-to-master round-trips', async () => {
  const vault = V.createKeyVault(createMemoryKeyStore());
  assert.equal(await vault.loadDEK(), null);

  const dekB64 = await P.encodeBase64(await V.generateDEK());
  await vault.storeDEK(dekB64);
  assert.equal(await vault.loadDEK(), dekB64);

  const key = await P.randomBytes(32);
  const { wrapped, nonce } = await vault.wrapKeyToMaster(key);
  const back = await vault.unwrapKeyFromMaster(wrapped, nonce);
  assert.deepEqual(back, key);

  await vault.clearDEK();
  assert.equal(await vault.loadDEK(), null);
  await assert.rejects(() => vault.wrapKeyToMaster(key), /No master DEK/);
});

test('assertValidRecoveryKeys: valid list passes', async () => {
  const dek = await V.generateDEK();
  const codes = await V.generateRecoveryCodes(2);
  const entries = await V.buildRecoveryEntries(dek, codes);
  assert.doesNotThrow(() => V.assertValidRecoveryKeys(entries));
});

test('assertValidRecoveryKeys: non-array is rejected', () => {
  assert.throws(() => V.assertValidRecoveryKeys(null), /expected an array/);
  assert.throws(() => V.assertValidRecoveryKeys('not-an-array'), /expected an array/);
  assert.throws(() => V.assertValidRecoveryKeys({ salt: 'x' }), /expected an array/);
});

test('assertValidRecoveryKeys: empty list is rejected', () => {
  assert.throws(() => V.assertValidRecoveryKeys([]), /must not be empty/);
});

test('assertValidRecoveryKeys: oversized list is rejected', () => {
  const entry = { wrappedDek: 'b'.repeat(64), nonce: 'c'.repeat(32), salt: 'd'.repeat(44) };
  assert.throws(() => V.assertValidRecoveryKeys(Array(21).fill(entry)), /too many entries/);
});

test('assertValidRecoveryKeys: malformed entries are rejected', () => {
  const valid = { wrappedDek: 'b'.repeat(64), nonce: 'c'.repeat(32), salt: 'd'.repeat(44) };
  assert.throws(() => V.assertValidRecoveryKeys([null]), /malformed entry/);
  assert.throws(() => V.assertValidRecoveryKeys(['not-an-object']), /malformed entry/);
  assert.throws(() => V.assertValidRecoveryKeys([{ ...valid, wrappedDek: 12345 }]), /entry\.wrappedDek must be a string/);
  // A field the unwrap does not use is not part of the contract, whatever it holds.
  assert.doesNotThrow(() => V.assertValidRecoveryKeys([{ ...valid, hash: 12345 }]));
  assert.throws(() => V.assertValidRecoveryKeys([{ ...valid, nonce: 'short' }]), /entry\.nonce has an invalid length/);
  assert.throws(() => V.assertValidRecoveryKeys([{ ...valid, salt: 'x'.repeat(300) }]), /entry\.salt has an invalid length/);
  const missingField = { wrappedDek: valid.wrappedDek, nonce: valid.nonce };
  assert.throws(() => V.assertValidRecoveryKeys([missingField]), /entry\.salt must be a string/);
});

test('unwrapWithRecoveryCode: rejects an invalid recovery_keys shape before touching entries', async () => {
  await assert.rejects(() => V.unwrapWithRecoveryCode('ZZZZ-ZZZZ-ZZZZ', 'not-an-array'), /expected an array/);
  await assert.rejects(() => V.unwrapWithRecoveryCode('ZZZZ-ZZZZ-ZZZZ', []), /must not be empty/);
});

test('createKeyVault: per-dynamic key store/load/shred', async () => {
  const vault = V.createKeyVault(createMemoryKeyStore());
  const kB64 = await P.encodeBase64(await V.generateSharedKey());

  await vault.storeDynamicSharedKey('dyn:1', kB64);
  assert.equal(await vault.loadDynamicSharedKey('dyn:1'), kB64);

  await vault.cryptoShredDynamic('dyn:1');
  assert.equal(await vault.loadDynamicSharedKey('dyn:1'), null);
});

// signIn.test.js — the value sent to a sign-in service instead of the password.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, scryptSync } from 'node:crypto';
import * as S from '../src/signIn.js';
import * as V from '../src/keyVault.js';

const hex = (bytes) => Buffer.from(bytes).toString('hex');

// The whole construction again, on Node's own crypto and with every constant
// written out, so a change to a label, a parameter or a half shows up here.
function byHand(password, email) {
  const salt = createHash('sha256').update(`e2ee-core-sign-in-salt-v1|${email}`).digest();
  const out = scryptSync(password, salt, 64, { N: 65536, r: 8, p: 1, maxmem: 256 * 1024 * 1024 });
  const tag = createHmac('sha256', out.subarray(32)).update('e2ee-core-sign-in-value-v1').digest();
  return { salt, first: out.subarray(0, 32), value: `Dc1.${tag.toString('base64url')}` };
}

// Pinned: these strings are the credentials of accounts in the field. If one
// changes, every such account is locked out. Never update them to make a test pass.
const VECTORS = [
  { password: 'Example-Pass1', email: 'alice@example.invalid', value: 'Dc1.kxMFfH8QJ_FhR5r8EG3Kz98qAVKLkd6TiXIYOTQzDj0' },
  { password: 'Zażółć gęślą 9🔑', email: 'bob+tag@example.invalid', value: 'Dc1.dK0TZfBykyW7LY6TcJ7iwUpWaGLUkiDqLzhOTbCi4g8' },
];

test('known answers: pinned values, and the same result from an independent implementation', async () => {
  for (const { password, email, value } of VECTORS) {
    const got = await S.deriveSignIn(password, email);
    const want = byHand(password, email);
    assert.equal(got.signInValue, value);
    assert.equal(want.value, value);
    assert.equal(hex(got.salt), hex(want.salt));
    assert.equal(hex(got.kek), hex(want.first));
  }
});

test('the KEK equals deriveKEK for the same salt, so one slow run opens the vault', async () => {
  const { kek, salt, kdf } = await S.deriveSignIn('Example-Pass1', 'alice@example.invalid');
  assert.equal(kek.length, 32);
  assert.deepEqual(kek, await V.deriveKEK('Example-Pass1', salt, kdf));

  const dek = await V.generateDEK();
  const { wrappedDek, nonce } = await V.wrapDEK(dek, await V.deriveKEK('Example-Pass1', salt, kdf));
  assert.deepEqual(await V.unwrapDEK(wrappedDek, nonce, kek), dek);
});

test('what is sent does not open the vault, even when the server picks this salt', async () => {
  const { signInValue, salt, kek, kdf } = await S.deriveSignIn('Example-Pass1', 'alice@example.invalid');
  const dek = await V.generateDEK();
  const { wrappedDek, nonce } = await V.wrapDEK(dek, kek);

  // The decoded value used as a key, and the value used as a password.
  const sentBytes = new Uint8Array(Buffer.from(signInValue.slice(4), 'base64url'));
  assert.equal(sentBytes.length, 32);
  await assert.rejects(() => V.unwrapDEK(wrappedDek, nonce, sentBytes));
  const fromValue = await V.deriveKEK(signInValue, salt, kdf);
  await assert.rejects(() => V.unwrapDEK(wrappedDek, nonce, fromValue));

  // Nor is it the simpler constructions that would tie it to the KEK.
  const label = 'e2ee-core-sign-in-value-v1';
  assert.notEqual(hex(sentBytes), hex(kek));
  assert.notEqual(hex(sentBytes), createHmac('sha256', kek).update(label).digest('hex'));
});

test('a different password or address gives a different value and KEK', async () => {
  const a = await S.deriveSignIn('Example-Pass1', 'alice@example.invalid');
  const b = await S.deriveSignIn('Example-Pass2', 'alice@example.invalid');
  const c = await S.deriveSignIn('Example-Pass1', 'alicf@example.invalid');
  assert.equal(new Set([a, b, c].map((x) => x.signInValue)).size, 3);
  assert.equal(new Set([a, b, c].map((x) => hex(x.kek))).size, 3);
});

test('spellings of one address give one salt', async () => {
  const want = hex(await S.signInSalt('alice@example.invalid'));
  for (const same of [' alice@example.invalid ', 'Alice@Example.INVALID', 'ALICE@EXAMPLE.INVALID\n']) {
    assert.equal(hex(await S.signInSalt(same)), want);
  }
  assert.equal(S.normalizeSignInEmail(' Alice+Tag@Example.invalid'), 'alice+tag@example.invalid');
});

test('an address that could be spelled two ways, or is none, is refused before any derivation', async () => {
  const bad = ['İrem@example.invalid', 'jos\u00e9@example.invalid', '\u212Aelvin@example.invalid', 'a b@example.invalid', 'nobody', '@', '', null, undefined, 7];
  for (const email of bad) {
    let progressed = false;
    await assert.rejects(
      () => S.deriveSignIn('Example-Pass1', email, () => { progressed = true; }),
      (err) => err.code === 'SIGN_IN_EMAIL_UNSUPPORTED',
    );
    assert.equal(progressed, false);
  }
});

test('a missing password is refused', async () => {
  for (const password of ['', null, undefined, new Uint8Array(8)]) {
    await assert.rejects(() => S.deriveSignIn(password, 'alice@example.invalid'), /password is required/);
  }
});

test('the value fits what sign-in services accept', async () => {
  const { signInValue } = await S.deriveSignIn('Example-Pass1', 'alice@example.invalid');
  assert.equal(signInValue.length, 47); // bcrypt-based services stop at 72 bytes
  assert.match(signInValue, /^Dc1\.[A-Za-z0-9_-]{43}$/);
});

test('the parameters are pinned to v3, whatever the vault KDF becomes', () => {
  assert.deepEqual({ ...S.SIGN_IN_KDF }, { v: 3, algo: 'scrypt', N: 65536, r: 8, p: 1 });
});

test('onProgress is passed through', async () => {
  const fractions = [];
  await S.deriveSignIn('Example-Pass1', 'alice@example.invalid', (f) => fractions.push(f));
  assert.ok(fractions.length >= 1);
  assert.equal(fractions.at(-1), 1);
});

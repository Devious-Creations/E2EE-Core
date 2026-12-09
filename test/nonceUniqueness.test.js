// nonceUniqueness.test.js — a nonce is never used twice.
//
// `primitives.encryptSecretbox` draws a fresh random 24-byte nonce per call and is
// the only nonce producer; every sealing function returns the nonce it used. This
// file collects nonces through the PUBLIC functions and asserts they are all
// distinct, per producer and across all producers together.
//
// `encryptSecretbox` returns the nonce as a raw Uint8Array; every other function
// returns base64. Every nonce is normalised to hex before it is compared.
//
// Call counts: 5,000 for encryptSecretbox, 1,000 for every other producer. None
// of them runs a slow key derivation (the vault is built from a stored DEK, not
// from a password), so the whole file takes well under 10 seconds.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import * as primitives from '../src/primitives.js';
import * as sealing from '../src/sealing.js';
import * as keyVault from '../src/keyVault.js';
import { createDynamicKeys } from '../src/dynamicKeys.js';
import { createRatchet } from '../src/ratchet.js';
import { createMemoryKeyStore } from '../adapters/memoryKeyStore.js';

const NONCE_BYTES = 24;

const toHex = (bytes) => Buffer.from(bytes).toString('hex');
const fromB64 = (b64) => Buffer.from(b64, 'base64');

// Every nonce is exactly 24 bytes, and the count of distinct values equals the
// count collected. Returns the list so the caller can build the union.
function assertDistinct(label, nonces, expectedCount) {
  assert.equal(nonces.length, expectedCount, `${label}: collected ${expectedCount} nonces`);
  for (const hex of nonces) {
    assert.equal(hex.length, NONCE_BYTES * 2, `${label}: every nonce is ${NONCE_BYTES} bytes`);
  }
  assert.equal(new Set(nonces).size, nonces.length, `${label}: all nonces distinct`);
  return nonces;
}

async function memberWithDEK() {
  const store = createMemoryKeyStore();
  const vault = keyVault.createKeyVault(store);
  await vault.storeDEK(await primitives.encodeBase64(await keyVault.generateDEK()));
  return vault;
}

const producers = {};

test('self-check: the distinctness assertion fails on a duplicate and on a wrong length', () => {
  assert.throws(() => assertDistinct('dup', ['aa'.repeat(24), 'bb'.repeat(24), 'aa'.repeat(24)], 3));
  assert.throws(() => assertDistinct('short', ['aa'.repeat(23)], 1));
  assert.throws(() => assertDistinct('count', ['aa'.repeat(24)], 2));
  assert.doesNotThrow(() => assertDistinct('ok', ['aa'.repeat(24), 'bb'.repeat(24)], 2));
});

test('primitives.encryptSecretbox: 5,000 calls, same key, same plaintext', async () => {
  const key = await primitives.randomBytes(32);
  const plain = new Uint8Array(16);
  const out = [];
  for (let i = 0; i < 5000; i++) {
    const { nonce } = await primitives.encryptSecretbox(plain, key);
    assert.ok(nonce instanceof Uint8Array, 'nonce is a raw byte array');
    out.push(toHex(nonce));
  }
  producers['encryptSecretbox'] = assertDistinct('encryptSecretbox', out, 5000);
});

test('sealing.encryptDataWithKey, sealBytes, sealBox: 1,000 calls each', async () => {
  const keyB64 = await primitives.encodeBase64(await primitives.randomBytes(32));
  const recipient = await primitives.generateKeypair();
  const recipientPub = await primitives.encodeBase64(recipient.publicKey);
  const dataB64 = await primitives.encodeBase64(new Uint8Array(16));

  const data = [];
  const bytes = [];
  const box = [];
  const ephPubs = [];
  for (let i = 0; i < 1000; i++) {
    data.push(toHex(fromB64((await sealing.encryptDataWithKey({ n: 1 }, keyB64)).nonce)));
    // sealBytes returns nonce || ciphertext: the nonce is the first 24 bytes.
    bytes.push(toHex((await sealing.sealBytes(dataB64, keyB64)).subarray(0, NONCE_BYTES)));
    const sealed = await sealing.sealBox(new Uint8Array(16), recipientPub);
    box.push(toHex(fromB64(sealed.nonce)));
    ephPubs.push(sealed.ephPub);
  }
  producers['encryptDataWithKey'] = assertDistinct('encryptDataWithKey', data, 1000);
  producers['sealBytes'] = assertDistinct('sealBytes', bytes, 1000);
  producers['sealBox'] = assertDistinct('sealBox', box, 1000);
  assert.equal(new Set(ephPubs).size, 1000, 'sealBox: all ephemeral public keys distinct');
});

test('keyVault.wrapDEK, wrapKeyUnder, wrapKeyToMaster: 1,000 calls each', async () => {
  const kek = await primitives.randomBytes(32);
  const kekB64 = await primitives.encodeBase64(kek);
  const vault = await memberWithDEK();
  const keyBytes = await primitives.randomBytes(32);

  const dek = [];
  const under = [];
  const master = [];
  for (let i = 0; i < 1000; i++) {
    dek.push(toHex(fromB64((await keyVault.wrapDEK(keyBytes, kek)).nonce)));
    under.push(toHex(fromB64((await keyVault.wrapKeyUnder(keyBytes, kekB64)).nonce)));
    master.push(toHex(fromB64((await vault.wrapKeyToMaster(keyBytes)).nonce)));
  }
  producers['wrapDEK'] = assertDistinct('wrapDEK', dek, 1000);
  producers['wrapKeyUnder'] = assertDistinct('wrapKeyUnder', under, 1000);
  producers['wrapKeyToMaster'] = assertDistinct('wrapKeyToMaster', master, 1000);
});

test('dynamicKeys.provisionDynamic and acceptDynamicGrant: 1,000 calls each', async () => {
  const creator = createDynamicKeys(await memberWithDEK());
  const accepter = createDynamicKeys(await memberWithDEK());
  const pairKeyB64 = await primitives.encodeBase64(await primitives.randomBytes(32));

  const own = [];
  const delivery = [];
  const accepted = [];
  let firstDelivery;
  for (let i = 0; i < 1000; i++) {
    const r = await creator.provisionDynamic('dyn-nonce', pairKeyB64);
    firstDelivery ??= r.delivery;
    own.push(toHex(fromB64(r.ownGrant.nonce)));
    delivery.push(toHex(fromB64(r.delivery.nonce)));
    const a = await accepter.acceptDynamicGrant('dyn-nonce', firstDelivery, pairKeyB64);
    accepted.push(toHex(fromB64(a.ownGrant.nonce)));
  }
  producers['provisionDynamic.ownGrant'] = assertDistinct('provisionDynamic.ownGrant', own, 1000);
  producers['provisionDynamic.delivery'] = assertDistinct(
    'provisionDynamic.delivery',
    delivery,
    1000,
  );
  producers['acceptDynamicGrant.ownGrant'] = assertDistinct(
    'acceptDynamicGrant.ownGrant',
    accepted,
    1000,
  );
});

test('ratchetEncrypt: 1,000 messages on one chain', async () => {
  const sharedKey = await primitives.encodeBase64(await primitives.randomBytes(32));
  const [idA, idB] = [await primitives.generateUUID(), await primitives.generateUUID()].sort();
  const session = { sharedKey, channelName: `relay:${idA}:${idB}`, selfId: idA };
  const alice = createRatchet(createMemoryKeyStore());

  const out = [];
  for (let i = 0; i < 1000; i++) {
    out.push(toHex(fromB64((await alice.ratchetEncrypt({ n: 1 }, session)).nonce)));
  }
  producers['ratchetEncrypt'] = assertDistinct('ratchetEncrypt', out, 1000);
});

test('the union over ALL producers is distinct too', () => {
  const names = Object.keys(producers);
  assert.equal(names.length, 11, `all producers ran: ${names.join(', ')}`);
  const all = names.flatMap((name) => producers[name]);
  assert.equal(all.length, 5000 + 10 * 1000);
  assert.equal(new Set(all).size, all.length, 'no nonce repeats across any two producers');
});

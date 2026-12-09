// pairing.clearPairing.test.js — clearPairing attempts every delete it can,
// deletes the stored list only when every key it lists is gone, and rejects
// with the first error when anything is left behind.
//
// The key store cannot enumerate slots: `relay_pairings` is the only index to
// the `pairing_key_<id>` slots, so a failed wipe must keep it for the retry.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createPairing } from '../src/pairing.js';
import { createMemoryTransportPair } from '../adapters/memoryTransport.js';
import { createMemoryKeyStore } from '../adapters/memoryKeyStore.js';
import * as primitives from '../src/primitives.js';

/**
 * A key store over the memory store whose calls throw for chosen keys while
 * `faults.on` is true. `faults.<op>` maps key -> error. Every removeItem key
 * is recorded in `removed`. `base` is for reading slots back without going
 * through the pairing API.
 */
function makeStore() {
  const base = createMemoryKeyStore();
  const faults = { on: false, getItem: new Map(), setItem: new Map(), removeItem: new Map() };
  const removed = [];
  const check = (op, key) => {
    if (faults.on && faults[op].has(key)) throw faults[op].get(key);
  };
  const keyStore = {
    async getItem(key) {
      check('getItem', key);
      return base.getItem(key);
    },
    async setItem(key, value) {
      check('setItem', key);
      return base.setItem(key, value);
    },
    async removeItem(key) {
      removed.push(key);
      check('removeItem', key);
      return base.removeItem(key);
    },
  };
  return { base, keyStore, faults, removed };
}

function makeController(keyStore) {
  return createPairing({ keyStore, transport: createMemoryTransportPair()[0] });
}

async function randomKeyB64() {
  return Buffer.from(await primitives.randomBytes(32)).toString('base64');
}

/** Store `n` pairings; returns their ids in storage order. */
async function storePairings(controller, n) {
  const ids = [];
  for (let i = 0; i < n; i++) {
    ids.push(
      await controller.storePairing(await primitives.generateUUID(), await randomKeyB64(), `relay:chan:${i}`),
    );
  }
  return ids;
}

async function isGone(base, key) {
  return (await base.getItem(key)) === null;
}

async function seedLegacySharedAndChannel(base) {
  // NOT relay_partner_id: seeding it would trigger the legacy migration on the
  // next read, so the two other legacy slots are the ones that can still be
  // present at the moment of the wipe.
  await base.setItem('relay_shared_key', await randomKeyB64());
  await base.setItem('relay_channel_name', 'relay:legacy:chan');
}

test('clearPairing: a failing pairing-key delete does not stop the rest, and the stored list stays', async () => {
  const { base, keyStore, faults } = makeStore();
  const controller = makeController(keyStore);
  const ids = await storePairings(controller, 3);
  const boom = new Error('simulated key store failure');
  faults.removeItem.set(`pairing_key_${ids[1]}`, boom);
  faults.on = true;

  await assert.rejects(
    () => controller.clearPairing(),
    (err) => err === boom,
  );

  assert.ok(await isGone(base, `pairing_key_${ids[0]}`), 'first key deleted');
  assert.ok(await isGone(base, `pairing_key_${ids[2]}`), 'third key deleted');
  assert.ok(await isGone(base, 'relay_active_partner'), 'active partner deleted');
  assert.notEqual(await base.getItem(`pairing_key_${ids[1]}`), null, 'second key still there');
  const list = JSON.parse(await base.getItem('relay_pairings'));
  assert.deepEqual(
    list.map((p) => p.id),
    ids,
    'the list is kept and still lists all three',
  );
});

test('clearPairing: a retry after the fault is gone deletes everything', async () => {
  const { base, keyStore, faults } = makeStore();
  const controller = makeController(keyStore);
  const ids = await storePairings(controller, 3);
  faults.removeItem.set(`pairing_key_${ids[1]}`, new Error('simulated key store failure'));
  faults.on = true;
  await assert.rejects(() => controller.clearPairing());

  faults.on = false;
  await controller.clearPairing();

  for (const id of ids) assert.ok(await isGone(base, `pairing_key_${id}`), `key ${id} gone`);
  assert.ok(await isGone(base, 'relay_pairings'), 'list gone');
  assert.ok(await isGone(base, 'relay_active_partner'), 'active partner gone');
});

test('clearPairing: a failing active-partner delete still clears keys, list and legacy slots', async () => {
  const { base, keyStore, faults, removed } = makeStore();
  const controller = makeController(keyStore);
  const ids = await storePairings(controller, 3);
  await seedLegacySharedAndChannel(base);
  const boom = new Error('simulated active partner failure');
  faults.removeItem.set('relay_active_partner', boom);
  faults.on = true;
  removed.length = 0;

  await assert.rejects(
    () => controller.clearPairing(),
    (err) => err === boom,
  );

  for (const id of ids) assert.ok(await isGone(base, `pairing_key_${id}`), `key ${id} gone`);
  assert.ok(await isGone(base, 'relay_pairings'), 'every key was deleted, so the list goes');
  assert.ok(await isGone(base, 'relay_shared_key'), 'legacy shared key gone');
  assert.ok(await isGone(base, 'relay_channel_name'), 'legacy channel name gone');
  assert.ok(removed.includes('relay_partner_id'), 'the legacy partner id delete was attempted');
});

test('clearPairing: with two faults it rejects with the first error and still deletes the other keys', async () => {
  const { base, keyStore, faults } = makeStore();
  const controller = makeController(keyStore);
  const ids = await storePairings(controller, 3);
  const first = new Error('first: key delete');
  const second = new Error('second: active partner delete');
  faults.removeItem.set(`pairing_key_${ids[0]}`, first);
  faults.removeItem.set('relay_active_partner', second);
  faults.on = true;

  await assert.rejects(
    () => controller.clearPairing(),
    (err) => err === first,
  );

  assert.ok(await isGone(base, `pairing_key_${ids[1]}`), 'second key deleted');
  assert.ok(await isGone(base, `pairing_key_${ids[2]}`), 'third key deleted');
});

test('clearPairing: an unreadable stored list rejects, deletes no key slot and no list, but clears the rest', async () => {
  const { base, keyStore, faults, removed } = makeStore();
  const controller = makeController(keyStore);
  const ids = await storePairings(controller, 2);
  await seedLegacySharedAndChannel(base);
  const boom = new Error('simulated read failure');
  faults.getItem.set('relay_pairings', boom);
  faults.on = true;
  removed.length = 0;

  await assert.rejects(
    () => controller.clearPairing(),
    (err) => err === boom,
  );

  assert.ok(!removed.includes('relay_pairings'), 'the list delete was never attempted');
  assert.ok(!removed.some((k) => k.startsWith('pairing_key_')), 'no pairing key delete was attempted');
  assert.ok(removed.includes('relay_active_partner'), 'the recorder is live: the active partner delete was seen');
  assert.ok(await isGone(base, 'relay_active_partner'), 'active partner removed');
  assert.ok(await isGone(base, 'relay_shared_key'), 'legacy shared key gone');
  assert.ok(await isGone(base, 'relay_channel_name'), 'legacy channel name gone');
  for (const id of ids) assert.notEqual(await base.getItem(`pairing_key_${id}`), null, `key ${id} kept`);
  assert.notEqual(await base.getItem('relay_pairings'), null, 'the list is kept');
});

test('clearPairing: a failing delete of the stored list rejects, keeps the list and still clears the rest', async () => {
  const { base, keyStore, faults } = makeStore();
  const controller = makeController(keyStore);
  const ids = await storePairings(controller, 2);
  await seedLegacySharedAndChannel(base);
  const boom = new Error('simulated list delete failure');
  faults.removeItem.set('relay_pairings', boom);
  faults.on = true;

  await assert.rejects(
    () => controller.clearPairing(),
    (err) => err === boom,
  );

  for (const id of ids) assert.ok(await isGone(base, `pairing_key_${id}`), `key ${id} gone`);
  assert.notEqual(await base.getItem('relay_pairings'), null, 'the list could not be deleted and is still there');
  assert.ok(await isGone(base, 'relay_active_partner'), 'active partner gone');
  assert.ok(await isGone(base, 'relay_shared_key'), 'legacy shared key gone');
  assert.ok(await isGone(base, 'relay_channel_name'), 'legacy channel name gone');
});

test('clearPairing: a failing legacy-slot delete rejects after everything else is gone', async () => {
  const { base, keyStore, faults } = makeStore();
  const controller = makeController(keyStore);
  const ids = await storePairings(controller, 2);
  await seedLegacySharedAndChannel(base);
  const boom = new Error('simulated legacy delete failure');
  faults.removeItem.set('relay_shared_key', boom);
  faults.on = true;

  await assert.rejects(
    () => controller.clearPairing(),
    (err) => err === boom,
  );

  for (const id of ids) assert.ok(await isGone(base, `pairing_key_${id}`), `key ${id} gone`);
  assert.ok(await isGone(base, 'relay_pairings'), 'list gone');
  assert.ok(await isGone(base, 'relay_active_partner'), 'active partner gone');
  assert.ok(await isGone(base, 'relay_channel_name'), 'the legacy slot after the failing one is gone');
  assert.notEqual(await base.getItem('relay_shared_key'), null, 'the slot that could not be deleted is still there');
});

test('clearPairing pin: happy path with three pairings resolves and leaves nothing', async () => {
  const { base, keyStore } = makeStore();
  const controller = makeController(keyStore);
  const ids = await storePairings(controller, 3);

  await controller.clearPairing();

  for (const id of ids) assert.ok(await isGone(base, `pairing_key_${id}`), `key ${id} gone`);
  assert.ok(await isGone(base, 'relay_pairings'));
  assert.ok(await isGone(base, 'relay_active_partner'));
});

test('clearPairing pin: a stored list that is not valid JSON or not an array is deleted', async () => {
  for (const junk of ['not json', '{"a":1}']) {
    const { base, keyStore } = makeStore();
    await base.setItem('relay_pairings', junk);
    const controller = makeController(keyStore);

    await controller.clearPairing();

    assert.ok(await isGone(base, 'relay_pairings'), `${junk} slot deleted`);
  }
});

test('getStoredPairings pin: an unreadable stored list still rejects', async () => {
  const { keyStore, faults } = makeStore();
  const controller = makeController(keyStore);
  await storePairings(controller, 1);
  const boom = new Error('simulated read failure');
  faults.getItem.set('relay_pairings', boom);
  faults.on = true;

  await assert.rejects(
    () => controller.getStoredPairings(),
    (err) => err === boom,
  );
});

test('clearPairing: a half-way legacy migration still clears the legacy slots, and a retry finishes', async () => {
  const { base, keyStore, faults } = makeStore();
  await base.setItem('relay_partner_id', 'legacy-partner');
  await base.setItem('relay_shared_key', await randomKeyB64());
  await base.setItem('relay_channel_name', 'relay:legacy:chan');
  const boom = new Error('simulated active partner write failure');
  faults.setItem.set('relay_active_partner', boom);
  faults.on = true;
  const controller = makeController(keyStore);

  await assert.rejects(
    () => controller.clearPairing(),
    (err) => err === boom,
  );

  assert.ok(await isGone(base, 'relay_partner_id'), 'legacy partner id gone');
  assert.ok(await isGone(base, 'relay_shared_key'), 'legacy shared key gone');
  assert.ok(await isGone(base, 'relay_channel_name'), 'legacy channel name gone');
  const list = JSON.parse(await base.getItem('relay_pairings'));
  assert.equal(list.length, 1, 'the migrated entry is still listed');
  const migratedId = list[0].id;
  assert.notEqual(await base.getItem(`pairing_key_${migratedId}`), null, 'migrated key still there');

  faults.on = false;
  await controller.clearPairing();

  assert.ok(await isGone(base, `pairing_key_${migratedId}`), 'migrated key gone after retry');
  assert.ok(await isGone(base, 'relay_pairings'), 'list gone after retry');
});

test('clearPairing: a store that throws undefined still makes it reject', async () => {
  const { keyStore, faults } = makeStore();
  const controller = makeController(keyStore);
  const ids = await storePairings(controller, 1);
  faults.removeItem.set(`pairing_key_${ids[0]}`, undefined);
  faults.on = true;

  let rejected = false;
  try {
    await controller.clearPairing();
  } catch (err) {
    rejected = true;
    assert.equal(err, undefined);
  }
  assert.ok(rejected, 'clearPairing must reject even when the thrown value is undefined');
});

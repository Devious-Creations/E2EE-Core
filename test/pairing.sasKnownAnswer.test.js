// pairing.sasKnownAnswer.test.js — the 6-digit pairing number has a pinned formula.
//
// The number both people compare is derived inside the handshake from the whole
// transcript. Handshake keys are random, so the formula is pinned in two linked
// steps:
//   1. a reference written here with node:crypto (every literal typed out, nothing
//      imported from src/pairing.js) must give a fixed, independently known answer;
//   2. on real handshakes, both ends of the library must equal that same reference,
//      fed with the public keys as they crossed the transport.
// If the formula in the library changes (a different separator, order, hash,
// truncation or padding), step 2 fails; if this reference drifts, step 1 fails.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';

import { createPairing } from '../src/pairing.js';
import { createMemoryTransportPair } from '../adapters/memoryTransport.js';
import { createMemoryKeyStore } from '../adapters/memoryKeyStore.js';

// Reference: SHA-256 of the transcript, first four bytes as a big-endian unsigned
// 32-bit integer, modulo 1,000,000, left-padded to six digits.
function referenceSas(code, initiatorId, joinerId, initiatorPub, joinerPub) {
  const transcript = `e2ee-core-pair-v2|sas|${code}|${initiatorId}|${joinerId}|${initiatorPub}|${joinerPub}`;
  const digest = createHash('sha256').update(transcript, 'utf8').digest();
  return String(digest.readUInt32BE(0) % 1_000_000).padStart(6, '0');
}

test('reference formula: fixed vector gives the known number', () => {
  // Independent known-answer vector (computed with a separate SHA-256
  // implementation). The digest of this transcript starts b771465d.
  const initiatorPub = Buffer.alloc(32, 0x01).toString('base64');
  const joinerPub = Buffer.alloc(32, 0x02).toString('base64');
  assert.equal(initiatorPub, 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=');
  assert.equal(joinerPub, 'AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=');

  const transcript = `e2ee-core-pair-v2|sas|WOLF-7392|11111111-1111-4111-8111-111111111111|22222222-2222-4222-8222-222222222222|${initiatorPub}|${joinerPub}`;
  const digest = createHash('sha256').update(transcript, 'utf8').digest();
  assert.equal(digest.subarray(0, 4).toString('hex'), 'b771465d');

  assert.equal(
    referenceSas(
      'WOLF-7392',
      '11111111-1111-4111-8111-111111111111',
      '22222222-2222-4222-8222-222222222222',
      initiatorPub,
      joinerPub,
    ),
    '654109',
  );
});

// One full handshake. The public keys are captured as they are SENT, by event
// name: `pair_reveal` carries the INITIATOR's key, `pair_response` the JOINER's.
async function handshakeWithKeys(code, initiatorId, joinerId) {
  const [tA, tB] = createMemoryTransportPair();
  const seen = { initiatorPub: null, joinerPub: null };
  const wrap = (transport) => {
    const send = transport.send.bind(transport);
    transport.send = (event, payload) => {
      if (event === 'pair_reveal') seen.initiatorPub ??= payload.publicKey;
      if (event === 'pair_response') seen.joinerPub ??= payload.publicKey;
      return send(event, payload);
    };
    return transport;
  };
  const A = createPairing({ keyStore: createMemoryKeyStore(), transport: wrap(tA) });
  const B = createPairing({ keyStore: createMemoryKeyStore(), transport: wrap(tB) });

  const joinP = B.joinPairing(code, joinerId, () => {});
  await new Promise((r) => setTimeout(r, 0)); // let the joiner register its handlers first
  const initP = A.initiatePairing(code, initiatorId, () => {});
  const [rB, rA] = await Promise.all([joinP, initP]);
  return { rA, rB, ...seen };
}

test('library number equals the reference on real handshakes, both ends', async () => {
  const runs = [];
  // 20 handshakes with different codes and ids.
  for (let i = 0; i < 20; i++) {
    runs.push({
      code: `WORD${i}-${String(1000 + i * 37).padStart(4, '0')}`,
      initiatorId: randomUUID(),
      joinerId: randomUUID(),
    });
  }
  // Nothing is normalised: an uppercase-hex id and a lowercase code go in as typed.
  runs.push({
    code: 'amber-fox-0042',
    initiatorId: '1A2B3C4D-5E6F-4A1B-8C2D-3E4F5A6B7C8D',
    joinerId: 'FEDCBA98-7654-4321-8FED-CBA987654321',
  });

  let keySwapDiffers = false;
  let idSwapDiffers = false;
  let sawLeadingZero = false;
  const check = async ({ code, initiatorId, joinerId }) => {
    const { rA, rB, initiatorPub, joinerPub } = await handshakeWithKeys(code, initiatorId, joinerId);
    assert.ok(initiatorPub && joinerPub, `public keys captured for ${code}`);
    assert.notEqual(initiatorPub, joinerPub);

    const expected = referenceSas(code, initiatorId, joinerId, initiatorPub, joinerPub);
    assert.equal(rA.sas, expected, `initiator number for ${code}`);
    assert.equal(rB.sas, expected, `joiner number for ${code}`);

    if (referenceSas(code, initiatorId, joinerId, joinerPub, initiatorPub) !== expected) keySwapDiffers = true;
    if (referenceSas(code, joinerId, initiatorId, initiatorPub, joinerPub) !== expected) idSwapDiffers = true;
    if (expected.startsWith('0')) sawLeadingZero = true;
  };
  for (const run of runs) await check(run);

  // About one number in ten starts with 0. Keep pairing until one turns up, so the
  // left-padding to six digits is checked on every run of this test, not by luck.
  for (let i = 0; !sawLeadingZero && i < 300; i++) {
    await check({ code: `PAD${i}-0000`, initiatorId: randomUUID(), joinerId: randomUUID() });
  }
  assert.ok(sawLeadingZero, 'a number with a leading zero was compared');

  // The reference is order-sensitive (asserted once across all runs, not per run).
  assert.ok(keySwapDiffers, 'swapping the two public keys must change the number at least once');
  assert.ok(idSwapDiffers, 'swapping the two ids must change the number at least once');
});

// pairing.interception.test.js — an attacker who sits between two people while
// they pair cannot stay hidden.
//
// The attacker here is as strong as the transport allows: it sees every message,
// answers the initiator as if it were the joiner, and opens a second handshake
// with the real joiner as if it were the initiator, under the same code and the
// two real user ids. Both handshakes complete and the attacker holds both keys,
// so nothing in the wire protocol stops it. What stops it is the step the two
// people do themselves:
//   - on the typed-code path, the 6-digit numbers on the two screens differ;
//   - on the scanned-code path, the joiner refuses before it answers at all.
// The attacker is built from two ordinary pairing controllers, so it follows the
// protocol exactly and uses fresh keys of its own, like a real one would.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';

import { createPairing, QR_COMMITMENT_MISMATCH_CODE } from '../src/pairing.js';
import { createMemoryTransportPair } from '../adapters/memoryTransport.js';
import { createMemoryKeyStore } from '../adapters/memoryKeyStore.js';

const controller = (transport) => createPairing({ keyStore: createMemoryKeyStore(), transport });
const nextMacrotask = () => new Promise((r) => setTimeout(r, 0));

// One intercepted pairing on the typed-code path. Returns what each of the four
// handshake ends resolved with.
async function interceptedPairing(code, initiatorId, joinerId) {
  const [tInitiator, tAttackerAsJoiner] = createMemoryTransportPair();
  const [tAttackerAsInitiator, tJoiner] = createMemoryTransportPair();

  const initiator = controller(tInitiator);
  const attackerAsJoiner = controller(tAttackerAsJoiner);
  const attackerAsInitiator = controller(tAttackerAsInitiator);
  const joiner = controller(tJoiner);

  // Joining ends first, so their handlers are registered when the commits arrive.
  const attackerJoinP = attackerAsJoiner.joinPairing(code, joinerId, () => {});
  const joinerP = joiner.joinPairing(code, joinerId, () => {});
  await nextMacrotask();
  const initiatorP = initiator.initiatePairing(code, initiatorId, () => {});
  const attackerInitP = attackerAsInitiator.initiatePairing(code, initiatorId, () => {});

  const [rInitiator, rJoiner, rAttackerAsJoiner, rAttackerAsInitiator] = await Promise.all([
    initiatorP,
    joinerP,
    attackerJoinP,
    attackerInitP,
  ]);
  return { rInitiator, rJoiner, rAttackerAsJoiner, rAttackerAsInitiator };
}

test('typed code: an attacker in the middle makes the two numbers differ', async () => {
  const RUNS = 5;
  let sameNumber = 0;

  for (let i = 0; i < RUNS; i++) {
    const initiatorId = randomUUID();
    const joinerId = randomUUID();
    const { rInitiator, rJoiner, rAttackerAsJoiner, rAttackerAsInitiator } = await interceptedPairing(
      `INTERCEPT${i}-0000`,
      initiatorId,
      joinerId,
    );

    // The interception is real: each person believes they paired with the other,
    // on the same channel, and nothing in the handshake told them otherwise.
    assert.equal(rInitiator.partnerId, joinerId);
    assert.equal(rJoiner.partnerId, initiatorId);
    assert.equal(rInitiator.channelName, rJoiner.channelName);

    // The attacker shares a key with each of them, and the two keys are different:
    // the two people do NOT share a key with each other.
    assert.equal(rInitiator.sharedKey, rAttackerAsJoiner.sharedKey);
    assert.equal(rJoiner.sharedKey, rAttackerAsInitiator.sharedKey);
    assert.notEqual(rInitiator.sharedKey, rJoiner.sharedKey);

    // Within each of the attacker's two handshakes the numbers agree (they are
    // honest handshakes). Across them is what the two people actually compare.
    assert.equal(rInitiator.sas, rAttackerAsJoiner.sas);
    assert.equal(rJoiner.sas, rAttackerAsInitiator.sas);
    assert.match(rInitiator.sas, /^[0-9]{6}$/);
    assert.match(rJoiner.sas, /^[0-9]{6}$/);
    if (rInitiator.sas === rJoiner.sas) sameNumber += 1;
  }

  // The attacker cannot choose its keys after seeing the other side's (the
  // commitment), so each try has a one-in-a-million chance of the numbers
  // matching by luck. One lucky match in five tries is tolerated so this test
  // does not fail once in two hundred thousand runs; a number that did not
  // depend on the keys would match five times out of five.
  assert.ok(sameNumber <= 1, `the two numbers matched in ${sameNumber} of ${RUNS} intercepted pairings`);
});

test('scanned code: the joiner refuses an attacker in the middle before answering', async () => {
  const code = 'INTERCEPT-QR-0000';
  const initiatorId = randomUUID();
  const joinerId = randomUUID();

  const [tInitiator, tAttackerAsJoiner] = createMemoryTransportPair();
  const [tAttackerAsInitiator, tJoiner] = createMemoryTransportPair();

  // What the joiner sends, as seen by the attacker's initiating end.
  const joinerSent = [];
  const sendFromJoiner = tJoiner.send.bind(tJoiner);
  tJoiner.send = (event, payload) => {
    joinerSent.push(event);
    return sendFromJoiner(event, payload);
  };

  const initiator = controller(tInitiator);
  const attackerAsJoiner = controller(tAttackerAsJoiner);
  const attackerAsInitiator = controller(tAttackerAsInitiator);
  const joiner = controller(tJoiner);

  // The real initiator shows its commitment on screen; the joiner scans it. That
  // channel (camera to screen) is the one the attacker cannot reach.
  let scannedCommit = null;
  const attackerJoinP = attackerAsJoiner.joinPairing(code, joinerId, () => {});
  await nextMacrotask();
  const initiatorP = initiator.initiatePairing(code, initiatorId, () => {}, {
    onCommit: (commit) => {
      scannedCommit = commit;
    },
  });
  // The commitment is handed over after the initiator's key is made (async).
  for (let i = 0; scannedCommit === null && i < 50; i++) await nextMacrotask();
  assert.match(scannedCommit, /^[A-Za-z0-9+/]{43}=$/);

  const joinerP = joiner.joinPairing(code, joinerId, () => {}, { expectedCommit: scannedCommit });
  await nextMacrotask();
  const attackerInitP = attackerAsInitiator.initiatePairing(code, initiatorId, () => {});
  // The attacker's handshake with the joiner never completes; silence its rejection.
  attackerInitP.catch(() => {});

  await assert.rejects(joinerP, (err) => err.code === QR_COMMITMENT_MISMATCH_CODE);
  assert.deepEqual(joinerSent, [], 'the joiner sent nothing to the attacker, not even its public key');

  // The initiator's side still completes with the attacker (the initiator has no
  // scan to check); the pairing as a whole fails because the joiner refused.
  const [rInitiator, rAttackerAsJoiner] = await Promise.all([initiatorP, attackerJoinP]);
  assert.equal(rInitiator.sharedKey, rAttackerAsJoiner.sharedKey);

  attackerAsInitiator.cancelActiveHandshake();
});

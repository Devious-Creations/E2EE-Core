// keyVault.js — the master key hierarchy and per-relationship key wrapping.
//
// Faithful extraction of the app's `keyManager.js`. Only the platform seam
// changed: the app persisted secrets via expo-secure-store; here the storage-
// bound helpers live on a factory `createKeyVault(keyStore)` that takes an
// injected KeyStore. All the pure crypto (KDF, wrap/unwrap, recovery codes) is
// exported at module scope so it can be reviewed and tested with no platform
// dependency at all.
//
// Key hierarchy:
//   password ──scrypt(N=2^16,r=8,p=1)──▶ KEK ──wraps──▶ DEK (random 32B)
//   DEK ──wraps──▶ K_shared_i (random 32B, one per relationship/"dynamic")
//   recovery code ──pbkdf2(10k)──▶ recovery-KEK ──wraps──▶ DEK (alt unwrap path)
// The DEK encrypts the user's cloud backup; each K_shared encrypts one shared
// relationship plane. K_pair (the relay ratchet root) is produced by ./pairing.

import * as primitives from './primitives.js';

// ── KDF parameters (versioned — stored alongside the wrapped DEK) ──
// v1 (legacy): PBKDF2-SHA256 @ 10k — kept only to unwrap pre-existing vaults
//   (re-wrapped with the current KDF on sign-in) and for recovery codes.
// v2 (superseded): scrypt N=2^15 r=8 p=3 (an OWASP-listed set) — memory-hard
//   (~32 MiB), so GPU farms can't parallelize it cheaply. Pure JS via @noble.
//   Still accepted for unwrapping; no new vault is written with it.
// v3 (current): scrypt N=2^16 r=8 p=1 — memory-hard (~64 MiB). scrypt's cost to
//   an attacker is the memory-hard work set by N and r; p only REPEATS that
//   work in extra lanes and buys no extra memory. So trading p=3 for a doubled
//   N doubles the working set an ASIC must provision per guess while cutting
//   the block-mix count to 2/3 (2*N*p: 131072 here vs 196608 at v2) — harder to
//   attack, and no slower for the user.
//   Wall-clock is NOT 2/3 though: measured, each block-mix costs ~31% more at a
//   64 MiB working set than at 32 MiB, so v3 lands ~13% faster than v2 rather
//   than ~33%. Do not quote the block-mix ratio as a speedup.
// Recovery codes stay on the cheap KDF (v1): a code is ~60 bits of entropy
// (12 chars x 5 bits/char), and redeeming one takes a KDF run for every entry
// tried, so a memory-hard KDF would cost the user one full run PER ENTRY on a
// wrong code.
// That is only sound while the KDF is the ONLY thing a guess can be tested
// against. A recovery entry therefore holds the wrap and its salt and nothing
// else derived from the code: every guess costs a full derivation plus an
// authenticated open. Never store a faster check value (a hash of the code, a
// lookup tag) next to an entry — it would let an attacker who holds the
// entries skip the KDF entirely.
export const KDF_PBKDF2_LEGACY = Object.freeze({ v: 1, algo: 'pbkdf2-sha256', iterations: 10_000 });
export const KDF_SCRYPT = Object.freeze({ v: 2, algo: 'scrypt', N: 32768, r: 8, p: 3 });
export const KDF_SCRYPT_V3 = Object.freeze({ v: 3, algo: 'scrypt', N: 65536, r: 8, p: 1 });
export const CURRENT_KDF = KDF_SCRYPT_V3;

const DEK_LENGTH = 32;
const SALT_LENGTH = 32;
const RECOVERY_CODE_LENGTH = 12; // 3 groups of 4 chars
const RECOVERY_CODE_COUNT = 8;
const ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'; // no 0/1/I/O to avoid confusion
const STORE_KEY_DEK = 'cloud_dek';
const STORE_KEY_DYN_SHARED_PREFIX = 'dyn_shared_';

// ── DEK generation ──

/** Generate a random 32-byte Data Encryption Key. @returns {Promise<Uint8Array>} */
export async function generateDEK() {
  return primitives.randomBytes(DEK_LENGTH);
}

/** Generate a fresh per-dynamic shared key (K_shared) — 32 random bytes. @returns {Promise<Uint8Array>} */
export async function generateSharedKey() {
  return primitives.randomBytes(DEK_LENGTH);
}

// ── KEK derivation ──

/**
 * Derive a Key Encryption Key from a password and salt. Defaults to the current
 * KDF (scrypt); pass a vault's stored `kdf` to unwrap under an older version.
 * @param {string} password
 * @param {Uint8Array} salt - 32-byte salt
 * @param {{ v:number, algo:string, N?:number, r?:number, p?:number, iterations?:number }} [kdf=CURRENT_KDF]
 * @param {(fraction: number) => void} [onProgress] - optional, forwarded to the
 *   scrypt branch so callers can show progress during KEK derivation.
 * @returns {Promise<Uint8Array>} 32-byte KEK
 */
export async function deriveKEK(password, salt, kdf = CURRENT_KDF, onProgress) {
  if (kdf.algo === 'scrypt') {
    return primitives.scrypt(password, salt, { N: kdf.N, r: kdf.r, p: kdf.p, dkLen: DEK_LENGTH }, onProgress);
  }
  if (kdf.algo === 'pbkdf2-sha256') {
    return primitives.pbkdf2(password, salt, kdf.iterations, DEK_LENGTH);
  }
  throw new Error(`Unknown KDF algorithm: ${kdf.algo}`);
}

// ── DEK wrapping / unwrapping (XSalsa20-Poly1305) ──

/**
 * Wrap (encrypt) the DEK with a KEK.
 * @returns {Promise<{ wrappedDek: string, nonce: string }>} base64 strings
 */
export async function wrapDEK(dek, kek) {
  const { nonce, ciphertext } = await primitives.encryptSecretbox(dek, kek);
  return {
    wrappedDek: await primitives.encodeBase64(ciphertext),
    nonce: await primitives.encodeBase64(nonce),
  };
}

/**
 * Unwrap (decrypt) the DEK with a KEK.
 * @returns {Promise<Uint8Array>} 32-byte DEK
 * @throws {Error} if unwrap fails (wrong password/code or tampering)
 */
export async function unwrapDEK(wrappedDekB64, nonceB64, kek) {
  const wrappedBytes = await primitives.decodeBase64(wrappedDekB64);
  const nonceBytes = await primitives.decodeBase64(nonceB64);
  return primitives.decryptSecretbox(wrappedBytes, nonceBytes, kek);
}

// ── Recovery codes ──

/** Generate recovery codes in XXXX-XXXX-XXXX format (reduced alphabet). @returns {Promise<string[]>} */
export async function generateRecoveryCodes(count = RECOVERY_CODE_COUNT) {
  const codes = [];
  for (let i = 0; i < count; i++) {
    const bytes = await primitives.randomBytes(RECOVERY_CODE_LENGTH);
    let raw = '';
    for (let j = 0; j < RECOVERY_CODE_LENGTH; j++) {
      raw += ALPHABET[bytes[j] % ALPHABET.length];
    }
    codes.push(`${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`);
  }
  return codes;
}

/** Canonical form of a recovery code: no dashes, upper case. */
function normalizeRecoveryCode(code) {
  return code.replace(/-/g, '').toUpperCase();
}

/**
 * Build recovery entries: for each code, derive a recovery KEK and wrap the DEK.
 * An entry is the wrap and its salt and nothing else derived from the code —
 * see the KDF note at the top of this file before adding a field.
 * @returns {Promise<Array<{ wrappedDek:string, nonce:string, salt:string }>>}
 */
export async function buildRecoveryEntries(dek, codes) {
  const entries = [];
  for (const code of codes) {
    const salt = await primitives.randomBytes(SALT_LENGTH);
    const recoveryKEK = await deriveKEK(normalizeRecoveryCode(code), salt, KDF_PBKDF2_LEGACY);
    const { wrappedDek, nonce } = await wrapDEK(dek, recoveryKEK);
    entries.push({ wrappedDek, nonce, salt: await primitives.encodeBase64(salt) });
  }
  return entries;
}

// ── recovery_keys shape-check (the list is untrusted server input for every
// consumer of this library) ──
// The loop below runs one PBKDF2 (10k) per entry until an entry opens — a
// non-array turns the loop into a bare TypeError, and an unbounded list turns
// recovery into a hang rather than an error. Only the three fields the unwrap
// uses are checked; any other field on an entry is ignored and never read
// (entries written by earlier versions carry a `hash` field).
const MAX_RECOVERY_ENTRIES = 20;
const RECOVERY_ENTRY_FIELDS = ['wrappedDek', 'nonce', 'salt'];
const MIN_ENTRY_FIELD_LENGTH = 16;
const MAX_ENTRY_FIELD_LENGTH = 256;

/**
 * Shape-check a `recovery_keys` list before any entry is used to unwrap.
 * @param {unknown} entries - the list as received from storage/network
 * @throws {Error} when the list can't be trusted
 */
export function assertValidRecoveryKeys(entries) {
  if (!Array.isArray(entries)) throw new Error('recovery_keys: expected an array');
  if (entries.length < 1) throw new Error('recovery_keys: must not be empty');
  if (entries.length > MAX_RECOVERY_ENTRIES) throw new Error('recovery_keys: too many entries');
  for (const entry of entries) {
    if (entry == null || typeof entry !== 'object') throw new Error('recovery_keys: malformed entry');
    for (const field of RECOVERY_ENTRY_FIELDS) {
      const value = entry[field];
      if (typeof value !== 'string') throw new Error(`recovery_keys: entry.${field} must be a string`);
      if (value.length < MIN_ENTRY_FIELD_LENGTH || value.length > MAX_ENTRY_FIELD_LENGTH) {
        throw new Error(`recovery_keys: entry.${field} has an invalid length`);
      }
    }
  }
}

/** One macrotask turn, so a host can paint or report progress between two KDF runs. */
function yieldToEventLoop() {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

/**
 * Wrap and reopen a throwaway key once. Run before a loop that reads a failed
 * open as "not this entry": if a crypto module cannot load or run, that
 * surfaces here as its own error instead of being reported as a wrong code.
 */
async function assertWrapRoundTrips() {
  const probe = new Uint8Array(DEK_LENGTH);
  const { wrappedDek, nonce } = await wrapDEK(probe, probe);
  await unwrapDEK(wrappedDek, nonce, probe);
}

/**
 * Use a recovery code to unwrap the DEK. No entry says which code it belongs
 * to, so each entry is tried in turn: derive the recovery KEK under that
 * entry's salt and attempt the authenticated open. The first entry that opens
 * is the match; the wrap's authentication tag is the only test of a code.
 * A wrong code costs one KDF run per entry (bounded by the shape-check).
 *
 * Only a failure that belongs to ONE entry moves on to the next: a salt, nonce
 * or wrap that does not decode, and an open that fails. A KDF or crypto module
 * that cannot run is never read as a wrong code — it throws as itself.
 * @param {string} code - recovery code, dashes or not
 * @param {unknown} entries - the `recovery_keys` list as received
 * @param {(tried: number, total: number) => void} [onProgress] - called after
 *   each entry that did not open; an error it throws is ignored
 * @returns {Promise<{ dek: Uint8Array, matchIndex: number }>}
 * @throws {Error} if `entries` fails the shape-check; `Invalid recovery code`
 *   if no entry opens (that includes a right code whose own entry is damaged)
 */
export async function unwrapWithRecoveryCode(code, entries, onProgress) {
  assertValidRecoveryKeys(entries);
  const normalized = normalizeRecoveryCode(code);
  await assertWrapRoundTrips();
  for (let i = 0; i < entries.length; i++) {
    let salt = null;
    try {
      salt = await primitives.decodeBase64(entries[i].salt);
    } catch {
      // A salt that is not base64: a damaged entry, not a wrong code.
    }
    let dek = null;
    if (salt) {
      // Outside any catch on purpose: a KDF that cannot run must surface.
      const recoveryKEK = await deriveKEK(normalized, salt, KDF_PBKDF2_LEGACY);
      try {
        dek = await unwrapDEK(entries[i].wrappedDek, entries[i].nonce, recoveryKEK);
      } catch {
        // Not this entry: a wrong code fails the authenticated open, and a
        // damaged wrap or nonce fails to decode or has the wrong length. The
        // next entry is still tried, so one bad entry cannot hide a good one.
      }
    }
    if (dek) return { dek, matchIndex: i };
    if (onProgress) {
      try {
        onProgress(i + 1, entries.length);
      } catch {
        // A progress display must never cost the user their recovery.
      }
    }
    if (i < entries.length - 1) await yieldToEventLoop();
  }
  throw new Error('Invalid recovery code');
}

// ── Key-agnostic wrapping (K_shared under the master DEK or K_pair) ──
// K_pair or the master DEK are both just 32-byte wrapping keys; wrapDEK is used
// verbatim. Bind a wrapped key to its context (dynamic id) with ./sealing's AAD
// helpers when you need the wrap to be non-transferable between contexts.

/**
 * Wrap raw key bytes under a base64 wrapping key. Thin alias over wrapDEK.
 * @returns {Promise<{ wrapped: string, nonce: string }>} base64
 */
export async function wrapKeyUnder(keyBytes, wrapKeyB64) {
  const wrapKey = await primitives.decodeBase64(wrapKeyB64);
  const { wrappedDek, nonce } = await wrapDEK(keyBytes, wrapKey);
  return { wrapped: wrappedDek, nonce };
}

/**
 * Unwrap key bytes wrapped under a base64 wrapping key.
 * @returns {Promise<Uint8Array>}
 * @throws if the wrapping key is wrong or the data was tampered
 */
export async function unwrapKeyUnder(wrappedB64, nonceB64, wrapKeyB64) {
  const wrapKey = await primitives.decodeBase64(wrapKeyB64);
  return unwrapDEK(wrappedB64, nonceB64, wrapKey);
}

/**
 * Sanitize a storage key to [A-Za-z0-9._-]. Device keychains (expo-secure-store)
 * reject other characters, so every composite-derived key passes through here.
 */
export function sanitizeStoreKey(key) {
  return key.replace(/[^A-Za-z0-9._-]/g, '-');
}

function dynSharedStoreKey(dynamicId) {
  return sanitizeStoreKey(`${STORE_KEY_DYN_SHARED_PREFIX}${dynamicId}`);
}

// ── Storage-bound vault (needs a KeyStore) ──

/**
 * Bind the storage-touching operations to an injected KeyStore. Everything that
 * reads/writes persistent secret slots (the session DEK, per-dynamic K_shared)
 * lives here; the pure crypto above needs no storage.
 * @param {import('./interfaces.js').KeyStore} keyStore
 */
export function createKeyVault(keyStore) {
  /** Store the session DEK (base64). */
  async function storeDEK(dekBase64) {
    await keyStore.setItem(STORE_KEY_DEK, dekBase64);
  }
  /** Load the session DEK (base64) or null. */
  async function loadDEK() {
    return keyStore.getItem(STORE_KEY_DEK);
  }
  /** Clear the session DEK. */
  async function clearDEK() {
    await keyStore.removeItem(STORE_KEY_DEK);
  }

  /** Wrap a raw key under the session master DEK. */
  async function wrapKeyToMaster(keyBytes) {
    const dekB64 = await loadDEK();
    if (!dekB64) throw new Error('No master DEK loaded');
    return wrapKeyUnder(keyBytes, dekB64);
  }
  /** Unwrap a key that was wrapped under the session master DEK. */
  async function unwrapKeyFromMaster(wrappedB64, nonceB64) {
    const dekB64 = await loadDEK();
    if (!dekB64) throw new Error('No master DEK loaded');
    return unwrapKeyUnder(wrappedB64, nonceB64, dekB64);
  }

  /** Store K_shared (base64) for a dynamic. */
  async function storeDynamicSharedKey(dynamicId, keyB64) {
    await keyStore.setItem(dynSharedStoreKey(dynamicId), keyB64);
  }
  /** Load K_shared (base64) for a dynamic, or null. */
  async function loadDynamicSharedKey(dynamicId) {
    return keyStore.getItem(dynSharedStoreKey(dynamicId));
  }
  /** Crypto-shred a dynamic's K_shared locally (delete its slot). */
  async function cryptoShredDynamic(dynamicId) {
    await keyStore.removeItem(dynSharedStoreKey(dynamicId));
  }
  /** Shred every supplied dynamic's local K_shared (keychains have no enumeration). */
  async function clearAllDynamicKeys(dynamicIds) {
    for (const id of dynamicIds || []) await cryptoShredDynamic(id);
  }

  return {
    storeDEK,
    loadDEK,
    clearDEK,
    wrapKeyToMaster,
    unwrapKeyFromMaster,
    storeDynamicSharedKey,
    loadDynamicSharedKey,
    cryptoShredDynamic,
    clearAllDynamicKeys,
  };
}

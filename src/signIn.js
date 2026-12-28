// signIn.js — what an app sends to its sign-in service instead of the password.
//
// If one password both signs a user in and opens their vault, a sign-in service
// that receives the password can also derive the KEK. This module splits the two
// on the device:
//
//   context + email ──sha256(label)──▶ salt
//   password + salt ──scrypt(v3), 64 bytes──▶ [ first 32: KEK ][ last 32: auth key ]
//   auth key ──HMAC(label)──▶ sign-in value   ← the only thing that is sent
//
// scrypt ends in PBKDF2 with a 32-byte block, so the first 32 bytes are exactly
// what `keyVault.deriveKEK(password, salt, KDF_SCRYPT_V3)` returns. A vault
// written with THIS salt therefore opens with `kek` and needs no second slow run,
// and its stored format does not change. A vault with any other salt needs its
// own `deriveKEK` call.
//
// The value comes from the other half on purpose. A vault's salt is stored by the
// server, so a hostile server can hand back this module's salt; the value must say
// nothing about the KEK even then.

import * as primitives from './primitives.js';
import { KDF_SCRYPT_V3 } from './keyVault.js';

export const SIGN_IN_SALT_LABEL = 'e2ee-core-sign-in-salt-v1|';
export const SIGN_IN_VALUE_LABEL = 'e2ee-core-sign-in-value-v1';

// Pinned, NOT keyVault's CURRENT_KDF: the value is an account's credential, so a
// later KDF re-tune must not change it. Different parameters need a new version
// here and a way to move accounts over.
export const SIGN_IN_KDF = KDF_SCRYPT_V3;

// The name of the app or service. No '|', which separates it from the address.
const CONTEXT = /^[a-z0-9.-]{1,64}$/;

// Satisfies a service that wants upper case, lower case, a digit and a symbol.
const VALUE_PREFIX = 'Dc1.';
const HALF = 32;

/**
 * The one spelling of an email address that the salt is made from: trimmed, A-Z
 * lowered. Anything outside printable ASCII is refused: languages lower-case
 * other letters differently, and a second spelling would be a second credential.
 * @param {string} email
 * @returns {string}
 * @throws {Error} `.code === 'SIGN_IN_EMAIL_UNSUPPORTED'`
 */
export function normalizeSignInEmail(email) {
  const trimmed = typeof email === 'string' ? email.trim() : '';
  if (!/^[\x21-\x7e]+@[\x21-\x7e]+$/.test(trimmed)) {
    const err = new Error('This email address cannot be used to derive a sign-in value');
    err.code = 'SIGN_IN_EMAIL_UNSUPPORTED';
    throw err;
  }
  return trimmed.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

/**
 * The salt for an email address. Public by nature: it is needed before sign-in.
 * @param {string} email
 * @param {string} context - see `deriveSignIn`
 * @returns {Promise<Uint8Array>} 32 bytes
 */
export async function signInSalt(email, context) {
  if (typeof context !== 'string' || !CONTEXT.test(context)) {
    throw new Error('A sign-in context (a-z, 0-9, dot, hyphen; at most 64) is required');
  }
  const input = `${SIGN_IN_SALT_LABEL}${context}|${normalizeSignInEmail(email)}`;
  return primitives.sha256Bytes(await primitives.encodeUTF8(input));
}

// Half of a surrogate pair has no UTF-8 form. Encoders differ in what they do with
// one, so the same password could give two credentials on two phones.
function assertEncodable(password) {
  try {
    encodeURIComponent(password);
  } catch {
    const err = new Error('This password contains a broken character');
    err.code = 'SIGN_IN_PASSWORD_UNSUPPORTED';
    throw err;
  }
}

/**
 * Derive the sign-in value and, from the same slow run, the KEK for a vault that
 * was written with the returned `salt` and `kdf`.
 *
 * Send `signInValue` only. `kek` opens the vault and must stay on the device.
 *
 * @param {string} password - as typed, exactly as `deriveKEK` takes it
 * @param {string} email
 * @param {string} context - a fixed name for the app or service, e.g. its domain.
 *   It keeps one person's value and KEK different between two apps that use this
 *   library with the same address and password. Frozen once accounts exist.
 * @param {(fraction: number) => void} [onProgress]
 * @returns {Promise<{ signInValue: string, kek: Uint8Array, salt: Uint8Array, kdf: object }>}
 */
export async function deriveSignIn(password, email, context, onProgress) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('A password is required to derive a sign-in value');
  }
  assertEncodable(password);
  const salt = await signInSalt(email, context);
  const { N, r, p } = SIGN_IN_KDF;
  const out = await primitives.scrypt(password, salt, { N, r, p, dkLen: 2 * HALF }, onProgress);
  const kek = out.slice(0, HALF);
  const authKey = out.slice(HALF);
  const tag = await primitives.hmacSha256(authKey, await primitives.encodeUTF8(SIGN_IN_VALUE_LABEL));
  const base64 = await primitives.encodeBase64(tag);
  const base64url = base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return { signInValue: VALUE_PREFIX + base64url, kek, salt, kdf: SIGN_IN_KDF };
}

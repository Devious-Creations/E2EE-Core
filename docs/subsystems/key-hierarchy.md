> **Verified against:** `91a4ad6` · 2026-09-24 · by coder
> (re-read `dynamicKeys.js`/`keyVault.js`/`interfaces.js` and every line anchor
> in this doc against them; no commit touched these files since the prior
> stamp and no drift found)
>
> **Prior stamp:** branch `fix/unwrap-fault-dynamic-id` · 2026-08-16 · by coder
> (every `src/dynamicKeys.js` line anchor in this doc was re-verified against
> the file at that commit, after the `onUnwrapFault` JSDoc's +5 lines shifted
> them; supersedes the `cdf75b4` · 2026-08-08 stamp — `main` gained no code
> change in between, PR #15 was stamp-only)

# Key hierarchy — the vault (DEK/KEK) and per-relationship provisioning

This subsystem is `src/keyVault.js` (DEK generation, password/recovery-code
KEK derivation, DEK wrap/unwrap, and per-relationship `K_shared` storage) and
`src/dynamicKeys.js` (provisioning `K_shared` between two paired members using
`keyVault` for storage and `sealing.js` for the AAD-bound wrap/unwrap). Read
it alongside `docs/subsystems/pairing.md` (`K_pair`, the one-time delivery key
for a grant) and `docs/subsystems/message-crypto.md` (the sealing primitives
both of these build on).

## The hierarchy

```
password ──scrypt(v3: N=2^16,r=8,p=1)──▶ KEK ──wraps──▶ DEK (random 32B)
recovery code ──pbkdf2(10k)──▶ recovery-KEK ──wraps──▶ DEK   (alternate unwrap path)
DEK ──wraps──▶ K_shared_i (random 32B, one per relationship/"dynamic")
```

The DEK encrypts the user's cloud backup (via `sealing.js`, not in this
module). `K_shared` encrypts one shared relationship ("dynamic") data plane;
each member stores it wrapped under their *own* DEK, so a dynamic shred
(deleting both members' grants and local slots) makes `K_shared`
unrecoverable while neither member's DEK is touched
(`src/dynamicKeys.js:14-16`).

## What `keyVault.js` does — and what a caller must not assume

- **`generateDEK`/`generateSharedKey`** are both 32 random bytes from
  `primitives.randomBytes` (`src/keyVault.js:59-67`) — there is no derivation
  from anything else; losing the wrapped copy loses the key, full stop.
- **`deriveKEK`** dispatches on a `kdf` descriptor's `algo` field
  (`src/keyVault.js:81-89`) and defaults to `CURRENT_KDF` (v3 scrypt). A
  caller unwrapping an existing vault **must** pass that vault's stored `kdf`
  descriptor, not the default — v1/v2 vaults are still accepted for unwrap
  (`src/keyVault.js:20-24, 44-46`) but only if the caller supplies the
  matching parameters; `deriveKEK` does not infer which version a wrapped DEK
  used.
- **`wrapDEK`/`unwrapDEK`/`wrapKeyUnder`/`unwrapKeyUnder`** are all the same
  `secretbox` operation (`wrapKeyUnder` is a thin alias over `wrapDEK`,
  `src/keyVault.js:262-280`) — a KEK, a recovery-KEK, `K_pair`, and a DEK are
  all just interchangeable 32-byte wrapping keys to this module. **Neither
  function binds the wrapped payload to any context** (no dynamic id, no
  purpose tag) — that binding, where it matters, is `dynamicKeys.js`'s job via
  `sealing.js`'s AAD-in-plaintext pattern, not this module's.
- **A recovery entry is `{ wrappedDek, nonce, salt }` and holds no check
  value derived from its code** (`buildRecoveryEntries`,
  `src/keyVault.js:143-152`). Nothing in an entry says which code it belongs
  to, so `unwrapWithRecoveryCode` tries each entry in turn — one KDF run
  under that entry's salt, then the authenticated open — and the first entry
  that opens is the match (`src/keyVault.js:221-255`). The wrap's
  authentication tag is the only test of a code. A failure that belongs to
  one entry (a wrong code, bad base64, a wrong-length nonce) moves on to the
  next entry rather than aborting, so a damaged entry cannot hide a good one
  behind it. The other side of that: a right code whose own entry is damaged
  reads `Invalid recovery code`, like any code that opens nothing.
  **A failure that is not about one entry is never read as a wrong code**:
  the KDF runs outside the per-entry catch, and `assertWrapRoundTrips`
  (`src/keyVault.js:192-201`) wraps and reopens a throwaway key before the
  loop, so a crypto module that cannot load or run throws as itself. An
  `onProgress` callback that throws is ignored. See the trap below before
  adding any field to an entry.
- **`unwrapWithRecoveryCode` requires `assertValidRecoveryKeys` to pass
  first** (`src/keyVault.js:221-222`) — the `recovery_keys` list is
  characterized as **untrusted server input for every consumer** of this
  library (`src/keyVault.js:154-156`): an unbounded or malformed list would
  otherwise turn a `for` loop doing one PBKDF2 (10k) per entry into a hang or
  a bare `TypeError`. The bounds are `MAX_RECOVERY_ENTRIES = 20` and the
  field-length bounds (`src/keyVault.js:161-164`). Only the three fields the
  unwrap uses are checked; any other field on an entry is ignored and never
  read (entries written by earlier versions carry a `hash` field, and still
  open). An embedding app that keeps its own copy of this check must keep it
  to the same three fields. **A caller
  that fetches `recovery_keys` from storage/network and skips this check is
  not protected by anything inside `unwrapWithRecoveryCode` alone against a
  hang on a hostile or corrupted list** — the guard is in the exported
  function, but only because `unwrapWithRecoveryCode` calls it first; a
  caller reimplementing the lookup loop directly would lose the guard.
- **`createKeyVault(keyStore)` is the only storage-touching half.** Its
  returned `storeDEK`/`loadDEK`/`clearDEK` and
  `storeDynamicSharedKey`/`loadDynamicSharedKey`/`cryptoShredDynamic` do no
  validation of what they're storing — they are opaque `getItem`/`setItem`/
  `removeItem` pass-throughs (`src/keyVault.js:302-345`). **A missing DEK is
  the caller's problem**: `wrapKeyToMaster`/`unwrapKeyFromMaster` throw `'No
  master DEK loaded'` if `loadDEK()` returns falsy (`src/keyVault.js:317-327`)
  rather than silently returning `null` — callers must handle that throw, not
  assume these functions degrade gracefully.
- **`clearAllDynamicKeys` has no enumeration to fall back on** — it can only
  shred the dynamic ids a caller passes in (`src/keyVault.js:341-344`),
  because device keychains have no "list all keys" operation. A caller that
  loses track of which dynamic ids exist cannot use this function to find and
  wipe them; it must keep its own list.
- **`sanitizeStoreKey`** (`src/keyVault.js:283-288`) strips a stored key down
  to `[A-Za-z0-9._-]` because device keychains (`expo-secure-store`) reject
  other characters. It is a lossy, many-to-one mapping — two different
  `dynamicId`s that sanitize to the same string collide on the same slot.
  Nothing in `keyVault.js` detects or prevents that collision at the storage
  layer; the AAD-in-plaintext binding in `dynamicKeys.js` (below) is what
  makes a collision reveal itself as a failed unwrap instead of a silent
  cross-read.

## AAD binding in `dynamicKeys.js`

`secretbox` has no associated-data slot (see `message-crypto.md`), so
`wrapSharedKey`/`unwrapSharedKey` (`src/dynamicKeys.js:28-41`) embed the
`dynamicId` inside the authenticated JSON payload (`{ d: dynamicId, k:
kSharedB64 }`) and `unwrapSharedKey` **rejects** a blob whose bound `d`
disagrees with the caller's expected `dynamicId`
(`src/dynamicKeys.js:37-39`). Without this, a malicious server could swap a
grant between two of a user's dynamics — both are wrapped under the same
master DEK, so a naive swap would otherwise unwrap cleanly and hand the wrong
`K_shared` to the wrong relationship, silently.

## Invariants

**Ordering: in both provisioning entry points, the DEK gate runs FIRST — no
key material is loaded, generated, or unwrapped before it.** Both
`provisionDynamic` (creator, `src/dynamicKeys.js:67-133`) and
`acceptDynamicGrant` (accepter, `src/dynamicKeys.js:145-178`) call
`keyVault.loadDEK()` and throw `'No master DEK loaded'` as the very first
thing, before `loadDynamicSharedKey`, `generateSharedKey`, `unwrapSharedKey`,
or `storeDynamicSharedKey` ever run. This was tightened in board #416: the
gate used to sit *after* the reuse-vs-generate decision (`provisionDynamic`)
or after the delivery unwrap (`acceptDynamicGrant`). That older order was
never a correctness bug — the throw already preceded `storeDynamicSharedKey`
and the `return`, so a doomed call never persisted, returned, or delivered
anything. It was hardening: a doomed call would still read the local slot
and generate (or unwrap) 32 bytes of key material that could never be used.
The gate now guarantees no key material is produced at all when the DEK is
absent. (`loadDynamicKeys`, covered below, is a deliberate exception: it
reads the cached local `K_shared` slot *before* any DEK check, because a
cache hit must succeed with no DEK loaded at all.)

**Re-running provisioning reuses the existing local key.** `provisionDynamic`
checks `keyVault.loadDynamicSharedKey(dynamicId)` (after the DEK gate) and
only generates a fresh `K_shared` if none exists (`src/dynamicKeys.js:81-127`)
— a re-pair or retry does not silently mint a second, divergent shared key
for the same dynamic.

**Board #450 — the KeyStore contract now demands throw-on-failure, and the
fresh-mint path proves retention before it wraps or delivers anything.**
This guarantee used to rest entirely on `loadDynamicSharedKey` reporting a
spurious `null` truthfully, with nothing enforcing that. Three changes
narrow that gap — narrow, not close; see the residual below:

- The `KeyStore` contract (`src/interfaces.js`) is now explicit: `getItem`
  MUST throw/reject on any read failure (locked keystore, an invalidated
  hardware-backed key, a platform error) — a `null` resolution is a
  *positive* answer, "keystore reachable, slot absent," never a stand-in for
  "couldn't tell." `setItem` MUST throw on write failure likewise. This is a
  contract-only change; the reuse-check read in `provisionDynamic` already
  propagated a rejection before minting anything, so a keystore that honours
  the contract already aborted correctly — the tightened wording just makes
  that reliance explicit and testable (`test/dynamicKeys.test.js`, "a
  rejecting K_shared slot read aborts before anything is minted").
- **Minting requires two pre-store reads that agree.** Before overwriting
  the slot, the fresh-mint path re-reads it and requires the recheck to
  return the same answer the reuse-check saw (`src/dynamicKeys.js:81-106`).
  A *transient* spurious `null` — the exact board-#450 trigger — therefore
  fails the second read and aborts with `'keystore gave inconsistent answers
  for the K_shared slot'` **before** anything is written, which matters
  because a store at that moment would overwrite the partner-shared key and
  destroy the only evidence of the lie. This abort deliberately does NOT
  shred: the differing answer may *be* the real key the first read lied
  about.
- The fresh-mint path in `provisionDynamic` (and the store site in
  `acceptDynamicGrant`, `src/dynamicKeys.js:145-177`) then follows
  **store-then-read-back**: mint (or unwrap) the key, `storeDynamicSharedKey`
  it, then `loadDynamicSharedKey` it back and require the read-back to equal
  exactly what was just stored, *before* wrapping the own grant or the
  delivery. A `null` read-back (write silently lost) or a differing value
  (corrupted write) shreds the unverified slot (so a retry re-mints instead
  of reusing a corrupt value through the no-read-back reuse branch) and
  throws `'keystore failed to retain K_shared — provisioning aborted'` — a
  key the device cannot prove it retains is never wrapped for the partner.
  The existing-key reuse path is unchanged (no write, no read-back, since
  nothing new was minted).

**Residual, honestly — two distinct holes remain, one per layer:**

1. **A keystore that violates the contract *persistently*** — resolving
   `null` for a slot it actually holds, on every read, without erroring —
   still produces the full board-#450 outcome: both pre-store reads agree on
   the lie, the mint proceeds, the store overwrites the real key, and the
   read-back verifies the wrong one. Store-then-read-back structurally
   cannot detect this (the write destroys the evidence), and this library
   cannot enforce honesty on an injected adapter — the two-reads guard
   converts the *transient* lie into an abort, nothing here can convert the
   persistent one. The enforcing change is the adapter's (`expo-secure-store`
   wrapper in `Smaddle-App`): failures must throw, never resolve `null`.
2. **A keystore that truthfully answers "absent"** for a dynamic the server
   has already recorded a grant for (wiped keystore, restored device) is not
   a keystore-honesty problem at all — no read guard on this side can catch
   it. That's the application-level check against the server-recorded grant.

Both are the `Smaddle-App` half of board #450 (layer 2), not this repo's.

**`loadDynamicKeys` rehydrates from the own grant, and never re-persists on
failure.** If the local slot is empty, it falls back to unwrapping the
supplied `ownGrant` under the DEK (the "recovery on a fresh device" case,
`src/dynamicKeys.js:188-214`). An unwrap failure (wrong key, tampered, or
bound to a different dynamic) is reported through the optional
`onUnwrapFault(err, dynamicId)` callback and the function returns `null` —
it does **not** throw, and it does **not** cache anything on failure. The
`dynamicId` argument is the id `loadDynamicKeys` was called with, so a
consumer can dedupe/key telemetry per-dynamic without this module owning any
dedupe policy itself; `loadDynamicKeys` is currently the only call site. The
library takes no position on where that telemetry goes, but `dynamicId` is a
relationship identifier — a consumer exporting it to a third-party sink
should hash/scrub it first. Telemetry for that failure is deliberately left
to the consumer (`src/dynamicKeys.js:46-55`) — this module never phones out
on its own.

## Traps

**`wrapKeyUnder`/`unwrapKeyUnder` do not know or care what key they're
wrapping under.** Passing a `K_pair` where a DEK was intended (or vice versa)
produces a syntactically valid wrap that fails only when something later
tries to unwrap it with the *actual* correct key. There is no type tag
distinguishing a DEK-wrapped payload from a `K_pair`-wrapped one at this
layer — only the AAD `d` field (where dynamicKeys.js adds it) catches a
context mismatch, and only for dynamic-id, not for wrapping-key identity.

**Recovery codes use the cheap KDF, and that is only sound while an entry
carries nothing but the wrap** (`KDF_PBKDF2_LEGACY`, 10k iterations,
`src/keyVault.js:20-21, 34-44`). A code is ~60 bits of entropy (12 chars × 5
bits/char, confusable-free 32-symbol alphabet, `src/keyVault.js:51-53`). With
an entry of `{ wrappedDek, nonce, salt }`, the only way to test a guessed
code against stored entries is a full KDF run plus the authenticated open.
Entries written by earlier versions also carried `hash = SHA-256(salt ||
code)` as a lookup value. That let anyone holding the entries test a guess
with one hash and skip the KDF entirely, so the field was removed; the
"~60 bits needs no stretching" reasoning never covered a second, faster
check value sitting next to the wrap. **Never add a hash of the code, a
lookup tag or an index hint to an entry.** `test/keyVault.test.js` pins the
exact field set of a built entry, and with the random source replaced by a
known byte stream it recomputes the whole entry outside the library: the
salt and the nonce must be raw random bytes and the wrap must be the wrap,
so a field derived from the code fails the suite.

**This library does not rewrite entries that are already stored.** Entries
written by earlier versions keep their `hash` field, and stay exposed to
the fast guess, until whoever stores them removes that field (it can be
deleted from the stored entry as it is; nothing else in the entry changes)
or the codes are regenerated. The other direction: an earlier version of
this library refuses an entry without `hash` in its shape-check, so every
reader has to be on this version before entries without it are stored.

The price is that a wrong code costs one KDF run per entry (8 for a full
set, 20 at the shape-check's bound). That is why the codes are not on
scrypt — eight 64 MiB runs to refuse one typo — and why the entry loop gives
the event loop a turn between runs (`src/keyVault.js:187-190, 252`):
`primitives.pbkdf2` is the synchronous variant, and without the yield a host
UI would freeze for the whole walk. Do not move recovery codes onto scrypt
without also changing how the matching entry is found.

## Deliberately not done

- No enumeration/listing of stored dynamic-key slots (keychains don't
  support it) — callers must track their own dynamic-id sets.
- No re-wrap-on-read for `K_shared` (unlike the DEK, which is re-wrapped to
  the current KDF version on the next successful password unwrap per the
  README) — `K_shared` has no KDF-version concept, since it is never
  password-derived.
- No collision detection for `sanitizeStoreKey` at the storage layer — the
  AAD check is what catches it, and only for dynamic-id mismatches.
- `loadDynamicKeys`'s `onUnwrapFault` does not fire for a structurally
  malformed own grant (missing `wrapped`/`nonce`, `src/dynamicKeys.js:195`) —
  that early return is silent, not observed. The observer covers
  cryptographic unwrap failure only; widening it to structural malformation
  would be a semantic change for any consumer already keying telemetry on
  it, so a corrupt-grant census built purely on `onUnwrapFault` currently
  undercounts that class.

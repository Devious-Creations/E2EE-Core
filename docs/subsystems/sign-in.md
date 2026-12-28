> **Verified against:** branch `feat/sign-in-value` · 2026-12-28 · by Claude
> (written with the module)

# The sign-in value: what a sign-in service gets instead of the password

This subsystem is `src/signIn.js`. Read it alongside
`docs/subsystems/key-hierarchy.md` (the KEK and the vault).

## The problem

An app that uses one password for both sign-in and the vault normally sends that
password to its sign-in service. The service, or anyone recording its requests,
can then run the KDF on it and open the vault. The wrapped DEK being "ciphertext
only" does not help against a party that is handed the password.

## The construction

```
salt  = SHA-256('e2ee-core-sign-in-salt-v1|' + context + '|' + email)
out   = scrypt(password, salt, N=2^16, r=8, p=1, 64 bytes)
KEK   = out[0..32]
value = 'Dc1.' + base64url(HMAC-SHA256(out[32..64], 'e2ee-core-sign-in-value-v1'))
```

`context` is a fixed name for the app or service, such as its domain. Without it
two apps using this library would get the same value and the same KEK for one
person who reuses a password, and either service could sign in at the other.

Only `value` is sent. `deriveSignIn` also returns `kek`, `salt` and `kdf`: an app
that writes its vault with that salt and descriptor opens it with that `kek`, so
one slow run serves both. The vault's stored format is unchanged, and a reader
that knows nothing of this module opens it through `deriveKEK` as before.

## What holds

- **The value says nothing about the KEK short of guessing the password.** They
  come from different halves of one scrypt output, and the value is a PRF output
  over its half. This has to hold even when the vault carries this module's salt,
  because the salt is stored by the server and a hostile server can choose it.
- **A guess costs one full scrypt run** whether it is tested against the value,
  against the service's stored hash of it, or against the DEK of a vault at v3. (A
  vault still at v1 or v2 is cheaper to guess against until it is re-wrapped.) A cheaper
  value would become the easiest place to test guesses.

## What does not

- **The salt is public and predictable.** It follows from the email address, so
  work against one address can be prepared before any theft. It cannot be shared
  between addresses or between contexts. The alternative is a salt lookup before sign-in, which tells
  strangers which addresses are registered (or needs decoys) and lets the server
  choose the salt.
- **The value is itself a credential.** Whoever holds it can sign in as the user;
  it does not open the vault. Treat it like a password in transit and in logs.
- **A weak password stays weak.** The service can no longer judge the password, so
  the app must check it on the device, where the password is chosen.
- **Passwords a service received earlier stay received.** Moving an account to
  the value does not take them back.
- **This library cannot stop an app from sending the password as well.**

## Traps

**The parameters, both labels, the prefix and an app's context are frozen.** The value is the
account's credential: any change locks every existing account out. That is why
`SIGN_IN_KDF` names v3 and not `CURRENT_KDF`. A KDF re-tune needs a new version
here, with a way to move accounts over. `test/signIn.test.js` pins two full values
and recomputes them on Node's own crypto. Do not update those strings to make a
test pass.

**An address change changes the value.** The app must ask for the password and
replace the value in the same step. The vault is not affected: its salt is stored
with it.

**Non-ASCII addresses are refused** (`SIGN_IN_EMAIL_UNSUPPORTED`). Languages
lower-case some letters differently, and a second spelling would be a second
credential. An app with such accounts has to keep them on its old sign-in.

**The password is taken as typed**, exactly as `deriveKEK` takes it: no Unicode
normalisation, so the two cannot disagree about what the password was. The price:
an accented letter typed as one character and as letter plus accent are two
different passwords, as they already are for the vault. Half a surrogate pair is
refused (`SIGN_IN_PASSWORD_UNSUPPORTED`), because encoders treat it differently.

**The tests run on Node only.** An app on another JavaScript engine should check
the two pinned values from `test/signIn.test.js` on that engine before it ships.

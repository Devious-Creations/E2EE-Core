// cryptoImports.test.js — only src/primitives.js touches the crypto libraries.
//
// Every .js file under src/ and adapters/ is read from disk, comments are
// stripped, and the code is scanned for module specifiers and for direct uses of
// randomness / platform crypto. A review of primitives.js is only enough to cover
// the correct use of the libraries everywhere if nothing else reaches them.
//
// The scanner proves it is not blind: it must have seen the named files, and a
// self-check feeds it small sources that must (and must not) be flagged.
//
// Limit: this is a text scan, not a parser. It does not understand regular-
// expression literals, so a regex containing a quote or `/*` can hide what
// follows it. It guards against an accidental import, not a deliberate one.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const PRIMITIVES = 'src/primitives.js';
const PRIMITIVES_SPECIFIERS = [
  '@noble/hashes/hmac.js',
  '@noble/hashes/pbkdf2.js',
  '@noble/hashes/scrypt.js',
  '@noble/hashes/sha2.js',
  'tweetnacl',
  'tweetnacl-util',
];
// Forbidden outside src/primitives.js (Math.random is forbidden everywhere).
const FORBIDDEN_OUTSIDE = ['getRandomValues', 'randomUUID', 'getBuiltinModule', 'require('];
// Any mention of the platform `crypto` object or module in code (not comments):
// crypto.subtle, crypto.randomUUID(), globalThis['crypto'], 'node:crypto', ...
const CRYPTO_WORD = /\bcrypto\b/;

// One left-to-right pass: drops `//` and `/* */` comments, keeps string and
// template literal contents (specifiers live in strings) and respects escapes, so
// an apostrophe inside a comment or a `//` inside a string cannot desynchronise it.
// `closed` is false when the file ends inside a string or block comment.
function stripComments(src) {
  let out = '';
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    const next = src[i + 1];
    if (c === '/' && next === '/') {
      while (i < src.length && src[i] !== '\n') i++;
    } else if (c === '/' && next === '*') {
      const end = src.indexOf('*/', i + 2);
      if (end === -1) return { code: out, closed: false };
      out += ' ';
      i = end + 2;
    } else if (c === "'" || c === '"' || c === '`') {
      let j = i + 1;
      while (j < src.length && src[j] !== c) j += src[j] === '\\' ? 2 : 1;
      if (j >= src.length) return { code: out + src.slice(i), closed: false };
      out += src.slice(i, j + 1);
      i = j + 1;
    } else {
      out += c;
      i++;
    }
  }
  return { code: out, closed: true };
}

// Specifier forms (single, double or backtick quotes, across line breaks):
//   import x from '...' / import '...' / export ... from '...' / import('...') / require('...')
const Q = `(['"\`])([^'"\`]*)\\1`;
const SPECIFIER_PATTERNS = [
  new RegExp(`\\bimport\\s*(?:[\\w$*{}\\s,]+?\\s*from\\s*)?${Q}`, 'g'),
  new RegExp(`\\bexport\\s+(?:\\*(?:\\s+as\\s+[\\w$]+)?|\\{[^}]*\\})\\s*from\\s*${Q}`, 'g'),
  new RegExp(`\\bimport\\s*\\(\\s*${Q}\\s*\\)`, 'g'),
  new RegExp(`\\brequire\\s*\\(\\s*${Q}\\s*\\)`, 'g'),
];

// Returns { specifiers, problems } for one file. `problems` already names the file.
function scan(file, source) {
  const { code, closed } = stripComments(source);
  const problems = [];
  if (!closed) problems.push(`${file}: comment/string stripping lost sync (unterminated string or comment)`);

  const specifiers = new Set();
  for (const re of SPECIFIER_PATTERNS) {
    for (const m of code.matchAll(re)) specifiers.add(m[2]);
  }

  // A dynamic import whose argument is not a string literal cannot be checked.
  const dynamicCalls = [...code.matchAll(/\bimport\s*\(/g)].length;
  const literalDynamic = [...code.matchAll(SPECIFIER_PATTERNS[2])].length;
  if (dynamicCalls !== literalDynamic) {
    problems.push(`${file}: import(...) with a non-literal argument`);
  }

  const isPrimitives = file === PRIMITIVES;
  if (!isPrimitives) {
    for (const spec of specifiers) {
      if (!spec.startsWith('./') && !spec.startsWith('../')) {
        problems.push(`${file}: non-relative import specifier '${spec}'`);
      }
    }
    for (const needle of FORBIDDEN_OUTSIDE) {
      if (code.includes(needle)) problems.push(`${file}: contains '${needle}'`);
    }
    if (CRYPTO_WORD.test(code)) problems.push(`${file}: mentions 'crypto' in code`);
  }
  if (code.includes('Math.random')) problems.push(`${file}: contains 'Math.random'`);
  return { specifiers: [...specifiers], problems };
}

function listJsFiles(dir) {
  const out = [];
  for (const entry of readdirSync(path.join(ROOT, dir), { withFileTypes: true })) {
    const rel = `${dir}/${entry.name}`;
    if (entry.isDirectory()) out.push(...listJsFiles(rel));
    else if (/\.[cm]?js$/.test(entry.name)) out.push(rel);
  }
  return out.sort();
}

test('self-check: the scanner flags what it must and ignores comments', () => {
  const flagged = (src) => scan('src/fake.js', src).problems.length > 0;

  assert.ok(flagged("import nacl from 'tweetnacl';"), 'static import of a library');
  assert.ok(flagged('const n = Math.random();'), 'Math.random call');
  assert.ok(flagged("const m = await import('@noble/hashes/sha2.js');"), 'dynamic import');
  assert.ok(flagged("export * from 'tweetnacl';"), 're-export from a library');
  assert.ok(flagged('import {\n  sha256,\n} from\n  "@noble/hashes/sha2.js";'), 'across line breaks');
  assert.ok(flagged('const m = await import(`tweetnacl`);'), 'backtick quotes');
  assert.ok(flagged('const m = await import(name);'), 'non-literal dynamic import');
  assert.ok(flagged("const x = require('tweetnacl');"), 'require');
  assert.ok(flagged('const id = crypto.randomUUID();'), 'the global crypto object');
  assert.ok(flagged("const id = globalThis['crypto'].randomUUID();"), 'crypto reached by a string key');
  assert.ok(flagged("const c = process.getBuiltinModule('crypto');"), 'a built-in module lookup');
  assert.ok(flagged('const b = globalThis.crypto.getRandomValues(new Uint8Array(8));'), 'getRandomValues');
  assert.ok(
    flagged("// it's a comment with an apostrophe\nimport nacl from 'tweetnacl';"),
    'an apostrophe in a comment does not hide the next line',
  );
  assert.ok(
    flagged("const u = 'http://example.test'; const m = await import('tweetnacl');"),
    'a // inside a string does not start a comment',
  );

  assert.ok(!flagged("// uses tweetnacl via primitives\n/* import x from 'tweetnacl' */"), 'comments only');
  assert.ok(!flagged("import * as primitives from './primitives.js';"), 'relative import');
  assert.ok(!flagged("export { a } from '../src/a.js';"), 'relative re-export');

  assert.deepEqual(
    scan('src/primitives.js', "const a = await import('tweetnacl');").problems,
    [],
    'primitives.js may import libraries',
  );
  assert.ok(
    scan('src/primitives.js', 'const n = Math.random();').problems.length > 0,
    'Math.random is forbidden in primitives.js too',
  );
});

test('the scanner saw every file it must, by name', () => {
  const files = [...listJsFiles('src'), ...listJsFiles('adapters')];
  for (const name of [
    'asyncLock',
    'dynamicKeys',
    'index',
    'interfaces',
    'keyVault',
    'pairing',
    'primitives',
    'ratchet',
    'sealing',
  ]) {
    assert.ok(files.includes(`src/${name}.js`), `scanned src/${name}.js`);
  }
  for (const name of ['index', 'memoryKeyStore', 'memoryTransport']) {
    assert.ok(files.includes(`adapters/${name}.js`), `scanned adapters/${name}.js`);
  }
});

test('only src/primitives.js imports a non-relative module; nothing draws randomness around it', () => {
  const files = [...listJsFiles('src'), ...listJsFiles('adapters')];
  const problems = [];
  let primitivesSpecifiers = null;
  for (const file of files) {
    const result = scan(file, readFileSync(path.join(ROOT, file), 'utf8'));
    problems.push(...result.problems);
    if (file === PRIMITIVES) primitivesSpecifiers = result.specifiers;
  }
  assert.deepEqual(problems, []);
  assert.deepEqual(
    primitivesSpecifiers.sort(),
    PRIMITIVES_SPECIFIERS,
    `${PRIMITIVES} imports exactly the expected libraries`,
  );
});

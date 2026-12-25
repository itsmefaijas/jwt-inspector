const test = require('node:test');
const assert = require('node:assert/strict');
const J = require('../jwt.js');
// Well-known example token from RFC 7515 style docs (HS256, secret "your-256-bit-secret")
const SAMPLE = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

test('decode', () => {
  const d = J.decode('Bearer ' + SAMPLE);
  assert.equal(d.header.alg, 'HS256'); assert.equal(d.payload.name, 'John Doe');
  assert.match(J.decode('a.b').message, /3 parts/);
  assert.match(J.decode('a.b.c.d.e').message, /JWE/);
  assert.equal(J.decode('!!.e30.x').ok, false);
});

test('verify known sample', async () => {
  assert.deepEqual(await J.verifyHmac(SAMPLE, 'your-256-bit-secret'), { ok: true, valid: true });
  assert.deepEqual(await J.verifyHmac(SAMPLE, 'wrong'), { ok: true, valid: false });
});

test('sign round trip, utf8 claims', async () => {
  const t = await J.signHmac({ alg: 'HS512' }, { name: 'ഫൈജാസ്', exp: 2000000000 }, 's3cret');
  assert.equal(J.decode(t).payload.name, 'ഫൈജാസ്');
  assert.equal((await J.verifyHmac(t, 's3cret')).valid, true);
});

test('time checks', () => {
  const d = { header: { alg: 'HS256' }, payload: { iat: 1000, exp: 4600 } };
  assert.equal(J.check(d, 2000).status, 'valid');
  assert.equal(J.check(d, 4700).status, 'expired');
  assert.ok(J.check(d, 2000).notes.includes('Lifetime 1 hour.'));
  assert.equal(J.check({ header: { alg: 'none' }, payload: {} }, 0).status, 'warning');
});

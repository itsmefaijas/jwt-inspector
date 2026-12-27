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

const { subtle } = globalThis.crypto;
async function signAsym(alg, params, keyParams) {
  const kp = await subtle.generateKey(keyParams, true, ['sign', 'verify']);
  const enc = o => J.bytesToB64url(new TextEncoder().encode(JSON.stringify(o)));
  const input = enc({ alg, typ: 'JWT', kid: 'k1' }) + '.' + enc({ sub: 'u1' });
  const sig = new Uint8Array(await subtle.sign(params, kp.privateKey, new TextEncoder().encode(input)));
  const jwk = await subtle.exportKey('jwk', kp.publicKey);
  const spki = new Uint8Array(await subtle.exportKey('spki', kp.publicKey));
  const pem = '-----BEGIN PUBLIC KEY-----\n' + Buffer.from(spki).toString('base64').match(/.{1,64}/g).join('\n') + '\n-----END PUBLIC KEY-----';
  return { token: input + '.' + J.bytesToB64url(sig), jwk, pem };
}

test('verify RS256, PS256 and ES256 with JWK, JWKS and PEM', async () => {
  const rsa = { modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
  const rs = await signAsym('RS256', { name: 'RSASSA-PKCS1-v1_5' }, Object.assign({ name: 'RSASSA-PKCS1-v1_5' }, rsa));
  assert.deepEqual(await J.verifyAsym(rs.token, rs.pem), { ok: true, valid: true });
  assert.deepEqual(await J.verifyAsym(rs.token, JSON.stringify({ keys: [Object.assign({ kid: 'k0' }, rs.jwk), Object.assign({ kid: 'k1' }, rs.jwk)] })), { ok: true, valid: true });
  assert.match((await J.verifyAsym(rs.token, JSON.stringify({ keys: [Object.assign({ kid: 'zz' }, rs.jwk)] }))).message, /kid "k1"/);
  const ps = await signAsym('PS256', { name: 'RSA-PSS', saltLength: 32 }, Object.assign({ name: 'RSA-PSS' }, rsa));
  assert.equal((await J.verifyAsym(ps.token, ps.pem)).valid, true);
  const es = await signAsym('ES256', { name: 'ECDSA', hash: 'SHA-256' }, { name: 'ECDSA', namedCurve: 'P-256' });
  assert.equal((await J.verifyAsym(es.token, JSON.stringify(es.jwk))).valid, true);
  const other = await signAsym('ES256', { name: 'ECDSA', hash: 'SHA-256' }, { name: 'ECDSA', namedCurve: 'P-256' });
  assert.equal((await J.verifyAsym(es.token, other.pem)).valid, false);
  assert.match((await J.verifyAsym(es.token, '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----')).message, /never a private key/);
  assert.match((await J.verifyAsym(SAMPLE, rs.pem)).message, /HS256/);
});

test('expected claims, secret advice, privacy scan', () => {
  assert.deepEqual(J.expect({ iss: 'a', aud: ['x', 'y'] }, { iss: 'a', aud: 'y' }).map(x => x.pass), [true, true]);
  assert.equal(J.expect({ iss: 'b', aud: 'x' }, { iss: 'a', aud: 'y' }).filter(x => !x.pass).length, 2);
  assert.match(J.secretAdvice('short', 'HS256'), /5 bytes/);
  assert.match(J.secretAdvice('your-256-bit-secret-that-is-long-enough!', 'HS256'), /sample or common/);
  assert.equal(J.secretAdvice('k'.repeat(10) + 'Zq8#vP2!mW9$xL4@nR7&tY1*uB5^cE3%', 'HS256'), null);
  assert.deepEqual(J.privacyScan({ email: 'a@b.co', user: { password: 'x', phone: '+968 9123 4567' }, role: 'admin' }),
    ['email (an email address)', 'user (the name suggests a secret)', 'user.password (the name suggests a secret)', 'user.phone (a phone number)'].filter(x => x !== 'user (the name suggests a secret)'));
});

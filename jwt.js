/* JWT decode, check and HMAC sign/verify with Web Crypto. Browser: window.JWT. Node 18+: require('./jwt.js'). */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.JWT = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';
  var subtle = function () { return (typeof crypto !== 'undefined' && crypto.subtle) || null; };
  function b64urlToBytes(s) {
    if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('Not base64url');
    s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '=';
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bytesToB64url(b) { var s = ''; for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function utf8(s) { return new TextEncoder().encode(s); }
  function text(b) { return new TextDecoder().decode(b); }
  function decode(token) {
    var t = String(token || '').trim().replace(/^Bearer\s+/i, ''), parts = t.split('.');
    if (parts.length === 5) return { ok: false, message: 'This looks like an encrypted JWE token (5 parts); its contents cannot be read without the key.' };
    if (parts.length !== 3) return { ok: false, message: 'A JWT has 3 parts separated by dots (found ' + parts.length + ').' };
    try {
      var header = JSON.parse(text(b64urlToBytes(parts[0]))), payload = JSON.parse(text(b64urlToBytes(parts[1])));
      return { ok: true, header: header, payload: payload, signature: parts[2], signingInput: parts[0] + '.' + parts[1], parts: parts };
    } catch (e) { return { ok: false, message: 'Could not decode: ' + e.message }; }
  }
  var CLAIMS = { iss: 'Issuer', sub: 'Subject', aud: 'Audience', exp: 'Expires', nbf: 'Not before', iat: 'Issued at', jti: 'Token ID', scope: 'Scope', azp: 'Authorised party', email: 'Email', name: 'Name', roles: 'Roles' };
  function human(sec) { var a = Math.abs(sec), u = a < 60 ? [a, 'second'] : a < 3600 ? [Math.round(a / 60), 'minute'] : a < 86400 ? [Math.round(a / 3600), 'hour'] : [Math.round(a / 86400), 'day']; return u[0] + ' ' + u[1] + (u[0] === 1 ? '' : 's'); }
  /** time checks at `now` (seconds); returns {status, notes[]} */
  function check(d, now, leeway) {
    leeway = leeway || 0; var p = d.payload, notes = [], status = 'valid';
    if (String(d.header.alg).toLowerCase() === 'none') { notes.push('alg is "none": this token is not signed. Never accept it.'); status = 'warning'; }
    if (typeof p.exp === 'number') { if (now > p.exp + leeway) { notes.push('Expired ' + human(now - p.exp) + ' ago.'); status = 'expired'; } else notes.push('Expires in ' + human(p.exp - now) + '.'); }
    else notes.push('No exp claim: this token never expires.');
    if (typeof p.nbf === 'number' && now + leeway < p.nbf) { notes.push('Not valid for another ' + human(p.nbf - now) + '.'); if (status === 'valid') status = 'not-yet'; }
    if (typeof p.iat === 'number' && p.iat > now + 60) notes.push('Issued in the future: check the server clock.');
    if (typeof p.iat === 'number' && typeof p.exp === 'number') notes.push('Lifetime ' + human(p.exp - p.iat) + '.');
    return { status: status, notes: notes };
  }
  var HASH = { HS256: 'SHA-256', HS384: 'SHA-384', HS512: 'SHA-512' };
  function key(secret, alg, usage) { return subtle().importKey('raw', typeof secret === 'string' ? utf8(secret) : secret, { name: 'HMAC', hash: HASH[alg] }, false, [usage]); }
  function verifyHmac(token, secret) {
    var d = decode(token); if (!d.ok) return Promise.resolve({ ok: false, message: d.message });
    var alg = d.header.alg; if (!HASH[alg]) return Promise.resolve({ ok: false, message: 'Signature check here supports HS256, HS384 and HS512 only (this token uses ' + alg + ').' });
    if (!subtle()) return Promise.resolve({ ok: false, message: 'Web Crypto is not available (open the page over https).' });
    var sig; try { sig = b64urlToBytes(d.signature); } catch (e) { return Promise.resolve({ ok: false, message: 'Signature is not base64url.' }); }
    return key(secret, alg, 'verify').then(function (k) { return subtle().verify('HMAC', k, sig, utf8(d.signingInput)); }).then(function (v) { return { ok: true, valid: v }; });
  }
  function signHmac(header, payload, secret) {
    var h = Object.assign({ alg: 'HS256', typ: 'JWT' }, header), alg = h.alg;
    if (!HASH[alg]) return Promise.reject(new Error('Use HS256, HS384 or HS512'));
    var input = bytesToB64url(utf8(JSON.stringify(h))) + '.' + bytesToB64url(utf8(JSON.stringify(payload)));
    return key(secret, alg, 'sign').then(function (k) { return subtle().sign('HMAC', k, utf8(input)); }).then(function (s) { return input + '.' + bytesToB64url(new Uint8Array(s)); });
  }

  var ASYM = {
    RS256: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, RS384: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-384' }, RS512: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512' },
    PS256: { name: 'RSA-PSS', hash: 'SHA-256', saltLength: 32 }, PS384: { name: 'RSA-PSS', hash: 'SHA-384', saltLength: 48 }, PS512: { name: 'RSA-PSS', hash: 'SHA-512', saltLength: 64 },
    ES256: { name: 'ECDSA', hash: 'SHA-256', namedCurve: 'P-256' }, ES384: { name: 'ECDSA', hash: 'SHA-384', namedCurve: 'P-384' }, ES512: { name: 'ECDSA', hash: 'SHA-512', namedCurve: 'P-521' }
  };
  function pemBytes(pem) {
    var m = /-----BEGIN ([A-Z ]+)-----([\s\S]+?)-----END \1-----/.exec(pem);
    if (!m) return null;
    if (m[1] !== 'PUBLIC KEY') throw new Error(m[1] === 'RSA PUBLIC KEY' ? 'This is an old "RSA PUBLIC KEY" PEM. Convert it to "PUBLIC KEY" (SPKI), for example with: openssl rsa -RSAPublicKey_in -in key.pem -pubout' : 'Paste a public key (-----BEGIN PUBLIC KEY-----), never a private key or certificate.');
    var b = m[2].replace(/\s+/g, ''), bin = atob(b), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  /** Pick the key from a JWK, a JWKS ({keys: [...]}) by kid, or a PEM. */
  function readKey(keyText, header) {
    var t = String(keyText || '').trim();
    if (!t) throw new Error('Paste the public key (PEM or JWK).');
    if (t.charAt(0) === '{') {
      var j = JSON.parse(t);
      if (Array.isArray(j.keys)) {
        var list = j.keys.filter(function (k) { return !header.kid || k.kid === header.kid; });
        if (!list.length) throw new Error('No key in this JWKS has kid "' + header.kid + '".');
        j = list[0];
      }
      if (j.d || j.p) throw new Error('This JWK holds a private key. Paste only the public part.');
      return { format: 'jwk', data: j };
    }
    var b = pemBytes(t); if (!b) throw new Error('The key is not PEM or JSON.');
    return { format: 'spki', data: b };
  }
  /** Raw r||s ECDSA signature is what JWT uses and what Web Crypto expects. */
  function verifyAsym(token, keyText) {
    var d = decode(token); if (!d.ok) return Promise.resolve({ ok: false, message: d.message });
    var a = ASYM[d.header.alg]; if (!a) return Promise.resolve({ ok: false, message: 'Public-key check supports RS, PS and ES algorithms (this token uses ' + d.header.alg + ').' });
    if (!subtle()) return Promise.resolve({ ok: false, message: 'Web Crypto is not available (open the page over https).' });
    var k; try { k = readKey(keyText, d.header); } catch (e) { return Promise.resolve({ ok: false, message: e.message }); }
    var imp = { name: a.name, hash: a.hash }; if (a.namedCurve) imp.namedCurve = a.namedCurve;
    var ver = { name: a.name }; if (a.saltLength) ver.saltLength = a.saltLength; if (a.name === 'ECDSA') ver.hash = a.hash;
    var sig; try { sig = b64urlToBytes(d.signature); } catch (e) { return Promise.resolve({ ok: false, message: 'Signature is not base64url.' }); }
    var data = k.format === 'jwk' ? Object.assign({}, k.data) : k.data;
    if (k.format === 'jwk') { delete data.alg; delete data.use; delete data.key_ops; }
    return subtle().importKey(k.format, data, imp, false, ['verify'])
      .then(function (key) { return subtle().verify(ver, key, sig, utf8(d.signingInput)); })
      .then(function (v) { return { ok: true, valid: v }; }, function (e) { return { ok: false, message: 'Could not use this key with ' + d.header.alg + ': ' + (e && e.message || e) }; });
  }
  /** Compare iss and aud with what you expect. */
  function expect(payload, want) {
    var out = [];
    if (want.iss) out.push({ claim: 'iss', pass: payload.iss === want.iss, text: payload.iss === want.iss ? 'Issuer matches.' : 'Issuer is ' + JSON.stringify(payload.iss) + ', expected ' + JSON.stringify(want.iss) + '.' });
    if (want.aud) { var aud = Array.isArray(payload.aud) ? payload.aud : payload.aud == null ? [] : [payload.aud], ok = aud.indexOf(want.aud) >= 0; out.push({ claim: 'aud', pass: ok, text: ok ? 'Audience includes ' + JSON.stringify(want.aud) + '.' : 'Audience is ' + JSON.stringify(payload.aud) + ', expected ' + JSON.stringify(want.aud) + '.' }); }
    return out;
  }
  /** Advice on an HMAC secret. */
  function secretAdvice(secret, alg) {
    var bytes = utf8(String(secret || '')).length, need = { HS256: 32, HS384: 48, HS512: 64 }[alg] || 32;
    if (!bytes) return null;
    if (bytes < need) return 'This secret is ' + bytes + ' bytes. ' + alg + ' should use at least ' + need + ' random bytes, or it can be guessed offline.';
    if (/^(secret|password|changeme|your-256-bit-secret|test|123456)/i.test(secret)) return 'This looks like a sample or common secret. Use a long random one in production.';
    return null;
  }
  /** Claims that look like personal or secret data. Anyone holding the token can read them. */
  function privacyScan(payload) {
    var hits = [];
    (function walk(o, path) {
      Object.keys(o || {}).forEach(function (k) {
        var v = o[k], p = path ? path + '.' + k : k;
        if (/pass(word)?|secret|pwd|pin|cvv|card|iban|ssn|national.?id|civil.?id|token/i.test(k)) hits.push(p + ' (the name suggests a secret)');
        else if (typeof v === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) hits.push(p + ' (an email address)');
        else if (typeof v === 'string' && /^\+?\d[\d\s-]{7,}$/.test(v)) hits.push(p + ' (a phone number)');
        if (v && typeof v === 'object' && !Array.isArray(v)) walk(v, p);
      });
    })(payload, '');
    return hits;
  }

  return { verifyAsym: verifyAsym, readKey: readKey, expect: expect, secretAdvice: secretAdvice, privacyScan: privacyScan, ASYM: ASYM, decode: decode, check: check, verifyHmac: verifyHmac, signHmac: signHmac, CLAIMS: CLAIMS, b64urlToBytes: b64urlToBytes, bytesToB64url: bytesToB64url };
});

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
  return { decode: decode, check: check, verifyHmac: verifyHmac, signHmac: signHmac, CLAIMS: CLAIMS, b64urlToBytes: b64urlToBytes, bytesToB64url: bytesToB64url };
});

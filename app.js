(function () {
  'use strict';
  var J = window.JWT, $ = function (id) { return document.getElementById(id); };
  var SAMPLE = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function when(sec) { return new Date(sec * 1000).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'medium' }) + ' (your time)'; }
  var timer = null, last = null;
  function tick() {
    if (!last || typeof last.payload.exp !== 'number') { $('countdown').textContent = ''; return; }
    var left = last.payload.exp - Math.floor(Date.now() / 1000);
    if (left <= 0) { $('countdown').textContent = 'This token has expired.'; return; }
    var h = Math.floor(left / 3600), m = Math.floor(left % 3600 / 60), sec = left % 60;
    $('countdown').textContent = 'Time left: ' + (h ? h + 'h ' : '') + m + 'm ' + sec + 's';
  }
  function expectations() {
    var ul = $('expect'); ul.textContent = ''; if (!last) return;
    J.expect(last.payload, { iss: $('wantIss').value.trim(), aud: $('wantAud').value.trim() }).forEach(function (x) { ul.appendChild(el('li', x.pass ? 'ok' : 'error', (x.pass ? '✔ ' : '✘ ') + x.text)); });
  }
  function advice() { var a = last && J.secretAdvice($('secret').value, last.header.alg); $('advice').textContent = a || ''; }
  function render() {
    var d = J.decode($('token').value), box = $('colored'); box.textContent = ''; $('vres').textContent = '';
    last = d.ok ? d : null; $('pres').textContent = ''; $('privacy').textContent = ''; clearInterval(timer); tick(); expectations(); advice();
    ['header', 'payload', 'claims', 'notes'].forEach(function (id) { $(id).textContent = ''; }); $('status').textContent = ''; $('status').className = 'badge';
    if (!$('token').value.trim()) { $('err').hidden = true; return; }
    if (!d.ok) { $('err').textContent = d.message; $('err').hidden = false; return; }
    $('err').hidden = true;
    ['h', 'p', 's'].forEach(function (c, i) { box.appendChild(el('span', c, d.parts[i])); if (i < 2) box.appendChild(document.createTextNode('.')); });
    $('header').textContent = JSON.stringify(d.header, null, 2); $('payload').textContent = JSON.stringify(d.payload, null, 2);
    var c = J.check(d, Math.floor(Date.now() / 1000), Number($('leeway').value) || 0);
    tick(); timer = setInterval(tick, 1000); expectations(); advice();
    J.privacyScan(d.payload).forEach(function (x) { $('privacy').appendChild(el('li', null, 'Anyone holding this token can read ' + x + '.')); });
    var label = { valid: 'Time claims OK', expired: 'Expired', 'not-yet': 'Not valid yet', warning: 'Unsigned token' }[c.status];
    $('status').textContent = label; $('status').className = 'badge ' + c.status;
    c.notes.forEach(function (n) { $('notes').appendChild(el('li', null, n)); });
    Object.keys(d.payload).forEach(function (k) {
      var v = d.payload[k], tr = el('tr');
      tr.appendChild(el('td', null, (J.CLAIMS[k] ? J.CLAIMS[k] + ' ' : '') + '(' + k + ')'));
      tr.appendChild(el('td', null, (k === 'exp' || k === 'iat' || k === 'nbf') && typeof v === 'number' ? v + ' → ' + when(v) : typeof v === 'object' ? JSON.stringify(v) : String(v)));
      $('claims').appendChild(tr);
    });
  }
  $('verify').addEventListener('click', function () {
    $('vres').textContent = 'Checking…';
    J.verifyHmac($('token').value, $('secret').value).then(function (r) {
      $('vres').textContent = !r.ok ? r.message : r.valid ? '✔ Signature is valid for this secret.' : '✘ Signature does not match this secret.';
      $('vres').className = r.ok && r.valid ? 'badge valid' : 'badge bad';
    });
  });
  $('verifyPub').addEventListener('click', function () {
    $('pres').textContent = 'Checking…'; $('pres').className = '';
    J.verifyAsym($('token').value, $('pubkey').value).then(function (r) {
      $('pres').textContent = !r.ok ? r.message : r.valid ? '✔ Signature is valid for this public key.' : '✘ Signature does not match this public key.';
      $('pres').className = r.ok && r.valid ? 'badge valid' : 'badge bad';
    });
  });
  $('copyPayload').addEventListener('click', function () { if (last && navigator.clipboard) navigator.clipboard.writeText(JSON.stringify(last.payload, null, 2)); });
  ['wantIss', 'wantAud'].forEach(function (id) { $(id).addEventListener('input', expectations); });
  $('leeway').addEventListener('input', render);
  $('secret').addEventListener('input', advice);
  $('make').addEventListener('click', function () {
    var p; try { p = JSON.parse($('newPayload').value); } catch (e) { $('err').textContent = 'Payload is not valid JSON: ' + e.message; $('err').hidden = false; return; }
    var now = Math.floor(Date.now() / 1000); p.iat = now; p.exp = now + 60 * (Number($('newMins').value) || 60);
    J.signHmac({ alg: $('newAlg').value }, p, $('newSecret').value).then(function (t) { $('token').value = t; $('secret').value = $('newSecret').value; render(); window.scrollTo(0, 0); });
  });
  $('sample').addEventListener('click', function () { $('token').value = SAMPLE; $('secret').value = 'your-256-bit-secret'; render(); });
  $('clear').addEventListener('click', function () { $('token').value = ''; $('secret').value = ''; render(); });
  $('token').addEventListener('input', render);
  render();
})();

# JWT Inspector

Decode a JSON Web Token, read its claims and expiry in plain words, and check an HMAC signature. Everything runs in your browser with Web Crypto: the token and secret are never sent anywhere.

**Live demo:** https://itsmefaijas.github.io/jwt-inspector/

## Features

- Paste a token (with or without `Bearer `); colour-coded header, payload and signature
- Pretty header and payload, claims table with names and readable dates for `exp`, `iat`, `nbf`
- Status: valid, expired, not yet valid, or unsigned (`alg: none` warning); lifetime and clock-skew hints
- Verify HS256, HS384 and HS512 signatures with a secret
- Make a test token with your own payload, algorithm, lifetime and secret
- Spots encrypted JWE tokens and explains why they can't be read

## Use it in code

```js
const JWT = require('./jwt.js');      // Node 18+ (global Web Crypto)
JWT.decode(token);                     // { ok, header, payload, signature }
await JWT.verifyHmac(token, secret);   // { ok: true, valid: true }
await JWT.signHmac({ alg: 'HS256' }, { sub: '1' }, secret);
```

## Run locally

Open `index.html` (Web Crypto needs `https` or `localhost` in some browsers). Tests: `node --test`.

## Security note

Decoding is not verifying: anyone can read a JWT's payload. Don't trust claims until the signature is checked on your server.

## License

MIT © Faijas Thacharakkal

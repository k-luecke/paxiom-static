'use strict';
// Auto-generated from src/witness.mjs by scripts/build-cjs.mjs — do not edit directly.
// Zero-dependency Offline Client Verifier for Paxiom Delivery Witness Tokens (paxiom.witness.v0).
// Pure Web-Standard module: ZERO `node:*` imports and ZERO `Buffer` references.
// Runs identically in Node.js >= 18, Cloudflare Workers, Deno, Bun, and modern browsers.

const { canonicalize, MAX_DEPTH } = require('./canonicalize.cjs');
const { isByteArray, asUint8Array, utf8ToBytes, bytesToHex, bytesToBase64, base64ToBytes, bytesToBase64Url, strictDecodeBase64Bytes, decodeFlexibleBase64JsonObject } = require('./bytes.cjs');

const WITNESS_VERSION = 'paxiom.witness.v0';
const MAX_WITNESS_TOKEN_CHARS = 32 * 1024;
const DEFAULT_MAX_WITNESS_AGE_MS = 24 * 60 * 60 * 1000; // 24 hours
const DEFAULT_MAX_WITNESS_CLOCK_SKEW_MS = 30_000; // 30 seconds
const ALLOWED_WITNESS_METHODS = Object.freeze(['GET', 'POST']);

const WITNESS_SCHEMA = Object.freeze({
  $schema: 'http://json-schema.org/draft-07/schema#',
  $id: 'https://paxiom.org/standards/receipts/v0/paxiom.witness.v0.schema.json',
  title: 'Paxiom Delivery Witness Token v0',
  description:
    'Ed25519-signed delivery witness attestation issued by a trusted Paxiom gateway relay binding HTTP request metadata, raw delivered response bytes digest, and seller receiptHash.',
  type: 'object',
  additionalProperties: false,
  required: ['witnessVersion', 'payload', 'signature'],
  properties: {
    witnessVersion: { type: 'string', const: 'paxiom.witness.v0' },
    payload: {
      type: 'object',
      additionalProperties: false,
      required: ['witnessId', 'observedAt', 'request', 'response', 'receiptHash', 'witness'],
      properties: {
        witnessId: { type: 'string', minLength: 1 },
        observedAt: { type: 'string', format: 'date-time' },
        request: {
          type: 'object',
          additionalProperties: false,
          required: ['method', 'url', 'requestBodySha256'],
          properties: {
            method: { type: 'string', enum: ['GET', 'POST'] },
            url: { type: 'string', minLength: 8 },
            requestBodySha256: {
              oneOf: [{ type: 'string', pattern: '^0x[0-9a-f]{64}$' }, { type: 'null' }]
            }
          }
        },
        response: {
          type: 'object',
          additionalProperties: false,
          required: ['status', 'contentType', 'byteLength', 'bodySha256'],
          properties: {
            status: { type: 'integer', minimum: 100, maximum: 599 },
            contentType: { oneOf: [{ type: 'string' }, { type: 'null' }] },
            byteLength: { type: 'integer', minimum: 0 },
            bodySha256: { type: 'string', pattern: '^0x[0-9a-f]{64}$' }
          }
        },
        receiptHash: {
          oneOf: [{ type: 'string', pattern: '^0x[0-9a-f]{64}$' }, { type: 'null' }]
        },
        witness: {
          type: 'object',
          additionalProperties: false,
          required: ['name', 'keyId'],
          properties: {
            name: { type: 'string', minLength: 1 },
            uri: { type: 'string', minLength: 1 },
            keyId: { type: 'string', minLength: 1 }
          }
        }
      }
    },
    signature: {
      type: 'object',
      additionalProperties: false,
      required: ['algorithm', 'keyId', 'publicKey', 'value'],
      properties: {
        algorithm: { type: 'string', const: 'ed25519' },
        keyId: { type: 'string', minLength: 1 },
        publicKey: { type: 'string', minLength: 40 },
        value: { type: 'string', minLength: 80 }
      }
    }
  }
});

const SHA256_HEX_RE = /^0x[0-9a-f]{64}$/;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

function getWebCrypto(explicitCrypto) {
  const c = explicitCrypto || globalThis.crypto || require('node:crypto').webcrypto;
  if (!c || !c.subtle) {
    throw new TypeError('WebCrypto globalThis.crypto.subtle is required for async verifyDeliveryWitness');
  }
  return c;
}

// ─── Pure-JS Synchronous SHA-256 (Zero Deps) ───

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function rotr32(x, n) {
  return (x >>> n) | (x << (32 - n));
}

function sha256HexSync(inputBytes) {
  const msg = asUint8Array(inputBytes);
  const bitLen = msg.length * 8;
  const padZeroes = (56 - ((msg.length + 1) % 64) + 64) % 64;
  const totalLen = msg.length + 1 + padZeroes + 8;
  const buf = new Uint8Array(totalLen);
  buf.set(msg, 0);
  buf[msg.length] = 0x80;
  const hiBits = Math.floor(bitLen / 0x100000000);
  const loBits = bitLen >>> 0;
  buf[totalLen - 8] = (hiBits >>> 24) & 0xff;
  buf[totalLen - 7] = (hiBits >>> 16) & 0xff;
  buf[totalLen - 6] = (hiBits >>> 8) & 0xff;
  buf[totalLen - 5] = hiBits & 0xff;
  buf[totalLen - 4] = (loBits >>> 24) & 0xff;
  buf[totalLen - 3] = (loBits >>> 16) & 0xff;
  buf[totalLen - 2] = (loBits >>> 8) & 0xff;
  buf[totalLen - 1] = loBits & 0xff;

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let off = 0; off < totalLen; off += 64) {
    for (let i = 0; i < 16; i++) {
      const base = off + i * 4;
      w[i] =
        ((buf[base] << 24) | (buf[base + 1] << 16) | (buf[base + 2] << 8) | buf[base + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) | 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) | 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) | 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i++) {
    const v = hs[i];
    out[i * 4] = (v >>> 24) & 0xff;
    out[i * 4 + 1] = (v >>> 16) & 0xff;
    out[i * 4 + 2] = (v >>> 8) & 0xff;
    out[i * 4 + 3] = v & 0xff;
  }
  return '0x' + bytesToHex(out);
}

// ─── Pure-BigInt SHA-512 & RFC 8032 Ed25519 Verifier (Zero Deps, Synchronous) ───

const SHA512_K = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n
];

const MASK64 = 0xffffffffffffffffn;

function rotr64(x, n) {
  return ((x >> n) | (x << (64n - n))) & MASK64;
}

function sha512Bytes(msg) {
  const bitLen = BigInt(msg.length) * 8n;
  const padZeroes = (112 - ((msg.length + 1) % 128) + 128) % 128;
  const totalLen = msg.length + 1 + padZeroes + 16;
  const buf = new Uint8Array(totalLen);
  buf.set(msg, 0);
  buf[msg.length] = 0x80;
  let bl = bitLen;
  for (let i = totalLen - 1; i >= totalLen - 16; i--) {
    buf[i] = Number(bl & 0xffn);
    bl >>= 8n;
  }

  let h0 = 0x6a09e667f3bcc908n;
  let h1 = 0xbb67ae8584caa73bn;
  let h2 = 0x3c6ef372fe94f82bn;
  let h3 = 0xa54ff53a5f1d36f1n;
  let h4 = 0x510e527fade682d1n;
  let h5 = 0x9b05688c2b3e6c1fn;
  let h6 = 0x1f83d9abfb41bd6bn;
  let h7 = 0x5be0cd19137e2179n;

  const w = new Array(80);
  for (let off = 0; off < totalLen; off += 128) {
    for (let i = 0; i < 16; i++) {
      let val = 0n;
      const base = off + i * 8;
      for (let b = 0; b < 8; b++) {
        val = (val << 8n) | BigInt(buf[base + b]);
      }
      w[i] = val;
    }
    for (let i = 16; i < 80; i++) {
      const s0 = rotr64(w[i - 15], 1n) ^ rotr64(w[i - 15], 8n) ^ (w[i - 15] >> 7n);
      const s1 = rotr64(w[i - 2], 19n) ^ rotr64(w[i - 2], 61n) ^ (w[i - 2] >> 6n);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
    }

    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 80; i++) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
      const ch = (e & f) ^ ((~e & MASK64) & g);
      const temp1 = (h + S1 + ch + SHA512_K[i] + w[i]) & MASK64;
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) & MASK64;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) & MASK64;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & MASK64;
    }

    h0 = (h0 + a) & MASK64;
    h1 = (h1 + b) & MASK64;
    h2 = (h2 + c) & MASK64;
    h3 = (h3 + d) & MASK64;
    h4 = (h4 + e) & MASK64;
    h5 = (h5 + f) & MASK64;
    h6 = (h6 + g) & MASK64;
    h7 = (h7 + h) & MASK64;
  }

  const out = new Uint8Array(64);
  const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i++) {
    let v = hs[i];
    for (let b = 7; b >= 0; b--) {
      out[i * 8 + b] = Number(v & 0xffn);
      v >>= 8n;
    }
  }
  return out;
}

const ED_P = (1n << 255n) - 19n;
const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;

function modP(x) {
  const r = x % ED_P;
  return r < 0n ? r + ED_P : r;
}

function modPowP(base, exp) {
  let res = 1n;
  let b = modP(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % ED_P;
    b = (b * b) % ED_P;
    e >>= 1n;
  }
  return res;
}

const ED_D = modP(-121665n * modPowP(121666n, ED_P - 2n));
const ED_I = modPowP(2n, (ED_P - 1n) / 4n);

function recoverX(y, sign) {
  if (y >= ED_P) return null;
  const y2 = (y * y) % ED_P;
  const x2 = modP((y2 - 1n) * modPowP(modP(ED_D * y2 + 1n), ED_P - 2n));
  if (x2 === 0n) return sign === 0n ? 0n : null;
  let x = modPowP(x2, (ED_P + 3n) / 8n);
  if (modP(x * x - x2) !== 0n) x = (x * ED_I) % ED_P;
  if (modP(x * x - x2) !== 0n) return null;
  if ((x & 1n) !== sign) x = ED_P - x;
  return x;
}

const ED_BY = modP(4n * modPowP(5n, ED_P - 2n));
const ED_BX = recoverX(ED_BY, 0n);
const ED_BASE = [ED_BX, ED_BY, 1n, (ED_BX * ED_BY) % ED_P];
const ED_IDENT = [0n, 1n, 1n, 0n];

function ptAdd(p1, p2) {
  const [x1, y1, z1, t1] = p1;
  const [x2, y2, z2, t2] = p2;
  const a = modP((y1 - x1) * (y2 - x2));
  const b = modP((y1 + x1) * (y2 + x2));
  const c = modP(t1 * 2n * ED_D * t2);
  const d = modP(z1 * 2n * z2);
  const e = modP(b - a);
  const f = modP(d - c);
  const g = modP(d + c);
  const h = modP(b + a);
  return [(e * f) % ED_P, (g * h) % ED_P, (f * g) % ED_P, (e * h) % ED_P];
}

function ptDouble(p1) {
  const [x1, y1, z1] = p1;
  const a = (x1 * x1) % ED_P;
  const b = (y1 * y1) % ED_P;
  const c = modP(2n * z1 * z1);
  const h = modP(a + b);
  const xy = modP(x1 + y1);
  const e = modP(h - ((xy * xy) % ED_P));
  const g = modP(a - b);
  const f = modP(c + g);
  return [(e * f) % ED_P, (g * h) % ED_P, (f * g) % ED_P, (e * h) % ED_P];
}

function ptMul(k, pt) {
  let res = ED_IDENT;
  let add = pt;
  let n = k;
  while (n > 0n) {
    if (n & 1n) res = ptAdd(res, add);
    add = ptDouble(add);
    n >>= 1n;
  }
  return res;
}

function bytesLEToBigInt(bytes) {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

function ptEncode(pt) {
  const [x, y, z] = pt;
  const zi = modPowP(z, ED_P - 2n);
  const xp = (x * zi) % ED_P;
  const yp = (y * zi) % ED_P;
  let packed = yp | ((xp & 1n) << 255n);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(packed & 0xffn);
    packed >>= 8n;
  }
  return out;
}

function ptDecodeCanonical(enc) {
  if (!(enc instanceof Uint8Array) || enc.length !== 32) return null;
  const unpacked = bytesLEToBigInt(enc);
  const sign = (unpacked >> 255n) & 1n;
  const y = unpacked & ((1n << 255n) - 1n);
  if (y >= ED_P) return null;
  const x = recoverX(y, sign);
  if (x === null) return null;
  const pt = [x, y, 1n, (x * y) % ED_P];
  const re = ptEncode(pt);
  for (let i = 0; i < 32; i++) {
    if (re[i] !== enc[i]) return null;
  }
  return pt;
}

function verifyEd25519PureSync(pubBytes, msgBytes, sigBytes) {
  if (!(pubBytes instanceof Uint8Array) || pubBytes.length !== 32) return false;
  if (!(sigBytes instanceof Uint8Array) || sigBytes.length !== 64) return false;
  const s = bytesLEToBigInt(sigBytes.subarray(32, 64));
  if (s >= ED_L) return false;
  const aPt = ptDecodeCanonical(pubBytes);
  const rBytes = sigBytes.subarray(0, 32);
  const rPt = ptDecodeCanonical(rBytes);
  if (!aPt || !rPt) return false;

  const hInput = new Uint8Array(64 + msgBytes.length);
  hInput.set(rBytes, 0);
  hInput.set(pubBytes, 32);
  hInput.set(msgBytes, 64);
  const k = bytesLEToBigInt(sha512Bytes(hInput)) % ED_L;

  const lhs = ptMul(s, ED_BASE);
  const negA = [modP(-aPt[0]), aPt[1], aPt[2], modP(-aPt[3])];
  const check = ptEncode(ptAdd(lhs, ptMul(k, negA)));
  for (let i = 0; i < 32; i++) {
    if (check[i] !== rBytes[i]) return false;
  }
  return true;
}

// ─── Wire Helpers & Structural Validation ───

function tryStrictDecodeBase64Bytes(value, expectedLen) {
  try {
    return strictDecodeBase64Bytes(value, expectedLen, 'base64');
  } catch {
    return null;
  }
}

function parseRfc3339Ms(str) {
  if (typeof str !== 'string' || !RFC3339_RE.test(str)) return null;
  const ms = Date.parse(str);
  return Number.isFinite(ms) ? ms : null;
}

function checkDepth(val, depth = 0) {
  if (depth > MAX_DEPTH) return false;
  if (!val || typeof val !== 'object') return true;
  if (Array.isArray(val)) {
    for (const item of val) if (!checkDepth(item, depth + 1)) return false;
    return true;
  }
  for (const k of Object.keys(val)) {
    if (!checkDepth(val[k], depth + 1)) return false;
  }
  return true;
}

function encodeWitnessToken(witness) {
  if (!witness || typeof witness !== 'object' || Array.isArray(witness)) {
    throw new TypeError('witness must be an object');
  }
  return bytesToBase64Url(utf8ToBytes(JSON.stringify(witness)));
}

function decodeWitnessToken(rawToken) {
  if (typeof rawToken !== 'string') return null;
  const trimmed = rawToken.trim();
  if (!trimmed || trimmed.length > MAX_WITNESS_TOKEN_CHARS) return null;
  return decodeFlexibleBase64JsonObject(trimmed);
}

function validateWitnessSchema(wit) {
  const errors = [];
  if (!wit || typeof wit !== 'object' || Array.isArray(wit)) {
    return { valid: false, errors: ['Witness must be a JSON object'] };
  }
  if (!checkDepth(wit)) {
    return { valid: false, errors: ['Witness exceeds maximum nesting depth'] };
  }
  const allowedTop = new Set(['witnessVersion', 'payload', 'signature']);
  for (const k of Object.keys(wit)) {
    if (!allowedTop.has(k)) errors.push(`Unexpected top-level field: ${k}`);
  }
  if (wit.witnessVersion !== WITNESS_VERSION) {
    return {
      valid: false,
      unsupportedFormat: true,
      errors: [`Unsupported witnessVersion: ${String(wit.witnessVersion)}`]
    };
  }

  const p = wit.payload;
  if (!p || typeof p !== 'object' || Array.isArray(p)) {
    errors.push('payload must be an object');
  } else {
    const allowedPayload = new Set([
      'witnessId',
      'observedAt',
      'request',
      'response',
      'receiptHash',
      'witness'
    ]);
    for (const k of Object.keys(p)) {
      if (!allowedPayload.has(k)) errors.push(`Unexpected payload field: ${k}`);
    }
    if (typeof p.witnessId !== 'string' || !p.witnessId.trim()) {
      errors.push('payload.witnessId required');
    }
    if (parseRfc3339Ms(p.observedAt) === null) {
      errors.push('payload.observedAt must be RFC 3339 date-time');
    }

    const req = p.request;
    if (!req || typeof req !== 'object' || Array.isArray(req)) {
      errors.push('payload.request must be an object');
    } else {
      const allowedReq = new Set(['method', 'url', 'requestBodySha256']);
      for (const k of Object.keys(req)) {
        if (!allowedReq.has(k)) errors.push(`Unexpected payload.request field: ${k}`);
      }
      if (!ALLOWED_WITNESS_METHODS.includes(req.method)) {
        errors.push(`payload.request.method must be one of ${ALLOWED_WITNESS_METHODS.join(', ')}`);
      }
      if (typeof req.url !== 'string' || req.url.trim().length < 8) {
        errors.push('payload.request.url must be a non-empty URL string');
      }
      if (
        req.requestBodySha256 !== null &&
        (typeof req.requestBodySha256 !== 'string' || !SHA256_HEX_RE.test(req.requestBodySha256))
      ) {
        errors.push('payload.request.requestBodySha256 must be lowercase 0x sha256 hex or null');
      }
    }

    const res = p.response;
    if (!res || typeof res !== 'object' || Array.isArray(res)) {
      errors.push('payload.response must be an object');
    } else {
      const allowedRes = new Set(['status', 'contentType', 'byteLength', 'bodySha256']);
      for (const k of Object.keys(res)) {
        if (!allowedRes.has(k)) errors.push(`Unexpected payload.response field: ${k}`);
      }
      if (!Number.isInteger(res.status) || res.status < 100 || res.status > 599) {
        errors.push('payload.response.status must be an integer in [100, 599]');
      }
      if (res.contentType !== null && typeof res.contentType !== 'string') {
        errors.push('payload.response.contentType must be a string or null');
      }
      if (!Number.isInteger(res.byteLength) || res.byteLength < 0) {
        errors.push('payload.response.byteLength must be a non-negative integer');
      }
      if (typeof res.bodySha256 !== 'string' || !SHA256_HEX_RE.test(res.bodySha256)) {
        errors.push('payload.response.bodySha256 must be lowercase 0x sha256 hex');
      }
    }

    if (p.receiptHash !== null && (typeof p.receiptHash !== 'string' || !SHA256_HEX_RE.test(p.receiptHash))) {
      errors.push('payload.receiptHash must be lowercase 0x sha256 hex or null');
    }

    const w = p.witness;
    if (!w || typeof w !== 'object' || Array.isArray(w)) {
      errors.push('payload.witness must be an object');
    } else {
      const allowedWit = new Set(['name', 'uri', 'keyId']);
      for (const k of Object.keys(w)) {
        if (!allowedWit.has(k)) errors.push(`Unexpected payload.witness field: ${k}`);
      }
      if (typeof w.name !== 'string' || !w.name.trim()) errors.push('payload.witness.name required');
      if (typeof w.keyId !== 'string' || !w.keyId.trim()) errors.push('payload.witness.keyId required');
      if (w.uri !== undefined && (typeof w.uri !== 'string' || !w.uri.trim())) {
        errors.push('payload.witness.uri must be a non-empty string');
      }
    }
  }

  const sig = wit.signature;
  if (!sig || typeof sig !== 'object' || Array.isArray(sig)) {
    errors.push('signature must be an object');
  } else {
    const allowedSig = new Set(['algorithm', 'keyId', 'publicKey', 'value']);
    for (const k of Object.keys(sig)) {
      if (!allowedSig.has(k)) errors.push(`Unexpected signature field: ${k}`);
    }
    if (sig.algorithm !== 'ed25519') errors.push('signature.algorithm must be ed25519');
    if (typeof sig.keyId !== 'string' || !sig.keyId.trim()) errors.push('signature.keyId required');
    if (typeof sig.publicKey !== 'string' || sig.publicKey.length < 40) errors.push('signature.publicKey invalid');
    if (typeof sig.value !== 'string' || sig.value.length < 80) errors.push('signature.value invalid');
    if (p && p.witness && typeof p.witness.keyId === 'string' && sig.keyId !== p.witness.keyId) {
      errors.push('signature.keyId must match payload.witness.keyId');
    }
  }

  return { valid: errors.length === 0, errors };
}

function normalizeTrustedWitnessKeySet(trustedWitnessPublicKeys) {
  if (trustedWitnessPublicKeys === undefined || trustedWitnessPublicKeys === null) return null;
  const set = new Set();
  for (const raw of trustedWitnessPublicKeys) {
    if (typeof raw !== 'string') continue;
    const dec = tryStrictDecodeBase64Bytes(raw.trim(), 32);
    if (dec) set.add(bytesToBase64(dec));
  }
  return set;
}

function resolveBodyBytesInput(options) {
  if (options.expectedBodyBytes !== undefined && options.expectedBodyBytes !== null) {
    if (typeof options.expectedBodyBytes === 'string') {
      return utf8ToBytes(options.expectedBodyBytes);
    }
    if (isByteArray(options.expectedBodyBytes) || options.expectedBodyBytes instanceof ArrayBuffer) {
      return asUint8Array(options.expectedBodyBytes);
    }
    return null;
  }
  if (options.observedBodyBase64 !== undefined && options.observedBodyBase64 !== null) {
    if (typeof options.observedBodyBase64 !== 'string') return null;
    try {
      return base64ToBytes(options.observedBodyBase64.trim());
    } catch {
      return null;
    }
  }
  return undefined;
}

function evaluatePreCryptoWitnessChecks(tokenOrObject, options = {}) {
  const {
    trustedWitnessPublicKeys,
    expectedReceiptHash,
    expectedBodySha256,
    expectedUrl,
    expectedMethod,
    maxAgeMs = DEFAULT_MAX_WITNESS_AGE_MS,
    maxClockSkewMs = DEFAULT_MAX_WITNESS_CLOCK_SKEW_MS,
    nowMs = Date.now()
  } = options;

  let wit = tokenOrObject;
  if (typeof tokenOrObject === 'string') {
    wit = decodeWitnessToken(tokenOrObject);
    if (!wit) {
      return {
        done: true,
        result: {
          valid: false,
          code: 'malformed_witness',
          reason: 'Witness token could not be decoded as base64/base64url JSON.',
          witness: null
        }
      };
    }
  }

  const sch = validateWitnessSchema(wit);
  if (!sch.valid) {
    return {
      done: true,
      result: {
        valid: false,
        code: 'malformed_witness',
        reason: sch.errors.join('; '),
        witness: null
      }
    };
  }

  const pubBytes = tryStrictDecodeBase64Bytes(wit.signature.publicKey, 32);
  const sigBytes = tryStrictDecodeBase64Bytes(wit.signature.value, 64);
  if (!pubBytes || !sigBytes) {
    return {
      done: true,
      result: {
        valid: false,
        code: 'invalid_witness_signature',
        reason: 'Signature or publicKey is not canonical 32/64-byte base64.',
        witness: wit
      }
    };
  }

  const canonicalPubB64 = bytesToBase64(pubBytes);
  const trustedSet = normalizeTrustedWitnessKeySet(trustedWitnessPublicKeys);
  if (trustedSet !== null && !trustedSet.has(canonicalPubB64)) {
    return {
      done: true,
      result: {
        valid: false,
        code: 'untrusted_witness_key',
        reason: 'Witness signer publicKey is not in trustedWitnessPublicKeys.',
        witness: wit
      }
    };
  }

  const observedMs = parseRfc3339Ms(wit.payload.observedAt);
  if (observedMs > nowMs + maxClockSkewMs || nowMs - observedMs > maxAgeMs) {
    return {
      done: true,
      result: {
        valid: false,
        code: 'witness_expired',
        reason: `Witness observedAt (${wit.payload.observedAt}) is outside allowed freshness window.`,
        witness: wit
      }
    };
  }

  if (expectedReceiptHash !== undefined && expectedReceiptHash !== null) {
    const wantRcptHash = String(expectedReceiptHash).trim().toLowerCase();
    if (wit.payload.receiptHash !== wantRcptHash) {
      return {
        done: true,
        result: {
          valid: false,
          code: 'witness_receipt_mismatch',
          reason: `Witness receiptHash (${wit.payload.receiptHash}) does not match expected receiptHash (${wantRcptHash}).`,
          witness: wit
        }
      };
    }
  }

  if (expectedBodySha256 !== undefined && expectedBodySha256 !== null) {
    const wantBodyHash = String(expectedBodySha256).trim().toLowerCase();
    if (wit.payload.response.bodySha256 !== wantBodyHash) {
      return {
        done: true,
        result: {
          valid: false,
          code: 'witness_body_mismatch',
          reason: `Witness response.bodySha256 (${wit.payload.response.bodySha256}) does not match expected digest (${wantBodyHash}).`,
          witness: wit
        }
      };
    }
  }

  const bodyBytes = resolveBodyBytesInput(options);
  if (bodyBytes === null) {
    return {
      done: true,
      result: {
        valid: false,
        code: 'witness_body_mismatch',
        reason: 'Supplied expectedBodyBytes or observedBodyBase64 is malformed.',
        witness: wit
      }
    };
  }
  if (bodyBytes !== undefined) {
    const actualSha256 = sha256HexSync(bodyBytes);
    if (
      bodyBytes.byteLength !== wit.payload.response.byteLength ||
      actualSha256 !== wit.payload.response.bodySha256
    ) {
      return {
        done: true,
        result: {
          valid: false,
          code: 'witness_body_mismatch',
          reason: `Supplied body digest (${actualSha256}, ${bodyBytes.byteLength}B) does not match witness (${wit.payload.response.bodySha256}, ${wit.payload.response.byteLength}B).`,
          witness: wit
        }
      };
    }
  }

  if (expectedUrl !== undefined && expectedUrl !== null) {
    if (wit.payload.request.url !== String(expectedUrl).trim()) {
      return {
        done: true,
        result: {
          valid: false,
          code: 'witness_request_mismatch',
          reason: `Witness request.url (${wit.payload.request.url}) does not match expected URL (${expectedUrl}).`,
          witness: wit
        }
      };
    }
  }

  if (expectedMethod !== undefined && expectedMethod !== null) {
    const wantMethod = String(expectedMethod).trim().toUpperCase();
    if (wit.payload.request.method !== wantMethod) {
      return {
        done: true,
        result: {
          valid: false,
          code: 'witness_request_mismatch',
          reason: `Witness request.method (${wit.payload.request.method}) does not match expected method (${wantMethod}).`,
          witness: wit
        }
      };
    }
  }

  let msgBytes;
  try {
    msgBytes = utf8ToBytes(
      canonicalize({
        witnessVersion: wit.witnessVersion,
        payload: wit.payload
      })
    );
  } catch (err) {
    return {
      done: true,
      result: {
        valid: false,
        code: 'malformed_witness',
        reason: `Failed to canonicalize witness payload: ${(err && err.message) || err}`,
        witness: null
      }
    };
  }

  return {
    done: false,
    wit,
    pubBytes,
    sigBytes,
    msgBytes
  };
}

/**
 * Synchronous, zero-dependency offline verifier for `paxiom.witness.v0` delivery witness tokens.
 * Runs identically across Node >= 18, Cloudflare Workers, Deno, Bun, and modern browsers.
 */
function verifyDeliveryWitnessSync(tokenOrObject, options = {}) {
  const pre = evaluatePreCryptoWitnessChecks(tokenOrObject, options);
  if (pre.done) return pre.result;

  const sigOk = verifyEd25519PureSync(pre.pubBytes, pre.msgBytes, pre.sigBytes);
  if (!sigOk) {
    return {
      valid: false,
      code: 'invalid_witness_signature',
      reason: 'Ed25519 signature verification failed.',
      witness: pre.wit
    };
  }

  return {
    valid: true,
    code: 'verified',
    reason: `Verified Paxiom delivery witness ${pre.wit.payload.witnessId} for ${pre.wit.payload.request.method} ${pre.wit.payload.request.url} (status=${pre.wit.payload.response.status}, bytes=${pre.wit.payload.response.byteLength}).`,
    witness: pre.wit
  };
}

/**
 * Asynchronous WebCrypto-accelerated offline verifier for `paxiom.witness.v0` delivery witness tokens.
 */
async function verifyDeliveryWitness(tokenOrObject, options = {}) {
  const pre = evaluatePreCryptoWitnessChecks(tokenOrObject, options);
  if (pre.done) return pre.result;

  const s = bytesLEToBigInt(pre.sigBytes.subarray(32, 64));
  if (s >= ED_L || !ptDecodeCanonical(pre.pubBytes) || !ptDecodeCanonical(pre.sigBytes.subarray(0, 32))) {
    return {
      valid: false,
      code: 'invalid_witness_signature',
      reason: 'Ed25519 signature or publicKey failed RFC 8032 canonical encoding check.',
      witness: pre.wit
    };
  }

  let sigOk = false;
  try {
    const c = getWebCrypto(options.crypto);
    const key = await c.subtle.importKey('raw', pre.pubBytes, { name: 'Ed25519' }, false, ['verify']);
    sigOk = await c.subtle.verify({ name: 'Ed25519' }, key, pre.sigBytes, pre.msgBytes);
  } catch {
    sigOk = verifyEd25519PureSync(pre.pubBytes, pre.msgBytes, pre.sigBytes);
  }

  if (!sigOk) {
    return {
      valid: false,
      code: 'invalid_witness_signature',
      reason: 'Ed25519 signature verification failed.',
      witness: pre.wit
    };
  }

  return {
    valid: true,
    code: 'verified',
    reason: `Verified Paxiom delivery witness ${pre.wit.payload.witnessId} for ${pre.wit.payload.request.method} ${pre.wit.payload.request.url} (status=${pre.wit.payload.response.status}, bytes=${pre.wit.payload.response.byteLength}).`,
    witness: pre.wit
  };
}

exports.WITNESS_VERSION = WITNESS_VERSION;
exports.MAX_WITNESS_TOKEN_CHARS = MAX_WITNESS_TOKEN_CHARS;
exports.DEFAULT_MAX_WITNESS_AGE_MS = DEFAULT_MAX_WITNESS_AGE_MS;
exports.DEFAULT_MAX_WITNESS_CLOCK_SKEW_MS = DEFAULT_MAX_WITNESS_CLOCK_SKEW_MS;
exports.ALLOWED_WITNESS_METHODS = ALLOWED_WITNESS_METHODS;
exports.WITNESS_SCHEMA = WITNESS_SCHEMA;
exports.encodeWitnessToken = encodeWitnessToken;
exports.decodeWitnessToken = decodeWitnessToken;
exports.validateWitnessSchema = validateWitnessSchema;
exports.verifyDeliveryWitnessSync = verifyDeliveryWitnessSync;
exports.verifyDeliveryWitness = verifyDeliveryWitness;

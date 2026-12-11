'use strict';
// Auto-generated from src/attestation.mjs by scripts/build-cjs.mjs — do not edit directly.
// Zero-dependency Offline Client Verifier for Paxiom Rolling Trust Attestations (paxiom.attestation.v0).
// Pure Web-Standard module: ZERO `node:*` imports and ZERO `Buffer` references.
// Runs identically in Node.js >= 18, Cloudflare Workers, Deno, Bun, and modern browsers.
// NOTE: Certificate Authority signing & Sybil scoring are proprietary to Paxiom Authority and intentionally omitted.

const { canonicalize, MAX_DEPTH } = require('./canonicalize.cjs');
const { normalizePayToId } = require('./schema.cjs');
const { utf8ToBytes, bytesToBase64, bytesToBase64Url, strictDecodeBase64Bytes, decodeFlexibleBase64JsonObject } = require('./bytes.cjs');

const ATTESTATION_VERSION = 'paxiom.attestation.v0';
const PAXIOM_LIVE_ATTESTER_PUBLIC_KEY = 'hsRfDKd2AWxv0KwTs3gsDLMY7nPtVGky1Tc6NWgSxIY=';
const PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS = Object.freeze([PAXIOM_LIVE_ATTESTER_PUBLIC_KEY]);
const MAX_ATTESTATION_HEADER_CHARS = 16 * 1024;
const MAX_ATTESTATION_TTL_MS = 24 * 60 * 60 * 1000; // Hard 24h client ceiling (standard CA TTL is 1h)

const ALLOWED_ATTESTATION_TIERS = Object.freeze(['unverified', 'verified', 'bonded']);

const ATTESTATION_SCHEMA = Object.freeze({
  $schema: 'http://json-schema.org/draft-07/schema#',
  $id: 'https://paxiom.org/standards/receipts/v0/paxiom.attestation.v0.schema.json',
  title: 'Paxiom Rolling Trust Attestation v0',
  description:
    'Short-lived Ed25519 seller delivery & reputation certificate signed by a trusted Paxiom Certificate Authority for HTTP 402 (x402 / MPP) challenges and MCP tool discovery.',
  type: 'object',
  additionalProperties: false,
  required: ['attestationVersion', 'payload', 'signature'],
  properties: {
    attestationVersion: { type: 'string', const: 'paxiom.attestation.v0' },
    payload: {
      type: 'object',
      additionalProperties: false,
      required: [
        'attestationId',
        'origin',
        'payTo',
        'networks',
        'tier',
        'verifiedDeliveries30d',
        'uniquePayers30d',
        'organicScore',
        'fulfillmentBps',
        'bondedMaxPerCallAtomic',
        'issuedAt',
        'expiresAt'
      ],
      properties: {
        attestationId: { type: 'string', minLength: 1 },
        origin: { type: 'string', minLength: 8 },
        payTo: { type: 'string', minLength: 1 },
        networks: { type: 'array', minItems: 1, items: { type: 'string', minLength: 1 } },
        tier: { type: 'string', enum: ['unverified', 'verified', 'bonded'] },
        verifiedDeliveries30d: { type: 'integer', minimum: 0 },
        uniquePayers30d: { type: 'integer', minimum: 0 },
        organicScore: { type: 'integer', minimum: 0, maximum: 100 },
        fulfillmentBps: { type: 'integer', minimum: 0, maximum: 10000 },
        bondedMaxPerCallAtomic: { type: 'string', pattern: '^[0-9]+$' },
        issuedAt: { type: 'string', format: 'date-time' },
        expiresAt: { type: 'string', format: 'date-time' },
        attester: {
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

const DEC_UINT_RE = /^[0-9]+$/;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

function getWebCrypto(explicitCrypto) {
  const c = explicitCrypto || globalThis.crypto || require('node:crypto').webcrypto;
  if (!c || !c.subtle) {
    throw new TypeError('WebCrypto globalThis.crypto.subtle is required for async verifyTrustAttestation');
  }
  return c;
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

function normalizeAttestationOrigin(rawOrigin, { allowLoopbackHttp = false } = {}) {
  if (typeof rawOrigin !== 'string' || !rawOrigin.trim()) return null;
  let parsed;
  try {
    parsed = new URL(rawOrigin.trim());
  } catch {
    return null;
  }
  if (parsed.username || parsed.password) return null;
  if (parsed.pathname !== '/' || parsed.search || parsed.hash) {
    // Canonical origin must be scheme://host[:port] without path/query/fragment
    if (rawOrigin.trim().replace(/\/$/, '') !== parsed.origin) return null;
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const isLoop = host === '127.0.0.1' || host === 'localhost' || host === '::1';
  if (parsed.protocol !== 'https:' && !(allowLoopbackHttp && parsed.protocol === 'http:' && isLoop)) {
    return null;
  }
  return parsed.origin.toLowerCase();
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

function encodeAttestationHeader(attestation) {
  if (!attestation || typeof attestation !== 'object' || Array.isArray(attestation)) {
    throw new TypeError('attestation must be an object');
  }
  return bytesToBase64Url(utf8ToBytes(JSON.stringify(attestation)));
}

function decodeAttestationHeader(rawToken) {
  if (typeof rawToken !== 'string') return null;
  const trimmed = rawToken.trim();
  if (!trimmed || trimmed.length > MAX_ATTESTATION_HEADER_CHARS) return null;
  return decodeFlexibleBase64JsonObject(trimmed);
}

function validateAttestationSchema(att, { allowLoopbackHttp = false } = {}) {
  const errors = [];
  if (!att || typeof att !== 'object' || Array.isArray(att)) {
    return { valid: false, errors: ['Attestation must be a JSON object'] };
  }
  if (!checkDepth(att)) {
    return { valid: false, errors: ['Attestation exceeds maximum nesting depth'] };
  }
  const allowedTop = new Set(['attestationVersion', 'payload', 'signature']);
  for (const k of Object.keys(att)) {
    if (!allowedTop.has(k)) errors.push(`Unexpected top-level field: ${k}`);
  }
  if (att.attestationVersion !== ATTESTATION_VERSION) {
    return { valid: false, unsupportedFormat: true, errors: [`Unsupported attestationVersion: ${String(att.attestationVersion)}`] };
  }

  const p = att.payload;
  if (!p || typeof p !== 'object' || Array.isArray(p)) {
    errors.push('payload must be an object');
  } else {
    const allowedPayload = new Set([
      'attestationId',
      'origin',
      'payTo',
      'networks',
      'tier',
      'verifiedDeliveries30d',
      'uniquePayers30d',
      'organicScore',
      'fulfillmentBps',
      'bondedMaxPerCallAtomic',
      'issuedAt',
      'expiresAt',
      'attester'
    ]);
    for (const k of Object.keys(p)) {
      if (!allowedPayload.has(k)) errors.push(`Unexpected payload field: ${k}`);
    }
    if (typeof p.attestationId !== 'string' || !p.attestationId.trim()) errors.push('payload.attestationId required');
    if (!normalizeAttestationOrigin(p.origin, { allowLoopbackHttp: true })) {
      errors.push('payload.origin must be a canonical https:// origin');
    } else if (!allowLoopbackHttp && !normalizeAttestationOrigin(p.origin, { allowLoopbackHttp: false })) {
      errors.push('payload.origin uses loopback http:// while allowLoopbackHttp is false');
    }
    if (typeof p.payTo !== 'string' || !p.payTo.trim()) errors.push('payload.payTo required');
    if (!Array.isArray(p.networks) || p.networks.length === 0 || !p.networks.every((n) => typeof n === 'string' && n.trim().length > 0)) {
      errors.push('payload.networks must be a non-empty string array');
    }
    if (!ALLOWED_ATTESTATION_TIERS.includes(p.tier)) {
      errors.push(`payload.tier must be one of ${ALLOWED_ATTESTATION_TIERS.join(', ')}`);
    }
    if (!Number.isInteger(p.verifiedDeliveries30d) || p.verifiedDeliveries30d < 0) {
      errors.push('payload.verifiedDeliveries30d must be a non-negative integer');
    }
    if (!Number.isInteger(p.uniquePayers30d) || p.uniquePayers30d < 0) {
      errors.push('payload.uniquePayers30d must be a non-negative integer');
    }
    if (!Number.isInteger(p.organicScore) || p.organicScore < 0 || p.organicScore > 100) {
      errors.push('payload.organicScore must be an integer in [0, 100]');
    }
    if (!Number.isInteger(p.fulfillmentBps) || p.fulfillmentBps < 0 || p.fulfillmentBps > 10000) {
      errors.push('payload.fulfillmentBps must be an integer in [0, 10000]');
    }
    if (typeof p.bondedMaxPerCallAtomic !== 'string' || !DEC_UINT_RE.test(p.bondedMaxPerCallAtomic)) {
      errors.push('payload.bondedMaxPerCallAtomic must be a decimal integer string');
    }
    if (parseRfc3339Ms(p.issuedAt) === null) errors.push('payload.issuedAt must be RFC 3339 date-time');
    if (parseRfc3339Ms(p.expiresAt) === null) errors.push('payload.expiresAt must be RFC 3339 date-time');

    if (p.attester !== undefined) {
      if (!p.attester || typeof p.attester !== 'object' || Array.isArray(p.attester)) {
        errors.push('payload.attester must be an object');
      } else {
        const allowedAtt = new Set(['name', 'uri', 'keyId']);
        for (const k of Object.keys(p.attester)) {
          if (!allowedAtt.has(k)) errors.push(`Unexpected payload.attester field: ${k}`);
        }
        if (typeof p.attester.name !== 'string' || !p.attester.name.trim()) errors.push('payload.attester.name required');
        if (typeof p.attester.keyId !== 'string' || !p.attester.keyId.trim()) errors.push('payload.attester.keyId required');
        if (p.attester.uri !== undefined && (typeof p.attester.uri !== 'string' || !p.attester.uri.trim())) {
          errors.push('payload.attester.uri must be a non-empty string');
        }
      }
    }
  }

  const sig = att.signature;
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
    if (p && p.attester && typeof p.attester.keyId === 'string' && sig.keyId !== p.attester.keyId) {
      errors.push('signature.keyId must match payload.attester.keyId');
    }
  }

  return { valid: errors.length === 0, errors };
}

function normalizeTrustedKeySet(trustedAttesterPublicKeys) {
  const src = trustedAttesterPublicKeys !== undefined && trustedAttesterPublicKeys !== null
    ? trustedAttesterPublicKeys
    : PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS;
  const set = new Set();
  for (const raw of src) {
    if (typeof raw !== 'string') continue;
    const dec = strictDecodeBase64Bytes(raw.trim(), 32);
    if (dec) set.add(bytesToBase64(dec));
  }
  return set;
}

function evaluatePreCryptoChecks(tokenOrObject, options = {}) {
  const {
    expectedOrigin = null,
    expectedPayTo = null,
    expectedNetwork = null,
    trustedAttesterPublicKeys,
    allowLoopbackHttp = false,
    maxClockSkewMs = 30_000,
    nowMs = Date.now()
  } = options;

  let att = tokenOrObject;
  if (typeof tokenOrObject === 'string') {
    att = decodeAttestationHeader(tokenOrObject);
    if (!att) {
      return {
        done: true,
        result: {
          valid: false,
          code: 'malformed_attestation',
          reason: 'Attestation token could not be decoded as base64/base64url JSON.',
          attestation: null
        }
      };
    }
  }

  const sch = validateAttestationSchema(att, { allowLoopbackHttp });
  if (!sch.valid) {
    return {
      done: true,
      result: {
        valid: false,
        code: sch.unsupportedFormat ? 'unsupported_attestation_version' : 'attestation_schema_invalid',
        reason: sch.errors.join('; '),
        attestation: null
      }
    };
  }

  const pubBytes = strictDecodeBase64Bytes(att.signature.publicKey, 32);
  const sigBytes = strictDecodeBase64Bytes(att.signature.value, 64);
  if (!pubBytes || !sigBytes) {
    return {
      done: true,
      result: {
        valid: false,
        code: 'attestation_invalid_signature',
        reason: 'Signature or publicKey is not canonical 32/64-byte base64.',
        attestation: att
      }
    };
  }

  const canonicalPubB64 = bytesToBase64(pubBytes);
  const trustedSet = normalizeTrustedKeySet(trustedAttesterPublicKeys);
  if (!trustedSet.has(canonicalPubB64)) {
    return {
      done: true,
      result: {
        valid: false,
        code: 'untrusted_attester_key',
        reason: 'Attestation signer publicKey is not in trustedAttesterPublicKeys.',
        attestation: att
      }
    };
  }

  const issuedMs = parseRfc3339Ms(att.payload.issuedAt);
  const expiresMs = parseRfc3339Ms(att.payload.expiresAt);
  if (expiresMs <= issuedMs || expiresMs - issuedMs > MAX_ATTESTATION_TTL_MS) {
    return {
      done: true,
      result: {
        valid: false,
        code: 'attestation_invalid_ttl',
        reason: 'Attestation TTL must be positive and at most 24 hours.',
        attestation: att
      }
    };
  }
  if (issuedMs > nowMs + maxClockSkewMs) {
    return {
      done: true,
      result: {
        valid: false,
        code: 'attestation_not_yet_valid',
        reason: 'Attestation issuedAt is in the future beyond allowed clock skew.',
        attestation: att
      }
    };
  }
  if (nowMs >= expiresMs) {
    return {
      done: true,
      result: {
        valid: false,
        code: 'attestation_expired',
        reason: `Attestation expired at ${att.payload.expiresAt}.`,
        attestation: att
      }
    };
  }

  const normOrigin = normalizeAttestationOrigin(att.payload.origin, { allowLoopbackHttp });
  if (expectedOrigin !== null && expectedOrigin !== undefined) {
    const wantOrigin = normalizeAttestationOrigin(String(expectedOrigin), { allowLoopbackHttp });
    if (!wantOrigin || normOrigin !== wantOrigin) {
      return {
        done: true,
        result: {
          valid: false,
          code: 'attestation_origin_mismatch',
          reason: `Attestation origin "${att.payload.origin}" does not match expected origin "${expectedOrigin}".`,
          attestation: att
        }
      };
    }
  }

  if (expectedPayTo !== null && expectedPayTo !== undefined) {
    if (normalizePayToId(att.payload.payTo) !== normalizePayToId(String(expectedPayTo))) {
      return {
        done: true,
        result: {
          valid: false,
          code: 'attestation_payto_mismatch',
          reason: `Attestation payTo "${att.payload.payTo}" does not match expected payTo "${expectedPayTo}".`,
          attestation: att
        }
      };
    }
  }

  if (expectedNetwork !== null && expectedNetwork !== undefined) {
    const wantNet = String(expectedNetwork).trim().toLowerCase();
    const hasNet = att.payload.networks.some((n) => n.trim().toLowerCase() === wantNet);
    if (!hasNet) {
      return {
        done: true,
        result: {
          valid: false,
          code: 'attestation_network_mismatch',
          reason: `Attestation networks [${att.payload.networks.join(', ')}] do not include "${expectedNetwork}".`,
          attestation: att
        }
      };
    }
  }

  const msgBytes = utf8ToBytes(
    canonicalize({
      attestationVersion: att.attestationVersion,
      payload: att.payload
    })
  );

  return {
    done: false,
    att,
    pubBytes,
    sigBytes,
    msgBytes
  };
}

/**
 * Synchronous, zero-dependency offline verifier for `paxiom.attestation.v0` badges.
 * Suitable for synchronous pre-sign policy evaluation across Node, Cloudflare Workers, Deno, Bun, & Browsers.
 */
function verifyTrustAttestationSync(tokenOrObject, options = {}) {
  const pre = evaluatePreCryptoChecks(tokenOrObject, options);
  if (pre.done) return pre.result;

  const sigOk = verifyEd25519PureSync(pre.pubBytes, pre.msgBytes, pre.sigBytes);
  if (!sigOk) {
    return {
      valid: false,
      code: 'attestation_invalid_signature',
      reason: 'Ed25519 signature verification failed.',
      attestation: pre.att
    };
  }

  return {
    valid: true,
    code: 'verified',
    reason: `Verified Paxiom ${pre.att.payload.tier} attestation for ${pre.att.payload.origin} (organicScore=${pre.att.payload.organicScore}, fulfillmentBps=${pre.att.payload.fulfillmentBps}).`,
    attestation: pre.att
  };
}

/**
 * Asynchronous WebCrypto-accelerated offline verifier for `paxiom.attestation.v0` badges.
 */
async function verifyTrustAttestation(tokenOrObject, options = {}) {
  const pre = evaluatePreCryptoChecks(tokenOrObject, options);
  if (pre.done) return pre.result;

  // Enforce strict RFC 8032 S < L and canonical point encodings before delegating to SubtleCrypto
  const s = bytesLEToBigInt(pre.sigBytes.subarray(32, 64));
  if (s >= ED_L || !ptDecodeCanonical(pre.pubBytes) || !ptDecodeCanonical(pre.sigBytes.subarray(0, 32))) {
    return {
      valid: false,
      code: 'attestation_invalid_signature',
      reason: 'Ed25519 signature or publicKey failed RFC 8032 canonical encoding check.',
      attestation: pre.att
    };
  }

  let sigOk = false;
  try {
    const c = getWebCrypto(options.crypto);
    const key = await c.subtle.importKey('raw', pre.pubBytes, { name: 'Ed25519' }, false, ['verify']);
    sigOk = await c.subtle.verify({ name: 'Ed25519' }, key, pre.sigBytes, pre.msgBytes);
  } catch {
    // Fallback to pure RFC 8032 verification on runtimes where SubtleCrypto Ed25519 is unavailable
    sigOk = verifyEd25519PureSync(pre.pubBytes, pre.msgBytes, pre.sigBytes);
  }

  if (!sigOk) {
    return {
      valid: false,
      code: 'attestation_invalid_signature',
      reason: 'Ed25519 signature verification failed.',
      attestation: pre.att
    };
  }

  return {
    valid: true,
    code: 'verified',
    reason: `Verified Paxiom ${pre.att.payload.tier} attestation for ${pre.att.payload.origin} (organicScore=${pre.att.payload.organicScore}, fulfillmentBps=${pre.att.payload.fulfillmentBps}).`,
    attestation: pre.att
  };
}

exports.ATTESTATION_VERSION = ATTESTATION_VERSION;
exports.PAXIOM_LIVE_ATTESTER_PUBLIC_KEY = PAXIOM_LIVE_ATTESTER_PUBLIC_KEY;
exports.PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS = PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS;
exports.MAX_ATTESTATION_HEADER_CHARS = MAX_ATTESTATION_HEADER_CHARS;
exports.MAX_ATTESTATION_TTL_MS = MAX_ATTESTATION_TTL_MS;
exports.ALLOWED_ATTESTATION_TIERS = ALLOWED_ATTESTATION_TIERS;
exports.ATTESTATION_SCHEMA = ATTESTATION_SCHEMA;
exports.normalizeAttestationOrigin = normalizeAttestationOrigin;
exports.encodeAttestationHeader = encodeAttestationHeader;
exports.decodeAttestationHeader = decodeAttestationHeader;
exports.validateAttestationSchema = validateAttestationSchema;
exports.verifyTrustAttestationSync = verifyTrustAttestationSync;
exports.verifyTrustAttestation = verifyTrustAttestation;

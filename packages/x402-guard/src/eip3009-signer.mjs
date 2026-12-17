// Copyright 2026 Driftbound Labs LLC (https://paxiom.org) ? Apache-2.0
// Zero-dependency pure-JS EIP-3009 TransferWithAuthorization Base USDC signer (x402 v1 & v2).
import crypto from 'node:crypto';

export const CANONICAL_BASE_USDC = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';
export const BASE_MAINNET_CHAIN_ID = 8453;

// ─── 1. Pure-JS Keccak-256 (0x01 Ethereum Padding) ───────────────────────────

const KECCAK_ROTC = new Uint8Array([
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
  27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
]);
const KECCAK_PILN = new Uint8Array([
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
]);
const KECCAK_RC_LO = new Uint32Array([
  0x00000001, 0x00008082, 0x0000808a, 0x80008000,
  0x0000808b, 0x80000001, 0x80008081, 0x00008009,
  0x0000008a, 0x00000088, 0x80008009, 0x8000000a,
  0x8000808b, 0x0000008b, 0x00008089, 0x00008003,
  0x00008002, 0x00000080, 0x0000800a, 0x8000000a,
  0x80008081, 0x00008080, 0x80000001, 0x80008008
]);
const KECCAK_RC_HI = new Uint32Array([
  0x00000000, 0x00000000, 0x80000000, 0x80000000,
  0x00000000, 0x00000000, 0x80000000, 0x80000000,
  0x00000000, 0x00000000, 0x00000000, 0x00000000,
  0x00000000, 0x80000000, 0x80000000, 0x80000000,
  0x80000000, 0x80000000, 0x00000000, 0x80000000,
  0x80000000, 0x80000000, 0x00000000, 0x80000000
]);

function keccakF1600(s) {
  const cLo = new Uint32Array(5);
  const cHi = new Uint32Array(5);
  const tLo = new Uint32Array(5);
  const tHi = new Uint32Array(5);
  for (let round = 0; round < 24; round += 1) {
    for (let x = 0; x < 5; x += 1) {
      const i = x * 2;
      cLo[x] = s[i] ^ s[i + 10] ^ s[i + 20] ^ s[i + 30] ^ s[i + 40];
      cHi[x] = s[i + 1] ^ s[i + 11] ^ s[i + 21] ^ s[i + 31] ^ s[i + 41];
    }
    for (let x = 0; x < 5; x += 1) {
      const x4 = (x + 4) % 5;
      const x1 = (x + 1) % 5;
      const dLo = (cLo[x4] ^ ((cLo[x1] << 1) | (cHi[x1] >>> 31))) >>> 0;
      const dHi = (cHi[x4] ^ ((cHi[x1] << 1) | (cLo[x1] >>> 31))) >>> 0;
      for (let y = 0; y < 50; y += 10) {
        s[y + x * 2] = (s[y + x * 2] ^ dLo) >>> 0;
        s[y + x * 2 + 1] = (s[y + x * 2 + 1] ^ dHi) >>> 0;
      }
    }
    let curLo = s[2];
    let curHi = s[3];
    for (let t = 0; t < 24; t += 1) {
      const r = KECCAK_ROTC[t];
      const pi = KECCAK_PILN[t] * 2;
      const nextLo = s[pi];
      const nextHi = s[pi + 1];
      if (r < 32) {
        s[pi] = ((curLo << r) | (curHi >>> (32 - r))) >>> 0;
        s[pi + 1] = ((curHi << r) | (curLo >>> (32 - r))) >>> 0;
      } else if (r === 32) {
        s[pi] = curHi;
        s[pi + 1] = curLo;
      } else {
        const s32 = r - 32;
        s[pi] = ((curHi << s32) | (curLo >>> (32 - s32))) >>> 0;
        s[pi + 1] = ((curLo << s32) | (curHi >>> (32 - s32))) >>> 0;
      }
      curLo = nextLo;
      curHi = nextHi;
    }
    for (let row = 0; row < 50; row += 10) {
      for (let x = 0; x < 5; x += 1) {
        tLo[x] = s[row + x * 2];
        tHi[x] = s[row + x * 2 + 1];
      }
      for (let x = 0; x < 5; x += 1) {
        const x1 = (x + 1) % 5;
        const x2 = (x + 2) % 5;
        s[row + x * 2] = (tLo[x] ^ ((~tLo[x1]) & tLo[x2])) >>> 0;
        s[row + x * 2 + 1] = (tHi[x] ^ ((~tHi[x1]) & tHi[x2])) >>> 0;
      }
    }
    s[0] = (s[0] ^ KECCAK_RC_LO[round]) >>> 0;
    s[1] = (s[1] ^ KECCAK_RC_HI[round]) >>> 0;
  }
}

export function keccak256Bytes(input) {
  const data = typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(input);
  const state = new Uint32Array(50);
  const rate = 136;
  let offset = 0;
  while (offset + rate <= data.length) {
    for (let i = 0; i < 34; i += 1) {
      const b = offset + i * 4;
      state[i] = (state[i] ^ ((data[b] | (data[b + 1] << 8) | (data[b + 2] << 16) | (data[b + 3] << 24)) >>> 0)) >>> 0;
    }
    keccakF1600(state);
    offset += rate;
  }
  const tail = new Uint8Array(rate);
  const rem = data.length - offset;
  if (rem > 0) tail.set(data.subarray(offset), 0);
  tail[rem] ^= 0x01;
  tail[rate - 1] ^= 0x80;
  for (let i = 0; i < 34; i += 1) {
    const b = i * 4;
    state[i] = (state[i] ^ ((tail[b] | (tail[b + 1] << 8) | (tail[b + 2] << 16) | (tail[b + 3] << 24)) >>> 0)) >>> 0;
  }
  keccakF1600(state);
  const out = Buffer.alloc(32);
  for (let i = 0; i < 8; i += 1) {
    out.writeUInt32LE(state[i], i * 4);
  }
  return out;
}

export function keccak256Hex(input) {
  return '0x' + keccak256Bytes(input).toString('hex');
}

export function checksumAddress(addr) {
  const lower = String(addr || '').trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{40}$/.test(lower)) {
    throw new TypeError(`Invalid Ethereum address: ${addr}`);
  }
  const hash = keccak256Bytes(lower).toString('hex');
  let out = '0x';
  for (let i = 0; i < 40; i += 1) {
    out += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  return out;
}

// ─── 2. Pure-BigInt secp256k1 Math (RFC 6979 + EIP-2 Low-S + ecrecover) ──────

const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_HALF_N = SECP_N >> 1n;
const SECP_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const SECP_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const SECP_G = { x: SECP_GX, y: SECP_GY };

function mod(a, m = SECP_P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, m = SECP_P) {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function modInv(a, m = SECP_P) {
  let [oldR, r] = [mod(a, m), m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1n) throw new Error('Modular inverse does not exist');
  return mod(oldS, m);
}

function pointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  if (p1.x === p2.x) {
    if (mod(p1.y + p2.y) === 0n) return null;
    const lam = mod(3n * p1.x * p1.x * modInv(2n * p1.y));
    const x3 = mod(lam * lam - 2n * p1.x);
    const y3 = mod(lam * (p1.x - x3) - p1.y);
    return { x: x3, y: y3 };
  }
  const lam = mod((p2.y - p1.y) * modInv(p2.x - p1.x));
  const x3 = mod(lam * lam - p1.x - p2.x);
  const y3 = mod(lam * (p1.x - x3) - p1.y);
  return { x: x3, y: y3 };
}

function pointMul(k, pt = SECP_G) {
  let scalar = mod(k, SECP_N);
  if (scalar === 0n) return null;
  let result = null;
  let addend = pt;
  while (scalar > 0n) {
    if (scalar & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    scalar >>= 1n;
  }
  return result;
}

function pointToAddress(pt) {
  const pub64 = Buffer.concat([
    Buffer.from(pt.x.toString(16).padStart(64, '0'), 'hex'),
    Buffer.from(pt.y.toString(16).padStart(64, '0'), 'hex')
  ]);
  const addrHex = keccak256Bytes(pub64).subarray(12).toString('hex');
  return checksumAddress('0x' + addrHex);
}

export function privateKeyToAddress(privateKeyHex) {
  const clean = String(privateKeyHex || '').trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new TypeError('Invalid 32-byte secp256k1 private key hex');
  }
  const d = BigInt('0x' + clean);
  if (d <= 0n || d >= SECP_N) throw new RangeError('secp256k1 private key out of curve order');
  return pointToAddress(pointMul(d));
}

function rfc6979DeterministicK(privBytes32, hashBytes32) {
  let v = Buffer.alloc(32, 0x01);
  let k = Buffer.alloc(32, 0x00);
  const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest();

  k = hmac(k, Buffer.concat([v, Buffer.from([0x00]), privBytes32, hashBytes32]));
  v = hmac(k, v);
  k = hmac(k, Buffer.concat([v, Buffer.from([0x01]), privBytes32, hashBytes32]));
  v = hmac(k, v);

  while (true) {
    v = hmac(k, v);
    const candidate = BigInt('0x' + v.toString('hex'));
    if (candidate >= 1n && candidate < SECP_N) {
      return candidate;
    }
    k = hmac(k, Buffer.concat([v, Buffer.from([0x00])]));
    v = hmac(k, v);
  }
}

export function ecrecoverAddress(digestBytes32, signatureHex) {
  const clean = String(signatureHex || '').trim().replace(/^0x/i, '');
  if (clean.length !== 130) throw new TypeError('Expected 65-byte Ethereum signature');
  const r = BigInt('0x' + clean.slice(0, 64));
  const s = BigInt('0x' + clean.slice(64, 128));
  let v = parseInt(clean.slice(128, 130), 16);
  if (v >= 27) v -= 27;
  if (v !== 0 && v !== 1) throw new RangeError(`Unsupported recovery id v=${v}`);
  if (r <= 0n || r >= SECP_N || s <= 0n || s >= SECP_N) throw new RangeError('Invalid r/s');

  const x = r;
  if (x >= SECP_P) throw new RangeError('r >= P');
  const ySq = mod(x * x * x + 7n, SECP_P);
  let y = modPow(ySq, (SECP_P + 1n) / 4n, SECP_P);
  if (mod(y * y, SECP_P) !== ySq) throw new Error('Point not on secp256k1 curve');
  if ((y & 1n) !== BigInt(v)) {
    y = SECP_P - y;
  }
  const R = { x, y };
  const e = mod(BigInt('0x' + Buffer.from(digestBytes32).toString('hex')), SECP_N);
  const rInv = modInv(r, SECP_N);
  const u1 = mod(-e * rInv, SECP_N);
  const u2 = mod(s * rInv, SECP_N);
  const Q = pointAdd(pointMul(u1, SECP_G), pointMul(u2, R));
  if (!Q) throw new Error('Recovered point at infinity');
  return pointToAddress(Q);
}

export function signDigestSecp256k1(digestBytes32, privateKeyHex) {
  const clean = String(privateKeyHex || '').trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new TypeError('Invalid 32-byte private key');
  }
  const privBuf = Buffer.from(clean, 'hex');
  const d = BigInt('0x' + clean);
  const z = mod(BigInt('0x' + Buffer.from(digestBytes32).toString('hex')), SECP_N);
  const k = rfc6979DeterministicK(privBuf, Buffer.from(digestBytes32));
  const R = pointMul(k, SECP_G);
  const r = mod(R.x, SECP_N);
  if (r === 0n) throw new Error('Invalid RFC 6979 r=0');
  let recId = Number(R.y & 1n);
  if (R.x >= SECP_N) recId |= 2;

  let s = mod(modInv(k, SECP_N) * (z + r * d), SECP_N);
  if (s === 0n) throw new Error('Invalid RFC 6979 s=0');
  // EIP-2 low-S malleability protection
  if (s > SECP_HALF_N) {
    s = SECP_N - s;
    recId ^= 1;
  }

  const vByte = (27 + (recId & 1)).toString(16).padStart(2, '0');
  const sigHex = '0x' + r.toString(16).padStart(64, '0') + s.toString(16).padStart(64, '0') + vByte;

  // Mandatory self-verification before returning signature
  const expectedAddr = pointToAddress(pointMul(d));
  const recoveredAddr = ecrecoverAddress(digestBytes32, sigHex);
  if (expectedAddr.toLowerCase() !== recoveredAddr.toLowerCase()) {
    throw new Error('Fatal secp256k1 ecrecover self-check mismatch');
  }
  return { signature: sigHex, signer: expectedAddr, v: 27 + (recId & 1) };
}

// ─── 3. EIP-712 `TransferWithAuthorization` (EIP-3009 Base USDC) ─────────────

function word32Address(addr) {
  const clean = String(addr || '').trim().toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(clean)) throw new TypeError(`Invalid address: ${addr}`);
  const buf = Buffer.alloc(32);
  Buffer.from(clean.slice(2), 'hex').copy(buf, 12);
  return buf;
}

function word32Uint256(val) {
  const n = BigInt(val);
  if (n < 0n || n >= 1n << 256n) throw new RangeError(`Invalid uint256: ${val}`);
  return Buffer.from(n.toString(16).padStart(64, '0'), 'hex');
}

function word32Bytes32(hex32) {
  const clean = String(hex32 || '').trim().toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(clean)) throw new TypeError(`Invalid bytes32: ${hex32}`);
  return Buffer.from(clean.slice(2), 'hex');
}

const EIP712_DOMAIN_TYPEHASH = keccak256Bytes(
  'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'
);
const TRANSFER_WITH_AUTH_TYPEHASH = keccak256Bytes(
  'TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)'
);

export function computeTransferWithAuthorizationDigest({
  tokenName = 'USD Coin',
  tokenVersion = '2',
  chainId = BASE_MAINNET_CHAIN_ID,
  verifyingContract = CANONICAL_BASE_USDC,
  from,
  to,
  value,
  validAfter,
  validBefore,
  nonce
}) {
  const domainSep = keccak256Bytes(
    Buffer.concat([
      EIP712_DOMAIN_TYPEHASH,
      keccak256Bytes(String(tokenName)),
      keccak256Bytes(String(tokenVersion)),
      word32Uint256(chainId),
      word32Address(verifyingContract)
    ])
  );
  const structHash = keccak256Bytes(
    Buffer.concat([
      TRANSFER_WITH_AUTH_TYPEHASH,
      word32Address(from),
      word32Address(to),
      word32Uint256(value),
      word32Uint256(validAfter),
      word32Uint256(validBefore),
      word32Bytes32(nonce)
    ])
  );
  return keccak256Bytes(Buffer.concat([Buffer.from([0x19, 0x01]), domainSep, structHash]));
}

export function signX402Eip3009PaymentHeader({
  privateKeyHex,
  acceptSpec,
  resource = null,
  extensions = null,
  x402Version = 2,
  chainId = BASE_MAINNET_CHAIN_ID,
  nowSec = Math.floor(Date.now() / 1000),
  maxWindowSec = 90,
  nonceHex = null
}) {
  const from = privateKeyToAddress(privateKeyHex);
  const payTo = checksumAddress(acceptSpec.payTo);
  const amountAtomic = BigInt(acceptSpec.amount ?? acceptSpec.maxAmountRequired ?? 0);
  if (amountAtomic <= 0n) throw new RangeError('Payment amountAtomic must be > 0');

  const rawTimeout = Number(acceptSpec.maxTimeoutSeconds ?? 60);
  const windowSec = Math.max(15, Math.min(Number.isFinite(rawTimeout) ? rawTimeout : 60, maxWindowSec));
  const validAfter = BigInt(Math.max(0, nowSec - 30));
  const validBefore = BigInt(nowSec + windowSec);
  const nonce = nonceHex || ('0x' + crypto.randomBytes(32).toString('hex'));

  const tokenName = acceptSpec.extra?.name || 'USD Coin';
  const tokenVersion = acceptSpec.extra?.version || '2';
  const asset = checksumAddress(acceptSpec.asset || CANONICAL_BASE_USDC);

  const digest = computeTransferWithAuthorizationDigest({
    tokenName,
    tokenVersion,
    chainId,
    verifyingContract: asset,
    from,
    to: payTo,
    value: amountAtomic,
    validAfter,
    validBefore,
    nonce
  });

  const { signature } = signDigestSecp256k1(digest, privateKeyHex);
  const authorization = {
    from,
    to: payTo,
    value: amountAtomic.toString(),
    validAfter: validAfter.toString(),
    validBefore: validBefore.toString(),
    nonce
  };

  const { resource: embeddedResource, ...cleanAcceptSpec } = acceptSpec || {};
  const topResource = resource || embeddedResource || null;
  const ver = Number(x402Version) === 1 ? 1 : 2;
  const payloadObj = ver === 2
    ? {
        x402Version: 2,
        ...(topResource ? { resource: typeof topResource === 'object' ? topResource : { url: topResource } } : {}),
        accepted: cleanAcceptSpec,
        payload: { signature, authorization },
        ...(extensions && typeof extensions === 'object' ? { extensions } : {})
      }
    : {
        x402Version: 1,
        scheme: acceptSpec.scheme || 'exact',
        network: acceptSpec.network || 'eip155:8453',
        payload: { signature, authorization }
      };

  const encodedHeader = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64');
  return {
    headerName: ver === 2 ? 'PAYMENT-SIGNATURE' : 'X-PAYMENT',
    headerValue: encodedHeader,
    payloadObj,
    authorization,
    signature,
    amountAtomic
  };
}

// ─── 4. Payment Header Telemetry Inspector for Incoming `EIP-3009` Headers ───


// Client-side WebCrypto Receipt, HTTP 402 Trust Badge & x402 Header Inspector for paxiom.org/verify.html.
// Runs 100% locally via @paxiom/receipts/web & attestation.mjs (globalThis.crypto.subtle Ed25519 + SHA-256).
// Enforced by CSP `connect-src 'none'`: zero bytes ever leave the browser.

import {
  PAXIOM_LIVE_VERIFIER_PUBLIC_KEY,
  verifyReceipt,
  decodeReceiptHeader,
  parseX402Headers,
  extractPaymentChallenges,
  canonicalize,
  sha256Hex,
  utf8ToBytes,
  bytesToBase64,
  generateReceiptKeyPair,
  issueReceipt,
  explain
} from './standards/receipts/v0/src/web.mjs';
import {
  ATTESTATION_VERSION,
  PAXIOM_LIVE_ATTESTER_PUBLIC_KEY,
  PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS,
  encodeAttestationHeader,
  decodeAttestationHeader,
  verifyTrustAttestationSync,
  verifyTrustAttestation
} from './standards/receipts/v0/src/attestation.mjs';
import {
  strictDecodeBase64Bytes,
  decodeFlexibleBase64JsonObject
} from './standards/receipts/v0/src/bytes.mjs';

const DEMO_OUTPUT = {
  demo: true,
  message: 'Paxiom receipt demo output. This is the bytes the payment bought.',
  service: 'Paxiom Receipt Demo',
  value: '42'
};

const VALID_FIXTURE = {
  receiptVersion: 'paxiom.receipt.v0',
  payload: {
    receiptId: 'rcpt_demo_001',
    issuedAt: '2026-07-07T00:00:00.000Z',
    issuer: {
      name: 'paxiom-demo',
      uri: 'https://paxiom.org',
      keyId: 'paxiom-demo-key-001'
    },
    service: {
      name: 'Paxiom Receipt Demo',
      resource: 'https://paxiom.org/v1/receipt/demo',
      method: 'POST'
    },
    request: {
      requestHash: '0x47c86b42d0b761b96ed6676406d9a2e96a73184c76bbff3836b66a9af092ec7a',
      resourceHash: '0xbcf52e751d2733e071e21ad9cd4206445f64602768574de002d0048474f50286',
      bodyHash: '0x8370e9bafcfa99853ed5c209559b1130ad125a7155ebc824746b95fdd26b2d1d'
    },
    payment: {
      scheme: 'x402',
      network: 'base',
      asset: 'USDC',
      amountAtomic: '1000',
      amountDisplay: '0.001',
      paymentRequirementsHash: '0x810c301531f1fbea54af8678c9da442ef218920c66169a6f8ea2e6bcea65d699',
      paymentPayloadHash: '0xc387405a4fab105788f3926832694243e0f4ed658b17fe8f2713dcb907fb3df6',
      settlement: {
        status: 'verify_only',
        transactionHash: null,
        checkedByPaxiom: false
      }
    },
    delivery: {
      outputHash: '0x36b33b7db29c8eacf3acc6bbff312ebbeabbaf53b70b956b5fc02d2c1281baf6',
      mimeType: 'application/json'
    },
    evidence: [
      {
        type: 'none',
        status: 'not_provided',
        hash: null,
        uri: null
      }
    ]
  },
  signature: {
    algorithm: 'ed25519',
    keyId: 'paxiom-demo-key-001',
    publicKey: 'cZASqM+TIUtIt4+ejhPvIOYxOeDBX/ofbG86H/NNLpQ=',
    value: 'P/1YDKMwtFmODNZ8p449sdpRdOJILW2Yc07lSInDu8+jMWdsdS8c+om/RTQnXvy0t9tdHmGcqimX/Wu4Nan9Cw=='
  }
};

const CLAIMED_FIXTURE = {
  receiptVersion: 'paxiom.receipt.v0',
  payload: {
    ...VALID_FIXTURE.payload,
    receiptId: 'rcpt_demo_002',
    payment: {
      ...VALID_FIXTURE.payload.payment,
      settlement: {
        status: 'claimed_not_checked',
        transactionHash: '0x1111111111111111111111111111111111111111111111111111111111111111',
        checkedByPaxiom: false
      }
    }
  },
  signature: {
    algorithm: 'ed25519',
    keyId: 'paxiom-demo-key-001',
    publicKey: 'cZASqM+TIUtIt4+ejhPvIOYxOeDBX/ofbG86H/NNLpQ=',
    value: 'Nl2meYXMO4e/mrD1A9AC3vh2JB9eSnooQrwZ/RTo2rx0l57rnJ1aNWhvDg3sFU0MDw1sEmq3x1NoHFWIG5OlCQ=='
  }
};

const VALID_ATTESTATION_FIXTURE = {
  attestationVersion: 'paxiom.attestation.v0',
  payload: {
    attestationId: 'att_example_01JFV060GOLDEN',
    origin: 'https://api.seller.example',
    payTo: '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4',
    networks: ['eip155:8453'],
    tier: 'verified',
    verifiedDeliveries30d: 48210,
    uniquePayers30d: 612,
    organicScore: 94,
    fulfillmentBps: 9994,
    bondedMaxPerCallAtomic: '0',
    issuedAt: '2026-12-11T00:00:00Z',
    expiresAt: '2026-12-11T01:00:00Z',
    attester: {
      name: 'Paxiom Example Test Authority',
      uri: 'https://api.paxiom.org',
      keyId: 'paxiom-example-attester-key-1'
    }
  },
  signature: {
    algorithm: 'ed25519',
    keyId: 'paxiom-example-attester-key-1',
    publicKey: 'BjcJKSRhyQpajW7CNgLZdo5WeWnK7MLhfL8zFrKoIRM=',
    value: 'cvc4gVHDGt1ITyqij5qd5ljtihS++esMXRWlONpABPMxMWjPEl2zr7fDzYHsmyJuJn0SVnXKTUvSDzuL+e6uAA=='
  }
};

const DEMO_402_CHALLENGE_FIXTURE = {
  x402Version: 2,
  accepts: [
    {
      scheme: 'exact',
      network: 'eip155:8453',
      asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
      amount: '20000',
      payTo: VALID_ATTESTATION_FIXTURE.payload.payTo
    }
  ],
  extensions: {
    'delivery-receipt': {
      info: {
        receiptVersion: 'paxiom.receipt.v0',
        header: 'Payment-Receipt',
        canonicalization: ['jcs-sha256', 'raw-sha256']
      },
      attestation: encodeAttestationHeader(VALID_ATTESTATION_FIXTURE)
    }
  }
};

const CHECK_LABELS = [
  ['schema', 'Schema (draft-07)'],
  ['signature', 'Ed25519 signature'],
  ['issuerAuthorization', 'Signer authorization'],
  ['outputHash', 'Output hash binding'],
  ['requestBinding', 'Request binding'],
  ['paymentBinding', 'Payment binding'],
  ['settlement', 'Settlement status'],
  ['proof', 'Proof / evidence']
];

const ATTESTATION_CHECK_LABELS = [
  ['schema', 'Schema (paxiom.attestation.v0)'],
  ['attesterKey', 'Attester root key pinning'],
  ['signature', 'Ed25519 signature (RFC 8032)'],
  ['ttl', 'Rolling TTL & expiry'],
  ['originBinding', 'Origin binding'],
  ['payToBinding', 'payTo recipient binding'],
  ['networkBinding', 'CAIP-2 network binding']
];

function byId(id) {
  return document.getElementById(id);
}

function unquoteToken(val) {
  if (typeof val !== 'string') return val;
  const t = val.trim();
  if (t.length >= 2 && ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")))) {
    return t.slice(1, -1).trim();
  }
  return t;
}

function extractAttestationFromChallengeObject(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
  const ext = obj.extensions && typeof obj.extensions === 'object' && !Array.isArray(obj.extensions)
    ? obj.extensions
    : null;
  const dr = ext && ext['delivery-receipt'] && typeof ext['delivery-receipt'] === 'object'
    ? ext['delivery-receipt']
    : null;
  if (dr) {
    if (dr.attestation !== undefined && dr.attestation !== null) return dr.attestation;
    if (dr.info && typeof dr.info === 'object' && dr.info.attestation !== undefined && dr.info.attestation !== null) {
      return dr.info.attestation;
    }
  }
  if (ext && ext.paxiom && typeof ext.paxiom === 'object' && ext.paxiom.attestation !== undefined) {
    return ext.paxiom.attestation;
  }
  if (obj.paxiomAttestation !== undefined && obj.paxiomAttestation !== null) return obj.paxiomAttestation;
  if (obj.attestation !== undefined && obj.attestation !== null) return obj.attestation;
  if (Array.isArray(obj.accepts)) {
    for (const item of obj.accepts) {
      if (item && typeof item === 'object' && item.extra && typeof item.extra === 'object') {
        const cand = item.extra.paxiomAttestation ?? item.extra.paxiom_attestation ?? item.extra.attestation;
        if (cand !== undefined && cand !== null) return cand;
      }
    }
  }
  return null;
}

function extractAttestationFromMcpObject(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
  if (obj._meta && typeof obj._meta === 'object' && obj._meta.paxiom && typeof obj._meta.paxiom === 'object') {
    if (obj._meta.paxiom.attestation !== undefined && obj._meta.paxiom.attestation !== null) {
      return obj._meta.paxiom.attestation;
    }
  }
  const tools = Array.isArray(obj.tools)
    ? obj.tools
    : (obj.result && typeof obj.result === 'object' && Array.isArray(obj.result.tools) ? obj.result.tools : null);
  if (tools) {
    for (const tool of tools) {
      if (tool && typeof tool === 'object' && tool._meta && tool._meta.paxiom && tool._meta.paxiom.attestation) {
        return tool._meta.paxiom.attestation;
      }
    }
  }
  return null;
}

function isPaymentChallengeObject(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
  if (obj.receiptVersion || (obj.receipt && typeof obj.receipt === 'object')) return false;
  if (typeof obj.x402Version === 'number' || typeof obj.x402Version === 'string') return true;
  if (Array.isArray(obj.accepts)) return true;
  if (obj.extensions && typeof obj.extensions === 'object' && obj.extensions['delivery-receipt']) return true;
  return false;
}

function parseWwwAuthenticatePaymentValue(rawVal) {
  const stripped = String(rawVal || '').trim().replace(/^www-authenticate\s*:\s*/i, '').trim();
  if (!/^payment\s+/i.test(stripped)) return null;
  const paramsPart = stripped.replace(/^payment\s+/i, '');
  const params = {};
  const paramRe = /([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^\s,]+))/g;
  let m;
  while ((m = paramRe.exec(paramsPart)) !== null) {
    params[m[1].toLowerCase()] = m[2] !== undefined ? m[2] : m[3];
  }
  const reqObj = params.request ? decodeFlexibleBase64JsonObject(params.request) : null;
  const attRaw =
    params.paxiom_attestation ??
    params['x-paxiom-attestation'] ??
    params.x_paxiom_attestation ??
    params.attestation ??
    extractAttestationFromChallengeObject(reqObj) ??
    null;
  const challenges = extractPaymentChallenges(stripped);
  return {
    wwwAuthenticate: stripped,
    params,
    request: reqObj,
    attestationInput: attRaw,
    challenges
  };
}

function resolveDecodedAttestation(attInput) {
  if (!attInput) return null;
  if (typeof attInput === 'object' && !Array.isArray(attInput)) return attInput;
  if (typeof attInput === 'string') return decodeAttestationHeader(unquoteToken(attInput));
  return null;
}

function canonicalAttestationFingerprint(attInput) {
  const dec = resolveDecodedAttestation(attInput);
  if (dec) {
    try {
      return canonicalize(dec);
    } catch {
      return JSON.stringify(dec);
    }
  }
  return typeof attInput === 'string' ? unquoteToken(attInput) : String(attInput);
}

/**
 * Automatically detect and extract a `paxiom.attestation.v0` Trust Badge and/or HTTP 402
 * challenge from a pasted `Payment-Required` header/JSON, `WWW-Authenticate: Payment` header,
 * `X-Paxiom-Attestation` header, MCP `tools/list` JSON, or standalone `paxiom.attestation.v0` token/JSON.
 * Returns `null` when the input is a `paxiom.receipt.v0` delivery receipt or proof bundle.
 */
export function extractTrustAttestationInput(rawText) {
  const trimmed = String(rawText || '').trim();
  if (!trimmed) return null;

  // 1. JSON object input
  if (trimmed.startsWith('{')) {
    let obj;
    try {
      obj = JSON.parse(trimmed);
    } catch {
      return null;
    }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
    if (obj.receiptVersion || (obj.receipt && typeof obj.receipt === 'object')) {
      return null;
    }
    if (obj.attestationVersion !== undefined) {
      return {
        kind: 'attestation',
        sourceFormat: 'paxiom.attestation.v0 JSON',
        attestationInput: obj,
        decodedAttestation: obj,
        challengeEnvelope: null,
        challenges: [],
        challengePayTo: null,
        challengeNetwork: null,
        headerConflict: false
      };
    }
    const mcpAtt = extractAttestationFromMcpObject(obj);
    if (mcpAtt !== null) {
      const normalizedAtt = typeof mcpAtt === 'string' ? unquoteToken(mcpAtt) : mcpAtt;
      return {
        kind: 'mcp_tool_badge',
        sourceFormat: 'MCP _meta.paxiom.attestation JSON',
        attestationInput: normalizedAtt,
        decodedAttestation: resolveDecodedAttestation(normalizedAtt),
        challengeEnvelope: obj,
        challenges: [],
        challengePayTo: null,
        challengeNetwork: null,
        headerConflict: false
      };
    }
    if (isPaymentChallengeObject(obj)) {
      const rawAtt = extractAttestationFromChallengeObject(obj);
      const normalizedAtt = typeof rawAtt === 'string' ? unquoteToken(rawAtt) : rawAtt;
      const challenges = extractPaymentChallenges(obj);
      return {
        kind: 'challenge_402',
        sourceFormat: 'HTTP 402 PaymentRequired JSON',
        attestationInput: normalizedAtt,
        decodedAttestation: resolveDecodedAttestation(normalizedAtt),
        challengeEnvelope: obj,
        challenges,
        challengePayTo: challenges[0]?.payTo || null,
        challengeNetwork: challenges[0]?.network || null,
        headerConflict: false
      };
    }
    return null;
  }

  // 2. Multi-line HTTP 402 response headers (and optional trailing JSON body)
  if (trimmed.includes('\n') && /(?:^|\n)\s*(?:http\/\d|payment-required\s*:|x-payment-required\s*:|www-authenticate\s*:|x-paxiom-attestation\s*:)/i.test(trimmed)) {
    const splitMatch = /\r?\n\r?\n/.exec(trimmed);
    const headerBlock = splitMatch ? trimmed.slice(0, splitMatch.index) : trimmed;
    const bodyBlock = splitMatch ? trimmed.slice(splitMatch.index + splitMatch[0].length).trim() : '';

    const headers = {};
    for (const line of headerBlock.split(/\r?\n/)) {
      const idx = line.indexOf(':');
      if (idx <= 0) continue;
      const k = line.slice(0, idx).trim().toLowerCase();
      const v = line.slice(idx + 1).trim();
      if (v) headers[k] = v;
    }

    const candidates = [];
    let challengeEnvelope = null;
    let challenges = [];

    if (headers['x-paxiom-attestation']) {
      candidates.push(unquoteToken(headers['x-paxiom-attestation']));
    }
    const prVal = headers['payment-required'] || headers['x-payment-required'];
    if (prVal) {
      const prObj = prVal.startsWith('{') ? (() => { try { return JSON.parse(prVal); } catch { return null; } })() : decodeFlexibleBase64JsonObject(prVal);
      if (prObj) {
        challengeEnvelope = prObj;
        challenges = extractPaymentChallenges(prObj);
        const emb = extractAttestationFromChallengeObject(prObj);
        if (emb !== null) candidates.push(typeof emb === 'string' ? unquoteToken(emb) : emb);
      }
    }
    if (headers['www-authenticate']) {
      const wwwParsed = parseWwwAuthenticatePaymentValue(headers['www-authenticate']);
      if (wwwParsed) {
        if (!challengeEnvelope) challengeEnvelope = { wwwAuthenticate: wwwParsed.params, request: wwwParsed.request };
        if (challenges.length === 0) challenges = wwwParsed.challenges;
        if (wwwParsed.attestationInput !== null) {
          candidates.push(typeof wwwParsed.attestationInput === 'string' ? unquoteToken(wwwParsed.attestationInput) : wwwParsed.attestationInput);
        }
      }
    }
    if (bodyBlock.startsWith('{')) {
      try {
        const bodyObj = JSON.parse(bodyBlock);
        if (isPaymentChallengeObject(bodyObj)) {
          if (!challengeEnvelope) challengeEnvelope = bodyObj;
          if (challenges.length === 0) challenges = extractPaymentChallenges(bodyObj);
          const emb = extractAttestationFromChallengeObject(bodyObj);
          if (emb !== null) candidates.push(typeof emb === 'string' ? unquoteToken(emb) : emb);
        }
      } catch {
        // ignore trailing non-JSON body
      }
    }

    if (candidates.length > 0 || challengeEnvelope || challenges.length > 0) {
      const fingerprints = new Set(candidates.map(canonicalAttestationFingerprint));
      const chosen = candidates.length > 0 ? candidates[0] : null;
      return {
        kind: 'http_402_headers',
        sourceFormat: 'HTTP 402 response headers',
        attestationInput: chosen,
        decodedAttestation: resolveDecodedAttestation(chosen),
        challengeEnvelope,
        challenges,
        challengePayTo: challenges[0]?.payTo || null,
        challengeNetwork: challenges[0]?.network || null,
        headerConflict: fingerprints.size > 1
      };
    }
  }

  // 3. Explicit X-Paxiom-Attestation header
  if (/^x-paxiom-attestation\s*:/i.test(trimmed)) {
    const val = unquoteToken(trimmed.replace(/^x-paxiom-attestation\s*:\s*/i, ''));
    return {
      kind: 'attestation',
      sourceFormat: 'X-Paxiom-Attestation header',
      attestationInput: val,
      decodedAttestation: decodeAttestationHeader(val),
      challengeEnvelope: null,
      challenges: [],
      challengePayTo: null,
      challengeNetwork: null,
      headerConflict: false
    };
  }

  // 4. Explicit WWW-Authenticate: Payment ... (or bare Payment ... challenge)
  if (/^(?:www-authenticate\s*:\s*)?payment\s+/i.test(trimmed)) {
    const wwwParsed = parseWwwAuthenticatePaymentValue(trimmed);
    if (wwwParsed) {
      const normalizedAtt = typeof wwwParsed.attestationInput === 'string'
        ? unquoteToken(wwwParsed.attestationInput)
        : wwwParsed.attestationInput;
      return {
        kind: 'www_authenticate_402',
        sourceFormat: 'WWW-Authenticate: Payment header',
        attestationInput: normalizedAtt,
        decodedAttestation: resolveDecodedAttestation(normalizedAtt),
        challengeEnvelope: { wwwAuthenticate: wwwParsed.params, request: wwwParsed.request },
        challenges: wwwParsed.challenges,
        challengePayTo: wwwParsed.challenges[0]?.payTo || null,
        challengeNetwork: wwwParsed.challenges[0]?.network || null,
        headerConflict: false
      };
    }
  }

  // 5. Explicit Payment-Required / X-Payment-Required header
  if (/^(?:x-)?payment-required\s*:/i.test(trimmed)) {
    const val = unquoteToken(trimmed.replace(/^(?:x-)?payment-required\s*:\s*/i, ''));
    let prObj = null;
    if (val.startsWith('{')) {
      try {
        prObj = JSON.parse(val);
      } catch {
        prObj = null;
      }
    } else {
      prObj = decodeFlexibleBase64JsonObject(val);
    }
    if (!prObj) {
      return {
        kind: 'challenge_402',
        sourceFormat: 'Payment-Required header',
        attestationInput: null,
        decodedAttestation: null,
        challengeEnvelope: null,
        challenges: [],
        challengePayTo: null,
        challengeNetwork: null,
        malformedChallenge: true,
        headerConflict: false
      };
    }
    const rawAtt = extractAttestationFromChallengeObject(prObj);
    const normalizedAtt = typeof rawAtt === 'string' ? unquoteToken(rawAtt) : rawAtt;
    const challenges = extractPaymentChallenges(prObj);
    return {
      kind: 'challenge_402',
      sourceFormat: 'Payment-Required HTTP header',
      attestationInput: normalizedAtt,
      decodedAttestation: resolveDecodedAttestation(normalizedAtt),
      challengeEnvelope: prObj,
      challenges,
      challengePayTo: challenges[0]?.payTo || null,
      challengeNetwork: challenges[0]?.network || null,
      headerConflict: false
    };
  }

  // 6. Bare base64 / base64url token (check if it decodes to paxiom.attestation.v0 or x402 PaymentRequired)
  if (!/^(?:payment-receipt|x-paxiom-receipt)\s*:/i.test(trimmed)) {
    const unquoted = unquoteToken(trimmed);
    const decoded = decodeFlexibleBase64JsonObject(unquoted);
    if (decoded && typeof decoded === 'object' && !Array.isArray(decoded)) {
      if (decoded.attestationVersion !== undefined) {
        return {
          kind: 'attestation',
          sourceFormat: 'Base64url paxiom.attestation.v0 token',
          attestationInput: unquoted,
          decodedAttestation: decoded,
          challengeEnvelope: null,
          challenges: [],
          challengePayTo: null,
          challengeNetwork: null,
          headerConflict: false
        };
      }
      if (isPaymentChallengeObject(decoded)) {
        const rawAtt = extractAttestationFromChallengeObject(decoded);
        const normalizedAtt = typeof rawAtt === 'string' ? unquoteToken(rawAtt) : rawAtt;
        const challenges = extractPaymentChallenges(decoded);
        return {
          kind: 'challenge_402',
          sourceFormat: 'Base64 HTTP 402 Payment-Required token',
          attestationInput: normalizedAtt,
          decodedAttestation: resolveDecodedAttestation(normalizedAtt),
          challengeEnvelope: decoded,
          challenges,
          challengePayTo: challenges[0]?.payTo || null,
          challengeNetwork: challenges[0]?.network || null,
          headerConflict: false
        };
      }
    }
  }

  return null;
}

function canonicalizeBase64Key32(rawKey) {
  if (typeof rawKey !== 'string' || !rawKey.trim()) return null;
  const dec = strictDecodeBase64Bytes(rawKey.trim(), 32);
  return dec ? bytesToBase64(dec) : null;
}

/**
 * Offline WebCrypto / RFC 8032 verification helper for an extracted `paxiom.attestation.v0`
 * Trust Badge or HTTP 402 challenge. Returns `null` when `rawText` is not a 402 / Trust Badge input.
 */
export async function inspectTrustAttestationInput(rawText, options = {}) {
  const extracted = extractTrustAttestationInput(rawText);
  if (!extracted) return null;

  const trustPaxiomRoot = options.trustPaxiomRoot !== false;
  const customKeys = Array.isArray(options.customAttesterPublicKeys)
    ? options.customAttesterPublicKeys.map((s) => String(s).trim()).filter(Boolean)
    : [];
  const trustedKeys = [
    ...(trustPaxiomRoot ? PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS : []),
    ...customKeys
  ];

  if (extracted.malformedChallenge) {
    return {
      valid: false,
      code: 'malformed_challenge',
      reason: 'Payment-Required header could not be decoded as base64/base64url JSON.',
      attestation: null,
      attestationHash: null,
      keyPinStatus: 'unverified',
      signatureVerdict: 'not_checked',
      checks: { schema: 'fail' },
      historicalClockAudit: false,
      evaluatedAtIso: null,
      extracted
    };
  }

  if (extracted.headerConflict) {
    return {
      valid: false,
      code: 'conflicting_attestation_headers',
      reason: 'Conflicting paxiom.attestation.v0 tokens detected across HTTP 402 carriages (smuggling rejected).',
      attestation: null,
      attestationHash: null,
      keyPinStatus: 'unverified',
      signatureVerdict: 'fail',
      checks: { schema: 'fail' },
      historicalClockAudit: false,
      evaluatedAtIso: null,
      extracted
    };
  }

  if (extracted.attestationInput === null || extracted.attestationInput === undefined) {
    return {
      valid: false,
      code: 'missing_trust_attestation',
      reason: 'HTTP 402 challenge decoded locally, but no paxiom.attestation.v0 Trust Badge was attached.',
      attestation: null,
      attestationHash: null,
      keyPinStatus: 'none',
      signatureVerdict: 'not_provided',
      checks: {
        schema: 'not_provided'
      },
      historicalClockAudit: false,
      evaluatedAtIso: null,
      extracted
    };
  }

  const expectedOrigin = typeof options.expectedOrigin === 'string' && options.expectedOrigin.trim()
    ? options.expectedOrigin.trim()
    : null;
  const expectedPayTo = typeof options.expectedPayTo === 'string' && options.expectedPayTo.trim()
    ? options.expectedPayTo.trim()
    : (extracted.challengePayTo || null);
  const expectedNetwork = typeof options.expectedNetwork === 'string' && options.expectedNetwork.trim()
    ? options.expectedNetwork.trim()
    : (extracted.challengeNetwork || null);

  let nowMs = typeof options.nowMs === 'number' && Number.isFinite(options.nowMs)
    ? options.nowMs
    : Date.now();
  let historicalClockAudit = false;
  if (
    options.nowMs === undefined &&
    options.enforceLiveClock === false &&
    extracted.decodedAttestation &&
    extracted.decodedAttestation.payload &&
    typeof extracted.decodedAttestation.payload.issuedAt === 'string'
  ) {
    const parsedIssued = Date.parse(extracted.decodedAttestation.payload.issuedAt);
    if (Number.isFinite(parsedIssued)) {
      nowMs = parsedIssued + 1000;
      historicalClockAudit = true;
    }
  }

  const verdict = await verifyTrustAttestation(extracted.attestationInput, {
    expectedOrigin,
    expectedPayTo,
    expectedNetwork,
    trustedAttesterPublicKeys: trustedKeys,
    allowLoopbackHttp: Boolean(options.allowLoopbackHttp),
    nowMs,
    crypto: options.crypto
  });

  const att = verdict.attestation || extracted.decodedAttestation || null;
  let attestationHash = null;
  if (att && att.attestationVersion === ATTESTATION_VERSION && att.payload && typeof att.payload === 'object') {
    try {
      attestationHash = await sha256Hex(
        utf8ToBytes(canonicalize({ attestationVersion: att.attestationVersion, payload: att.payload })),
        { crypto: options.crypto }
      );
    } catch {
      attestationHash = null;
    }
  }

  const signerCanon = att && att.signature ? canonicalizeBase64Key32(att.signature.publicKey) : null;
  const paxiomCanon = canonicalizeBase64Key32(PAXIOM_LIVE_ATTESTER_PUBLIC_KEY);
  const customCanonSet = new Set(customKeys.map(canonicalizeBase64Key32).filter(Boolean));
  let keyPinStatus = 'untrusted';
  if (signerCanon && trustPaxiomRoot && signerCanon === paxiomCanon) {
    keyPinStatus = 'paxiom_root';
  } else if (signerCanon && customCanonSet.has(signerCanon)) {
    keyPinStatus = 'custom_pinned';
  }

  // Evaluate pure cryptographic signature integrity independently when pre-crypto checks (e.g. TTL or key pin) halted early
  let rawMathSigOk = verdict.valid;
  if (!verdict.valid && att && att.payload && att.signature && typeof att.payload.issuedAt === 'string') {
    const issuedMs = Date.parse(att.payload.issuedAt);
    if (Number.isFinite(issuedMs)) {
      const pureCheck = verifyTrustAttestationSync(att, {
        trustedAttesterPublicKeys: [att.signature.publicKey],
        allowLoopbackHttp: true,
        nowMs: issuedMs + 1000
      });
      rawMathSigOk = pureCheck.valid;
    }
  }

  const checks = {
    schema:
      verdict.code === 'malformed_attestation' ||
      verdict.code === 'unsupported_attestation_version' ||
      verdict.code === 'attestation_schema_invalid'
        ? 'fail'
        : 'pass',
    attesterKey:
      verdict.code === 'malformed_attestation' ||
      verdict.code === 'unsupported_attestation_version' ||
      verdict.code === 'attestation_schema_invalid'
        ? 'not_checked'
        : keyPinStatus !== 'untrusted'
        ? 'pass'
        : 'fail',
    signature:
      verdict.code === 'attestation_invalid_signature'
        ? 'fail'
        : verdict.valid
        ? 'pass'
        : rawMathSigOk
        ? (keyPinStatus === 'untrusted' ? 'valid_untrusted_key' : 'pass')
        : 'fail',
    ttl:
      verdict.code === 'attestation_invalid_ttl' ||
      verdict.code === 'attestation_not_yet_valid' ||
      verdict.code === 'attestation_expired'
        ? verdict.code.replace(/^attestation_/, '')
        : att
        ? (historicalClockAudit ? 'pass (at issuedAt)' : 'pass')
        : 'not_checked',
    originBinding:
      verdict.code === 'attestation_origin_mismatch'
        ? 'fail'
        : expectedOrigin
        ? (verdict.valid ? 'pass' : 'checked')
        : 'unpinned',
    payToBinding:
      verdict.code === 'attestation_payto_mismatch'
        ? 'fail'
        : expectedPayTo
        ? (verdict.valid ? 'pass' : 'checked')
        : 'unpinned',
    networkBinding:
      verdict.code === 'attestation_network_mismatch'
        ? 'fail'
        : expectedNetwork
        ? (verdict.valid ? 'pass' : 'checked')
        : 'unpinned'
  };

  let signatureVerdict;
  if (verdict.valid) {
    signatureVerdict = keyPinStatus === 'paxiom_root'
      ? `Verified (Ed25519 · Paxiom pinned root key ${att.signature.keyId})`
      : `Verified (Ed25519 · custom pinned attester key ${att.signature.keyId})`;
  } else if (verdict.code === 'untrusted_attester_key') {
    signatureVerdict = rawMathSigOk
      ? 'Rejected: valid Ed25519 signature, but signer publicKey is NOT in trustedAttesterPublicKeys'
      : 'Rejected: untrusted attester publicKey and invalid Ed25519 signature';
  } else if (!rawMathSigOk || verdict.code === 'attestation_invalid_signature') {
    signatureVerdict = 'Invalid: Ed25519 RFC 8032 signature check failed';
  } else {
    signatureVerdict = `Valid Ed25519 signature, but badge rejected (${verdict.code})`;
  }

  return {
    valid: verdict.valid,
    code: verdict.code,
    reason: verdict.reason,
    attestation: att,
    attestationHash,
    keyPinStatus,
    signatureVerdict,
    checks,
    historicalClockAudit,
    evaluatedAtIso: new Date(nowMs).toISOString(),
    extracted
  };
}

export function parseReceiptInput(rawText) {
  const trimmed = String(rawText || '').trim();
  if (!trimmed) {
    throw new Error('Paste a Payment-Receipt / X-Paxiom-Receipt header, HTTP 402 challenge, or paxiom.attestation.v0 token.');
  }
  if (trimmed.startsWith('{')) {
    const obj = JSON.parse(trimmed);
    if (obj && typeof obj === 'object' && obj.receipt && typeof obj.receipt === 'object') {
      return {
        receipt: obj.receipt,
        proofBundle: obj,
        sourceFormat: 'JSON proof bundle'
      };
    }
    return { receipt: obj, proofBundle: null, sourceFormat: 'JSON envelope' };
  }
  const stripped = trimmed.replace(/^(?:payment-receipt|x-paxiom-receipt)\s*:\s*/i, '').trim();
  return { receipt: decodeReceiptHeader(stripped), proofBundle: null, sourceFormat: 'Base64url HTTP header' };
}

function renderBadgeClass(result) {
  if (result.valid) return 'verdict-badge pass';
  if (
    result.trustState === 'settlement_claimed_not_checked' ||
    result.trustState === 'valid_signature_only'
  ) {
    return 'verdict-badge warn';
  }
  return 'verdict-badge fail';
}

function renderCheckPillClass(val) {
  if (
    val === 'pass' ||
    val === 'pass (at issuedAt)' ||
    val === 'verified' ||
    val === 'not_required' ||
    val === 'verify_only' ||
    val === 'verified_settled'
  ) {
    return 'check-val pass';
  }
  if (
    val === 'fail' ||
    val === 'error' ||
    val === 'failed' ||
    val === 'invalid' ||
    val === 'expired' ||
    val === 'invalid_ttl' ||
    val === 'not_yet_valid'
  ) {
    return 'check-val fail';
  }
  return 'check-val neutral';
}

export function extractProofBundleVerifyOptions(proofBundle) {
  const opts = {};
  if (proofBundle && typeof proofBundle === 'object') {
    if (proofBundle.settlementProof !== undefined) opts.settlementProof = proofBundle.settlementProof;
    if (proofBundle.claimProof !== undefined) opts.claimProof = proofBundle.claimProof;
    if (proofBundle.rootAttestation !== undefined) opts.rootAttestation = proofBundle.rootAttestation;
  }
  return opts;
}

function renderCheckRows(checksGrid, labels, checksObj) {
  const rows = [];
  for (const [key, label] of labels) {
    if (!checksObj || !Object.hasOwn(checksObj, key)) continue;
    const row = document.createElement('div');
    row.className = 'check-row';
    const nameSpan = document.createElement('span');
    nameSpan.className = 'check-name';
    nameSpan.textContent = label;
    const valSpan = document.createElement('span');
    valSpan.className = renderCheckPillClass(checksObj[key]);
    valSpan.textContent = checksObj[key];
    row.append(nameSpan, valSpan);
    rows.push(row);
  }
  checksGrid.replaceChildren(...rows);
}

function renderTrustBadgeCard(attResult) {
  const card = byId('trust-badge-card');
  if (!card) return;
  const att = attResult && attResult.attestation;
  if (!att || !att.payload) {
    card.hidden = true;
    return;
  }
  card.hidden = false;
  const p = att.payload;
  const tier = String(p.tier || 'unverified').toLowerCase();
  const tierEl = byId('badge-tier');
  tierEl.className = `tier-pill ${tier === 'bonded' || tier === 'verified' ? tier : 'unverified'}`;
  tierEl.textContent = `TIER: ${tier.toUpperCase()}`;

  byId('badge-origin').textContent = String(p.origin ?? 'n/a');
  byId('badge-payto').textContent = String(p.payTo ?? 'n/a');
  byId('badge-organic-score').textContent =
    typeof p.organicScore === 'number' ? `${p.organicScore} / 100` : 'n/a';
  byId('badge-fulfillment-bps').textContent =
    typeof p.fulfillmentBps === 'number'
      ? `${p.fulfillmentBps} bps (${(p.fulfillmentBps / 100).toFixed(2)}%)`
      : 'n/a';
  byId('badge-expires-at').textContent = String(p.expiresAt ?? 'n/a');

  const sigEl = byId('badge-sig-verdict');
  sigEl.textContent = attResult.signatureVerdict;
  sigEl.className = `badge-v ${attResult.valid ? 'check-val pass' : 'check-val fail'}`;
}

async function runVerification() {
  const receiptInput = byId('receipt-input').value;
  const outputInput = byId('output-input').value;
  const keysInput = byId('expected-keys-input').value;
  const payToInput = byId('expected-payto-input').value;
  const originInput = byId('expected-origin-input') ? byId('expected-origin-input').value : '';
  const attesterKeysInput = byId('attester-keys-input') ? byId('attester-keys-input').value : '';
  const trustPaxiom = byId('trust-paxiom-root').checked;
  const enforceLiveClock = byId('enforce-live-clock') ? byId('enforce-live-clock').checked : true;

  const badgeEl = byId('verdict-badge');
  const timingEl = byId('verdict-timing');
  const summaryEl = byId('verdict-summary');
  const hashEl = byId('verdict-hash');
  const checksGrid = byId('checks-grid');
  const decodedPre = byId('decoded-receipt');
  const explainPre = byId('explain-output');
  const decodedHeading = byId('decoded-heading');
  const digestHeading = byId('digest-heading');
  const badgeCard = byId('trust-badge-card');

  const t0 = performance.now();

  const customAttesterKeys = attesterKeysInput
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  // Branch 1: HTTP 402 Challenge or standalone paxiom.attestation.v0 Trust Badge
  const attInspection = await inspectTrustAttestationInput(receiptInput, {
    expectedOrigin: originInput,
    expectedPayTo: payToInput,
    trustPaxiomRoot: trustPaxiom,
    customAttesterPublicKeys: customAttesterKeys,
    enforceLiveClock
  });

  if (attInspection !== null) {
    const elapsedMs = (performance.now() - t0).toFixed(2);
    renderTrustBadgeCard(attInspection);

    if (attInspection.valid) {
      badgeEl.className = 'verdict-badge pass';
      badgeEl.textContent = '✓ VERIFIED TRUST BADGE';
    } else if (attInspection.code === 'missing_trust_attestation') {
      badgeEl.className = 'verdict-badge warn';
      badgeEl.textContent = '! NO TRUST BADGE IN 402';
    } else {
      badgeEl.className = 'verdict-badge fail';
      badgeEl.textContent = `✗ ${String(attInspection.code).toUpperCase()}`;
    }

    const clockNote = attInspection.historicalClockAudit
      ? ` · historical clock (${attInspection.evaluatedAtIso})`
      : '';
    timingEl.textContent = `${elapsedMs} ms · WebCrypto Ed25519 · ${attInspection.extracted.sourceFormat}${clockNote}`;
    summaryEl.textContent = attInspection.historicalClockAudit
      ? `${attInspection.reason} [Audited at fixture issuedAt; check "Enforce live system clock" to evaluate against live wall clock.]`
      : attInspection.reason;

    if (digestHeading) digestHeading.textContent = 'Attestation Signing Input Digest (SHA-256)';
    hashEl.textContent = attInspection.attestationHash || 'n/a';
    renderCheckRows(checksGrid, ATTESTATION_CHECK_LABELS, attInspection.checks);

    if (decodedHeading) {
      decodedHeading.textContent = attInspection.attestation
        ? 'Decoded Trust Badge (paxiom.attestation.v0)'
        : 'Decoded HTTP 402 Challenge';
    }
    decodedPre.textContent = JSON.stringify(
      attInspection.attestation || attInspection.extracted.challengeEnvelope || {},
      null,
      2
    );

    const lines = [
      `Verdict: ${attInspection.valid ? '✓ VERIFIED' : '✗ REJECTED'} (${attInspection.code})`,
      `Source carriage: ${attInspection.extracted.sourceFormat}`,
      `Signature verdict: ${attInspection.signatureVerdict}`
    ];
    if (attInspection.extracted.challenges.length > 0) {
      lines.push(
        `\nExtracted 402 payment terms:\n${JSON.stringify(
          attInspection.extracted.challenges.map((c) => ({
            scheme: c.scheme,
            network: c.network,
            asset: c.asset,
            amountAtomic: c.amountAtomicString,
            payTo: c.payTo
          })),
          null,
          2
        )}`
      );
    }
    if (attInspection.attestation && attInspection.attestation.payload) {
      try {
        const canonSigning = canonicalize({
          attestationVersion: attInspection.attestation.attestationVersion,
          payload: attInspection.attestation.payload
        });
        lines.push(`\nCanonical JCS signing preimage (${canonSigning.length} UTF-8 bytes):\n${canonSigning}`);
      } catch {
        // ignore canonicalization error on malformed payload
      }
    }
    explainPre.textContent = lines.join('\n');
    return;
  }

  // Branch 2: paxiom.receipt.v0 Delivery Receipt or Proof Bundle
  if (badgeCard) badgeCard.hidden = true;
  if (digestHeading) digestHeading.textContent = 'Signing Input Digest (receiptHash)';
  if (decodedHeading) decodedHeading.textContent = 'Decoded Receipt Envelope';

  let parsed;
  try {
    parsed = parseReceiptInput(receiptInput);
  } catch (err) {
    badgeEl.className = 'verdict-badge fail';
    badgeEl.textContent = 'MALFORMED INPUT';
    timingEl.textContent = `${(performance.now() - t0).toFixed(2)} ms · local parse`;
    summaryEl.textContent = String((err && err.message) || err);
    hashEl.textContent = 'n/a';
    checksGrid.replaceChildren();
    decodedPre.textContent = '';
    explainPre.textContent = '';
    return;
  }

  const { receipt, proofBundle, sourceFormat } = parsed;
  const opts = extractProofBundleVerifyOptions(proofBundle);

  const trimmedOut = outputInput.trim();
  if (trimmedOut !== '') {
    const mode = receipt?.payload?.delivery?.canonicalization || 'jcs-sha256';
    if (mode === 'raw-sha256') {
      opts.output = outputInput;
    } else {
      try {
        opts.output = JSON.parse(trimmedOut);
      } catch (err) {
        badgeEl.className = 'verdict-badge fail';
        badgeEl.textContent = 'INVALID OUTPUT JSON';
        timingEl.textContent = `${(performance.now() - t0).toFixed(2)} ms · local parse`;
        summaryEl.textContent = `Delivered output could not be parsed as JSON for jcs-sha256 verification: ${(err && err.message) || err}`;
        hashEl.textContent = 'n/a';
        checksGrid.replaceChildren();
        decodedPre.textContent = JSON.stringify(receipt, null, 2);
        explainPre.textContent = '';
        return;
      }
    }
  }

  const keyList = keysInput
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (keyList.length > 0) {
    opts.expectedIssuerPublicKeys = keyList;
  }
  if (payToInput.trim() !== '') {
    opts.expectedPayTo = payToInput.trim();
  }
  if (trustPaxiom) {
    opts.trustedVerifierPublicKeys = [PAXIOM_LIVE_VERIFIER_PUBLIC_KEY];
  }

  const result = await verifyReceipt(receipt, opts);
  const elapsedMs = (performance.now() - t0).toFixed(2);

  badgeEl.className = renderBadgeClass(result);
  badgeEl.textContent = result.valid ? '✓ VERIFIED' : `✗ ${String(result.trustState).toUpperCase()}`;
  timingEl.textContent = `${elapsedMs} ms · WebCrypto Ed25519 · ${sourceFormat}`;
  summaryEl.textContent = result.summary;
  hashEl.textContent = result.receiptHash || 'n/a';

  renderCheckRows(checksGrid, CHECK_LABELS, result.checks);

  decodedPre.textContent = JSON.stringify(receipt, null, 2);
  try {
    const canonSigning = canonicalize({
      receiptVersion: receipt.receiptVersion,
      payload: receipt.payload
    });
    explainPre.textContent = `${explain(result)}\n\nCanonical signing preimage (${canonSigning.length} UTF-8 bytes):\n${canonSigning}`;
  } catch {
    explainPre.textContent = explain(result);
  }
}

async function runX402Decode() {
  const chalVal = byId('x402-challenge-input') ? byId('x402-challenge-input').value.trim() : '';
  const sigVal = byId('x402-sig-input').value.trim();
  const resVal = byId('x402-res-input').value.trim();
  const outEl = byId('x402-decoded-output');
  if (!chalVal && !sigVal && !resVal) {
    outEl.textContent =
      'Paste a 402 challenge, PAYMENT-SIGNATURE, and/or PAYMENT-RESPONSE header above to inspect normalized CAIP-2 fields and any embedded paxiom.attestation.v0 Trust Badge.';
    return;
  }

  const report = {};
  if (sigVal || resVal) {
    report.x402Headers = parseX402Headers({
      paymentSignature: sigVal,
      paymentResponse: resVal
    });
  }
  if (chalVal) {
    const trustPaxiom = byId('trust-paxiom-root') ? byId('trust-paxiom-root').checked : true;
    const enforceLiveClock = byId('enforce-live-clock') ? byId('enforce-live-clock').checked : true;
    const customAttesterKeys = (byId('attester-keys-input') ? byId('attester-keys-input').value : '')
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const badgeCheck = await inspectTrustAttestationInput(chalVal, {
      expectedOrigin: byId('expected-origin-input') ? byId('expected-origin-input').value : '',
      expectedPayTo: byId('expected-payto-input') ? byId('expected-payto-input').value : '',
      trustPaxiomRoot: trustPaxiom,
      customAttesterPublicKeys: customAttesterKeys,
      enforceLiveClock
    });
    if (badgeCheck) {
      report.challenge402 = {
        sourceFormat: badgeCheck.extracted.sourceFormat,
        paymentTerms: badgeCheck.extracted.challenges.map((c) => ({
          scheme: c.scheme,
          network: c.network,
          asset: c.asset,
          amountAtomic: c.amountAtomicString,
          payTo: c.payTo
        })),
        trustBadgeVerification: {
          valid: badgeCheck.valid,
          code: badgeCheck.code,
          reason: badgeCheck.reason,
          signatureVerdict: badgeCheck.signatureVerdict,
          tier: badgeCheck.attestation?.payload?.tier ?? null,
          origin: badgeCheck.attestation?.payload?.origin ?? null,
          payTo: badgeCheck.attestation?.payload?.payTo ?? null,
          organicScore: badgeCheck.attestation?.payload?.organicScore ?? null,
          fulfillmentBps: badgeCheck.attestation?.payload?.fulfillmentBps ?? null,
          expiresAt: badgeCheck.attestation?.payload?.expiresAt ?? null,
          attestation: badgeCheck.attestation
        }
      };
    } else {
      report.challenge402 = {
        error: 'Could not parse HTTP 402 Payment-Required, WWW-Authenticate: Payment, or paxiom.attestation.v0 token.'
      };
    }
  }
  outEl.textContent = JSON.stringify(report, null, 2);
}

function resetOptionalBadgeFields() {
  if (byId('expected-origin-input')) byId('expected-origin-input').value = '';
  if (byId('attester-keys-input')) byId('attester-keys-input').value = '';
  if (byId('enforce-live-clock')) byId('enforce-live-clock').checked = true;
}

function loadPreset(kind) {
  if (kind === 'valid') {
    resetOptionalBadgeFields();
    byId('receipt-input').value = JSON.stringify(VALID_FIXTURE, null, 2);
    byId('output-input').value = JSON.stringify(DEMO_OUTPUT, null, 2);
    byId('expected-keys-input').value = VALID_FIXTURE.signature.publicKey;
    byId('expected-payto-input').value = '';
    return runVerification();
  }
  if (kind === 'claimed') {
    resetOptionalBadgeFields();
    byId('receipt-input').value = JSON.stringify(CLAIMED_FIXTURE, null, 2);
    byId('output-input').value = JSON.stringify(DEMO_OUTPUT, null, 2);
    byId('expected-keys-input').value = CLAIMED_FIXTURE.signature.publicKey;
    byId('expected-payto-input').value = '';
    return runVerification();
  }
  if (kind === 'tampered') {
    resetOptionalBadgeFields();
    byId('receipt-input').value = JSON.stringify(VALID_FIXTURE, null, 2);
    byId('output-input').value = JSON.stringify({ ...DEMO_OUTPUT, value: '999999' }, null, 2);
    byId('expected-keys-input').value = VALID_FIXTURE.signature.publicKey;
    byId('expected-payto-input').value = '';
    return runVerification();
  }
  if (kind === 'attestation') {
    byId('receipt-input').value = JSON.stringify(DEMO_402_CHALLENGE_FIXTURE, null, 2);
    byId('output-input').value = '';
    byId('expected-keys-input').value = '';
    byId('expected-payto-input').value = VALID_ATTESTATION_FIXTURE.payload.payTo;
    if (byId('expected-origin-input')) {
      byId('expected-origin-input').value = VALID_ATTESTATION_FIXTURE.payload.origin;
    }
    if (byId('attester-keys-input')) {
      byId('attester-keys-input').value = VALID_ATTESTATION_FIXTURE.signature.publicKey;
    }
    if (byId('enforce-live-clock')) {
      byId('enforce-live-clock').checked = false;
    }
    return runVerification();
  }
  return Promise.resolve();
}

async function mintFreshInBrowser() {
  resetOptionalBadgeFields();
  const kp = await generateReceiptKeyPair({ keyId: 'browser-ephemeral-01' });
  const payTo = '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4';
  const freshOutput = {
    ok: true,
    mintedInBrowser: true,
    issuedAt: new Date().toISOString(),
    runtime: 'WebCrypto Ed25519 (connect-src none)'
  };
  const { receiptHeader } = await issueReceipt({
    privateKey: kp.privateKeyPem,
    issuer: {
      name: 'Browser Demo Seller',
      uri: 'https://paxiom.org',
      keyId: kp.keyId,
      payTo
    },
    service: {
      name: 'Local WebCrypto Demo',
      resource: 'https://seller.example/v1/infer',
      method: 'POST'
    },
    request: {
      method: 'POST',
      resource: 'https://seller.example/v1/infer',
      body: JSON.stringify({ prompt: 'verify-delivery' })
    },
    payment: {
      scheme: 'exact',
      network: 'eip155:8453',
      asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
      amountAtomic: '20000',
      amountDisplay: '0.02',
      payTo,
      settlement: {
        status: 'verify_only',
        transactionHash: null,
        checkedByVerifier: false
      }
    },
    output: freshOutput,
    statusCode: 200
  });

  byId('receipt-input').value = `Payment-Receipt: ${receiptHeader}`;
  byId('output-input').value = JSON.stringify(freshOutput, null, 2);
  byId('expected-keys-input').value = kp.publicKey;
  byId('expected-payto-input').value = payTo;
  await runVerification();
}

function init() {
  const supportEl = byId('webcrypto-support');
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    supportEl.textContent = 'WebCrypto unavailable in this browser context';
    return;
  }
  supportEl.textContent = "Active · WebCrypto Ed25519 + SHA-256 · CSP connect-src 'none' (zero network calls)";

  byId('btn-verify').addEventListener('click', () => { runVerification(); });
  byId('btn-preset-valid').addEventListener('click', () => { loadPreset('valid'); });
  byId('btn-preset-claimed').addEventListener('click', () => { loadPreset('claimed'); });
  byId('btn-preset-tampered').addEventListener('click', () => { loadPreset('tampered'); });
  if (byId('btn-preset-attestation')) {
    byId('btn-preset-attestation').addEventListener('click', () => { loadPreset('attestation'); });
  }
  byId('btn-preset-mint').addEventListener('click', () => { mintFreshInBrowser(); });
  byId('btn-decode-x402').addEventListener('click', () => { runX402Decode(); });

  loadPreset('valid');
}

if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
}

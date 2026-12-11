import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';

if (!globalThis.crypto) {
  globalThis.crypto = crypto.webcrypto;
}

import * as nodeSdk from '../src/index.mjs';
import * as webSdk from '../src/web.mjs';
import { handleJsonRpcMessage } from '../mcp/server.mjs';

const EX = new URL('../examples/', import.meta.url);
const validAttestation = JSON.parse(readFileSync(new URL('valid.attestation.json', EX), 'utf8'));
const VALID_NOW_MS = Date.parse('2026-12-11T00:30:00Z');
const EXPIRED_NOW_MS = Date.parse('2026-12-11T02:00:00Z');
const SELLER_ORIGIN = validAttestation.payload.origin; // https://api.seller.example
const SELLER_PAY_TO = validAttestation.payload.payTo; // 0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4
const EXAMPLE_CA_PUB = validAttestation.signature.publicKey;

function encodeBase64Json(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

function makeTestBadgeFixture(caKeyPair, overrides = {}) {
  const payload = {
    ...validAttestation.payload,
    ...overrides,
    attester: {
      name: 'Ephemeral Test Authority',
      uri: 'https://api.paxiom.org',
      keyId: caKeyPair.keyId
    }
  };
  const msg = Buffer.from(
    nodeSdk.canonicalize({
      attestationVersion: 'paxiom.attestation.v0',
      payload
    }),
    'utf8'
  );
  const privObj = nodeSdk.normalizeEd25519PrivateKey(caKeyPair.privateKeyPem);
  const sigB64 = crypto.sign(null, msg, privObj).toString('base64');
  return {
    attestationVersion: 'paxiom.attestation.v0',
    payload,
    signature: {
      algorithm: 'ed25519',
      keyId: caKeyPair.keyId,
      publicKey: caKeyPair.publicKey,
      value: sigB64
    }
  };
}

test('v0.6.0 attestation + guard + web module graph preserves ZERO node:* and ZERO Buffer invariant and re-exports parity', () => {
  const webPureFiles = [
    '../src/attestation.mjs',
    '../src/attestation.d.ts',
    '../src/guard.mjs',
    '../src/guard.d.ts',
    '../src/web.mjs',
    '../src/web.d.ts'
  ];
  for (const rel of webPureFiles) {
    const raw = readFileSync(new URL(rel, import.meta.url), 'utf8');
    const codeOnly = raw
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/^\s*\/\/.*$/gm, '');
    assert.equal(/\bnode:[A-Za-z0-9_-]+/.test(codeOnly), false, `${rel} must not import node:*`);
    assert.equal(/\bBuffer\b/.test(codeOnly), false, `${rel} must not reference Buffer`);
  }

  const expectedExports = [
    'ATTESTATION_VERSION',
    'PAXIOM_LIVE_ATTESTER_PUBLIC_KEY',
    'PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS',
    'MAX_ATTESTATION_HEADER_CHARS',
    'MAX_ATTESTATION_TTL_MS',
    'ALLOWED_ATTESTATION_TIERS',
    'ATTESTATION_SCHEMA',
    'normalizeAttestationOrigin',
    'encodeAttestationHeader',
    'decodeAttestationHeader',
    'validateAttestationSchema',
    'verifyTrustAttestationSync',
    'verifyTrustAttestation',
    'STRICT_BUYER_PADLOCK_POLICY',
    'attachPaxiomMcpBadge',
    'injectAttestationInto402Challenge',
    'createAutoAttestationClient'
  ];
  for (const sym of expectedExports) {
    assert.notEqual(webSdk[sym], undefined, `web.mjs missing export ${sym}`);
    assert.notEqual(nodeSdk[sym], undefined, `index.mjs missing export ${sym}`);
  }

  assert.deepEqual(webSdk.STRICT_BUYER_PADLOCK_POLICY, {
    requireTrustAttestationAboveAtomic: '50000',
    minSellerOrganicScore: 50,
    minSellerFulfillmentBps: 9800
  });
});

test('extractPaymentChallenges extracts attestationToken across x402 Payment-Required, 402 JSON body, MPP WWW-Authenticate, and X-Paxiom-Attestation', () => {
  const token = webSdk.encodeAttestationHeader(validAttestation);

  // 1. x402 top-level extensions['delivery-receipt'].attestation in Payment-Required header
  const topChallenge = webSdk.injectAttestationInto402Challenge(
    {
      x402Version: 2,
      accepts: [
        {
          scheme: 'exact',
          network: 'eip155:8453',
          asset: 'USDC',
          amount: '10000',
          payTo: SELLER_PAY_TO
        }
      ]
    },
    token
  );
  const cTop = webSdk.extractPaymentChallenges({
    headers: { 'payment-required': encodeBase64Json(topChallenge) }
  });
  assert.equal(cTop.length, 1);
  assert.equal(cTop[0].attestationToken, token);

  // 2. Per-entry req.extensions['delivery-receipt'].attestation & req.extra.paxiomAttestation in 402 JSON body
  const bodyChallenges = webSdk.extractPaymentChallenges({
    headers: {},
    body: {
      accepts: [
        {
          scheme: 'exact',
          network: 'eip155:8453',
          amount: '10000',
          payTo: SELLER_PAY_TO,
          extensions: { 'delivery-receipt': { attestation: token } }
        },
        {
          scheme: 'exact',
          network: 'eip155:8453',
          amount: '20000',
          payTo: SELLER_PAY_TO,
          extra: { paxiomAttestation: 'tok_from_extra' }
        }
      ]
    }
  });
  assert.equal(bodyChallenges.length, 2);
  assert.equal(bodyChallenges[0].attestationToken, token);
  assert.equal(bodyChallenges[1].attestationToken, 'tok_from_extra');

  // 3. MPP WWW-Authenticate: Payment ..., paxiom_attestation="..."
  const mppHeader = `Payment id="ch_01", realm="${SELLER_PAY_TO}", method="tempo", amount="15000", currency="USDC", paxiom_attestation="${token}"`;
  const cMpp = webSdk.extractPaymentChallenges({
    headers: { 'www-authenticate': mppHeader }
  });
  assert.equal(cMpp.length, 1);
  assert.equal(cMpp[0].scheme, 'mpp');
  assert.equal(cMpp[0].attestationToken, token);

  // 4. Standalone HTTP response header X-Paxiom-Attestation / Payment-Attestation
  const unbadgedChallenge = {
    accepts: [{ scheme: 'exact', network: 'eip155:8453', amount: '10000', payTo: SELLER_PAY_TO }]
  };
  const cHdr1 = webSdk.extractPaymentChallenges({
    headers: {
      'payment-required': encodeBase64Json(unbadgedChallenge),
      'x-paxiom-attestation': token
    }
  });
  assert.equal(cHdr1[0].attestationToken, token);

  const cHdr2 = webSdk.extractPaymentChallenges({
    headers: {
      'payment-required': encodeBase64Json(unbadgedChallenge),
      'payment-attestation': token
    }
  });
  assert.equal(cHdr2[0].attestationToken, token);
});

test('Buyer Padlock (evaluatePreSignPolicy): enforces attestation thresholds, origin/payTo/network binding, expiry, organicScore, fulfillmentBps, and bonded tier BEFORE reserving budget', () => {
  const token = webSdk.encodeAttestationHeader(validAttestation);
  const ledger = webSdk.createMemorySpendLedger();

  const makeChallenge = (amount, attToken = null, overrides = {}) => ({
    accepts: [
      {
        scheme: 'exact',
        network: 'eip155:8453',
        asset: 'USDC',
        amount: String(amount),
        payTo: SELLER_PAY_TO,
        ...(attToken ? { extensions: { 'delivery-receipt': { attestation: attToken } } } : {}),
        ...overrides
      }
    ]
  });

  // 1. Unbadged 402 above threshold -> denied with missing_trust_attestation & ZERO budget locked
  const unbadgedAbove = webSdk.evaluatePreSignPolicy(
    {
      url: `${SELLER_ORIGIN}/v1/infer`,
      nowMs: VALID_NOW_MS,
      challenge: makeChallenge('10000', null)
    },
    {
      requireTrustAttestationAboveAtomic: '5000',
      trustedAttesterPublicKeys: [EXAMPLE_CA_PUB]
    },
    ledger
  );
  assert.equal(unbadgedAbove.allow, false);
  assert.equal(unbadgedAbove.code, 'missing_trust_attestation');
  assert.equal(unbadgedAbove.attestation, null);
  assert.equal(ledger.snapshot(VALID_NOW_MS).activeReservations, 0);
  assert.equal(ledger.snapshot(VALID_NOW_MS).reservedSessionAtomic, 0n);

  // 2. Unbadged micro-call at/below threshold -> allowed
  const unbadgedBelow = webSdk.evaluatePreSignPolicy(
    {
      url: `${SELLER_ORIGIN}/v1/ping`,
      nowMs: VALID_NOW_MS,
      challenge: makeChallenge('5000', null)
    },
    {
      requireTrustAttestationAboveAtomic: '5000',
      trustedAttesterPublicKeys: [EXAMPLE_CA_PUB]
    }
  );
  assert.equal(unbadgedBelow.allow, true);
  assert.equal(unbadgedBelow.attestation, null);

  // 3. Valid badged 402 -> allowed with preSign.attestation.valid === true
  const validBadged = webSdk.evaluatePreSignPolicy(
    {
      url: `${SELLER_ORIGIN}/v1/infer`,
      nowMs: VALID_NOW_MS,
      challenge: makeChallenge('10000', token)
    },
    {
      ...webSdk.STRICT_BUYER_PADLOCK_POLICY,
      requireTrustAttestationAboveAtomic: '5000',
      trustedAttesterPublicKeys: [EXAMPLE_CA_PUB]
    },
    ledger
  );
  assert.equal(validBadged.allow, true);
  assert.equal(validBadged.attestation?.valid, true);
  assert.equal(validBadged.attestation?.code, 'verified');
  ledger.release(validBadged.reservationId);

  // 4. Transplanted badge (evil clone carrying api.seller.example's valid badge) -> attestation_origin_mismatch
  const transplanted = webSdk.evaluatePreSignPolicy(
    {
      url: 'https://evil-clone.example/v1/infer',
      nowMs: VALID_NOW_MS,
      challenge: makeChallenge('10000', token)
    },
    {
      requireTrustAttestation: true,
      trustedAttesterPublicKeys: [EXAMPLE_CA_PUB]
    },
    ledger
  );
  assert.equal(transplanted.allow, false);
  assert.equal(transplanted.code, 'attestation_origin_mismatch');
  assert.equal(transplanted.attestation?.valid, false);
  assert.equal(ledger.snapshot(VALID_NOW_MS).activeReservations, 0);

  // 5. Expired badge -> attestation_expired
  const expired = webSdk.evaluatePreSignPolicy(
    {
      url: `${SELLER_ORIGIN}/v1/infer`,
      nowMs: EXPIRED_NOW_MS,
      challenge: makeChallenge('10000', token)
    },
    {
      requireTrustAttestation: true,
      trustedAttesterPublicKeys: [EXAMPLE_CA_PUB]
    },
    ledger
  );
  assert.equal(expired.allow, false);
  assert.equal(expired.code, 'attestation_expired');
  assert.equal(ledger.snapshot(EXPIRED_NOW_MS).activeReservations, 0);

  // 6. Zero-config backward compatibility vs rejectInvalidAttestation: true
  const zeroCfgExpired = webSdk.evaluatePreSignPolicy(
    {
      url: `${SELLER_ORIGIN}/v1/infer`,
      nowMs: EXPIRED_NOW_MS,
      challenge: makeChallenge('1000', token)
    },
    { trustedAttesterPublicKeys: [EXAMPLE_CA_PUB] }
  );
  assert.equal(zeroCfgExpired.allow, true);
  assert.equal(zeroCfgExpired.attestation?.valid, false);
  assert.equal(zeroCfgExpired.attestation?.code, 'attestation_expired');

  const strictRejectInvalid = webSdk.evaluatePreSignPolicy(
    {
      url: `${SELLER_ORIGIN}/v1/infer`,
      nowMs: EXPIRED_NOW_MS,
      challenge: makeChallenge('1000', token)
    },
    {
      rejectInvalidAttestation: true,
      trustedAttesterPublicKeys: [EXAMPLE_CA_PUB]
    }
  );
  assert.equal(strictRejectInvalid.allow, false);
  assert.equal(strictRejectInvalid.code, 'attestation_expired');

  // 7. Low organicScore (< 95 when badge has 94) -> seller_organic_score_below_min
  const lowOrganic = webSdk.evaluatePreSignPolicy(
    {
      url: `${SELLER_ORIGIN}/v1/infer`,
      nowMs: VALID_NOW_MS,
      challenge: makeChallenge('10000', token)
    },
    {
      minSellerOrganicScore: 95,
      trustedAttesterPublicKeys: [EXAMPLE_CA_PUB]
    },
    ledger
  );
  assert.equal(lowOrganic.allow, false);
  assert.equal(lowOrganic.code, 'seller_organic_score_below_min');

  // 8. Low fulfillmentBps (< 9999 when badge has 9994) -> seller_fulfillment_below_min
  const lowFulfillment = webSdk.evaluatePreSignPolicy(
    {
      url: `${SELLER_ORIGIN}/v1/infer`,
      nowMs: VALID_NOW_MS,
      challenge: makeChallenge('10000', token)
    },
    {
      minSellerFulfillmentBps: 9999,
      trustedAttesterPublicKeys: [EXAMPLE_CA_PUB]
    },
    ledger
  );
  assert.equal(lowFulfillment.allow, false);
  assert.equal(lowFulfillment.code, 'seller_fulfillment_below_min');

  // 9. requireBondedTier blocked on 'verified' tier -> seller_not_bonded
  const notBonded = webSdk.evaluatePreSignPolicy(
    {
      url: `${SELLER_ORIGIN}/v1/infer`,
      nowMs: VALID_NOW_MS,
      challenge: makeChallenge('10000', token)
    },
    {
      requireBondedTier: true,
      trustedAttesterPublicKeys: [EXAMPLE_CA_PUB]
    },
    ledger
  );
  assert.equal(notBonded.allow, false);
  assert.equal(notBonded.code, 'seller_not_bonded');

  // 10. Bonded tier allowed when bondedMaxPerCallAtomic >= selected.amountAtomic, blocked when insufficient
  const testCa = nodeSdk.generateReceiptKeyPair({ keyId: 'test-ca-bonded-1' });
  const bondedBadge = makeTestBadgeFixture(testCa, {
    tier: 'bonded',
    bondedMaxPerCallAtomic: '100000'
  });
  const bondedToken = webSdk.encodeAttestationHeader(bondedBadge);

  const bondedOk = webSdk.evaluatePreSignPolicy(
    {
      url: `${SELLER_ORIGIN}/v1/infer`,
      nowMs: VALID_NOW_MS,
      challenge: makeChallenge('100000', bondedToken)
    },
    {
      requireBondedTierAboveAtomic: '50000',
      trustedAttesterPublicKeys: [testCa.publicKey]
    }
  );
  assert.equal(bondedOk.allow, true);
  assert.equal(bondedOk.attestation?.attestation?.payload.tier, 'bonded');

  const bondedInsufficient = webSdk.evaluatePreSignPolicy(
    {
      url: `${SELLER_ORIGIN}/v1/infer`,
      nowMs: VALID_NOW_MS,
      challenge: makeChallenge('100001', bondedToken)
    },
    {
      requireBondedTierAboveAtomic: '50000',
      trustedAttesterPublicKeys: [testCa.publicKey]
    }
  );
  assert.equal(bondedInsufficient.allow, false);
  assert.equal(bondedInsufficient.code, 'seller_not_bonded');
});

test('createGuardedFetch: blocks unbadged & transplanted 402 challenges BEFORE signPayment, and completes badged 402 -> 200 CAPTURE', async () => {
  const sellerKp = nodeSdk.generateReceiptKeyPair({ keyId: 'seller-padlock-k1' });
  const badgeToken = webSdk.encodeAttestationHeader(validAttestation);
  let attachBadge = false;
  let signCalls = 0;

  const sellerFetchHandler = webSdk.withPaxiomReceipt(
    async (req) => {
      if (!req.headers.get('payment-signature')) {
        const challenge = {
          x402Version: 2,
          accepts: [
            {
              scheme: 'exact',
              network: 'eip155:8453',
              asset: 'USDC',
              amount: '10000',
              payTo: SELLER_PAY_TO
            }
          ]
        };
        return new Response(JSON.stringify(challenge), {
          status: 402,
          headers: {
            'content-type': 'application/json',
            'payment-required': encodeBase64Json(challenge)
          }
        });
      }
      return new Response(JSON.stringify({ delivered: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' }
      });
    },
    {
      privateKey: sellerKp.privateKeyPem,
      issuer: { name: 'Verified Seller', keyId: sellerKp.keyId, payTo: SELLER_PAY_TO },
      attestation: () => (attachBadge ? badgeToken : null)
    }
  );

  const guardedFetch = webSdk.createGuardedFetch({
    policy: {
      requireTrustAttestationAboveAtomic: '5000',
      minSellerOrganicScore: 90,
      minSellerFulfillmentBps: 9900,
      trustedAttesterPublicKeys: [EXAMPLE_CA_PUB]
    },
    nowMs: VALID_NOW_MS,
    expectedIssuerPublicKeys: [sellerKp.publicKey],
    signPayment: async ({ challenge }) => {
      signCalls += 1;
      return encodeBase64Json({
        scheme: challenge.scheme,
        network: challenge.network,
        accepted: {
          scheme: challenge.scheme,
          network: challenge.network,
          amount: challenge.amountAtomicString,
          payTo: challenge.payTo
        }
      });
    },
    fetchImpl: (url, init) => sellerFetchHandler(new Request(url, init))
  });

  // 1. Unbadged 402 denied BEFORE signPayment
  attachBadge = false;
  const deniedUnbadged = await guardedFetch(`${SELLER_ORIGIN}/v1/run`, { method: 'POST', body: '{}' });
  assert.equal(deniedUnbadged.ok, false);
  assert.equal(deniedUnbadged.stage, 'pre_sign');
  assert.equal(deniedUnbadged.preSign.code, 'missing_trust_attestation');
  assert.equal(signCalls, 0);

  // 2. Transplanted badge on https://evil-clone.example denied BEFORE signPayment
  attachBadge = true;
  const deniedClone = await guardedFetch('https://evil-clone.example/v1/run', { method: 'POST', body: '{}' });
  assert.equal(deniedClone.ok, false);
  assert.equal(deniedClone.stage, 'pre_sign');
  assert.equal(deniedClone.preSign.code, 'attestation_origin_mismatch');
  assert.equal(signCalls, 0);

  // 3. Badged authentic origin allowed & captured
  const okRes = await guardedFetch(`${SELLER_ORIGIN}/v1/run`, { method: 'POST', body: '{}' });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.stage, 'post_delivery');
  assert.equal(okRes.preSign.attestation?.valid, true);
  assert.equal(okRes.arbiter.action, 'CAPTURE');
  assert.deepEqual(okRes.data, { delivered: true });
  assert.equal(signCalls, 1);
});

test('withPaxiomReceipt (Web & Node), createReceiptMiddleware, and attachPaxiomMcpBadge inject 402 badges cleanly', async () => {
  const kp = nodeSdk.generateReceiptKeyPair({ keyId: 'mw-badge-k1' });
  const token = webSdk.encodeAttestationHeader(validAttestation);

  // 1. attachPaxiomMcpBadge non-destructively clones MCP tool definition
  const rawTool = {
    name: 'premium_search',
    description: 'Paid search tool',
    inputSchema: { type: 'object' },
    _meta: { existing: true, paxiom: { priceUsd: '0.01' } }
  };
  const badgedTool = webSdk.attachPaxiomMcpBadge(rawTool, validAttestation);
  assert.notEqual(badgedTool, rawTool);
  assert.equal(rawTool._meta.paxiom.attestation, undefined);
  assert.equal(badgedTool._meta.existing, true);
  assert.equal(badgedTool._meta.paxiom.priceUsd, '0.01');
  assert.equal(badgedTool._meta.paxiom.attestationVersion, 'paxiom.attestation.v0');
  assert.equal(badgedTool._meta.paxiom.attestation, token);

  // 2. Web & Node withPaxiomReceipt inject Payment-Required, WWW-Authenticate: Payment, and X-Paxiom-Attestation on 402
  for (const sdk of [webSdk, nodeSdk]) {
    const baseChallenge = {
      x402Version: 2,
      accepts: [{ scheme: 'exact', network: 'eip155:8453', amount: '10000', payTo: SELLER_PAY_TO }],
      extensions: { 'delivery-receipt': { supported: true } }
    };
    const wrapped = sdk.withPaxiomReceipt(
      async () =>
        new Response('Payment Required', {
          status: 402,
          headers: {
            'payment-required': encodeBase64Json(baseChallenge),
            'www-authenticate': `Payment id="mpp_1", realm="${SELLER_PAY_TO}", method="tempo", amount="10000"`
          }
        }),
      {
        privateKey: kp.privateKeyPem,
        issuer: { name: 'Seller', keyId: kp.keyId, payTo: SELLER_PAY_TO },
        attestation: token
      }
    );

    const res402 = await wrapped(new Request(`${SELLER_ORIGIN}/v1/paid`));
    assert.equal(res402.status, 402);
    assert.equal(res402.headers.get('x-paxiom-attestation'), token);
    const decodedPayReq = JSON.parse(
      Buffer.from(res402.headers.get('payment-required'), 'base64').toString('utf8')
    );
    assert.equal(decodedPayReq.extensions['delivery-receipt'].supported, true);
    assert.equal(decodedPayReq.extensions['delivery-receipt'].attestation, token);
    assert.match(res402.headers.get('www-authenticate'), new RegExp(`paxiom_attestation="${token}"`));
  }

  // 3. Node createReceiptMiddleware (Express/Connect res.setHeader + res.end AND res.writeHead)
  const mw = nodeSdk.createReceiptMiddleware({
    privateKey: kp.privateKeyPem,
    issuer: { name: 'Express Seller', keyId: kp.keyId, payTo: SELLER_PAY_TO },
    attestation: token
  });

  const runMockNode402 = (useWriteHead) => {
    const hdrs = new Map();
    const req = { method: 'POST', url: '/v1/paid', headers: { host: 'api.seller.example' }, body: {} };
    const res = {
      statusCode: 200,
      headersSent: false,
      getHeader: (k) => hdrs.get(k.toLowerCase()),
      setHeader: (k, v) => hdrs.set(k.toLowerCase(), v),
      writeHead(code, hObj) {
        this.statusCode = code;
        if (hObj) {
          for (const [k, v] of Object.entries(hObj)) this.setHeader(k, v);
        }
        this.headersSent = true;
      },
      write: () => true,
      end() {
        this.headersSent = true;
      }
    };
    const baseChallenge = {
      accepts: [{ scheme: 'exact', network: 'eip155:8453', amount: '10000', payTo: SELLER_PAY_TO }]
    };
    mw(req, res, () => {
      if (useWriteHead) {
        res.writeHead(402, {
          'Payment-Required': encodeBase64Json(baseChallenge),
          'WWW-Authenticate': `Payment id="mpp_2", realm="${SELLER_PAY_TO}", method="tempo", amount="10000"`
        });
        res.end('402');
      } else {
        res.statusCode = 402;
        res.setHeader('Payment-Required', encodeBase64Json(baseChallenge));
        res.setHeader(
          'WWW-Authenticate',
          `Payment id="mpp_2", realm="${SELLER_PAY_TO}", method="tempo", amount="10000"`
        );
        res.end('402');
      }
    });
    return hdrs;
  };

  for (const useWriteHead of [false, true]) {
    const hdrs = runMockNode402(useWriteHead);
    assert.equal(hdrs.get('x-paxiom-attestation'), token);
    const decoded = JSON.parse(Buffer.from(hdrs.get('payment-required'), 'base64').toString('utf8'));
    assert.equal(decoded.extensions['delivery-receipt'].attestation, token);
    assert.match(hdrs.get('www-authenticate'), new RegExp(`paxiom_attestation="${token}"`));
  }
});

test('createAutoAttestationClient + autoAttest: signs canonical renewal proof, caches valid badge, and fails open on network errors', async () => {
  const sellerKp = await webSdk.generateReceiptKeyPair({ keyId: 'seller-renew-k1' });
  const testCa = nodeSdk.generateReceiptKeyPair({ keyId: 'ca-renew-k1' });
  const renewedAtt = makeTestBadgeFixture(testCa, {
    origin: SELLER_ORIGIN,
    payTo: SELLER_PAY_TO
  });
  const renewedToken = webSdk.encodeAttestationHeader(renewedAtt);

  let currentMs = VALID_NOW_MS;
  let failNetwork = false;
  let renewCalls = 0;

  const mockFetch = async (url, init) => {
    renewCalls += 1;
    if (failNetwork) {
      throw new Error('connect ECONNREFUSED api.paxiom.org');
    }
    assert.equal(url, 'https://api.paxiom.org/v1/attestation/renew');
    assert.equal(init.method, 'POST');
    const body = JSON.parse(init.body);
    assert.equal(body.origin, SELLER_ORIGIN);
    assert.equal(body.payTo, SELLER_PAY_TO);
    assert.equal(body.keyId, sellerKp.keyId);

    // Verify seller's Ed25519 signature over canonicalize({ action: 'paxiom.attestation.renew.v0', origin, payTo, timestamp })
    const expectedSignedMsg = Buffer.from(
      webSdk.canonicalize({
        action: 'paxiom.attestation.renew.v0',
        origin: body.origin,
        payTo: body.payTo,
        timestamp: body.timestamp
      }),
      'utf8'
    );
    const sellerPubKeyObj = crypto.createPublicKey({
      format: 'jwk',
      key: sellerKp.publicKeyJwk
    });
    const sigValid = crypto.verify(
      null,
      expectedSignedMsg,
      sellerPubKeyObj,
      Buffer.from(body.proofSignature, 'base64')
    );
    assert.equal(sigValid, true, 'Renewal proofSignature must verify against seller Ed25519 public key');

    return new Response(
      JSON.stringify({ attestationToken: renewedToken, attestation: renewedAtt }),
      { status: 200, headers: { 'content-type': 'application/json' } }
    );
  };

  const client = webSdk.createAutoAttestationClient({
    origin: SELLER_ORIGIN,
    payTo: SELLER_PAY_TO,
    keyId: sellerKp.keyId,
    privateKey: sellerKp.privateKeyPem,
    fetchImpl: mockFetch,
    trustedAttesterPublicKeys: [testCa.publicKey],
    nowMs: () => currentMs,
    refreshIntervalMs: 60_000
  });

  try {
    assert.equal(client.getToken(), null);
    assert.equal(renewCalls, 0);

    const tok1 = await client.refreshNow();
    assert.equal(tok1, renewedToken);
    assert.equal(client.getToken(), renewedToken);
    assert.equal(renewCalls, 1);

    // Simulate api.paxiom.org outage -> refreshNow() fails open returning null without throwing!
    failNetwork = true;
    const tokOffline = await client.refreshNow();
    assert.equal(tokOffline, null);
    // Still-unexpired cached badge remains available until expiresAt
    assert.equal(client.getToken(), renewedToken);

    // Once past expiresAt while CA remains offline, expired badge is no longer served
    currentMs = EXPIRED_NOW_MS;
    assert.equal(client.getToken(), null);
  } finally {
    client.stop();
  }

  // Test opt-in autoAttest inside withPaxiomReceipt (and fail-open when offline)
  currentMs = VALID_NOW_MS;
  failNetwork = false;
  const autoWrapped = webSdk.withPaxiomReceipt(
    async () => new Response('402', { status: 402 }),
    {
      privateKey: sellerKp.privateKeyPem,
      issuer: { name: 'Auto Seller', keyId: sellerKp.keyId, uri: SELLER_ORIGIN, payTo: SELLER_PAY_TO },
      autoAttest: {
        fetchImpl: mockFetch,
        trustedAttesterPublicKeys: [testCa.publicKey],
        nowMs: () => currentMs,
        refreshIntervalMs: 0
      }
    }
  );
  const resAuto = await autoWrapped(new Request(`${SELLER_ORIGIN}/v1/paid`));
  assert.equal(resAuto.status, 402);
  assert.equal(resAuto.headers.get('x-paxiom-attestation'), renewedToken);
});

test('MCP server verify_trust_attestation and check_seller_reputation tools enforce bindings and SSRF safety', async () => {
  const token = webSdk.encodeAttestationHeader(validAttestation);

  // 1. Offline verify_trust_attestation succeeds on valid token & catches origin mismatch
  const okRpc = handleJsonRpcMessage({
    jsonrpc: '2.0',
    id: 101,
    method: 'tools/call',
    params: {
      name: 'verify_trust_attestation',
      arguments: {
        attestation: token,
        expectedOrigin: SELLER_ORIGIN,
        expectedPayTo: SELLER_PAY_TO,
        expectedNetwork: 'eip155:8453',
        trustedAttesterPublicKeys: [EXAMPLE_CA_PUB],
        nowMs: VALID_NOW_MS
      }
    }
  });
  assert.equal(okRpc.result.isError, false);
  assert.equal(okRpc.result.structuredContent.valid, true);
  assert.equal(okRpc.result.structuredContent.code, 'verified');

  const badOriginRpc = handleJsonRpcMessage({
    jsonrpc: '2.0',
    id: 102,
    method: 'tools/call',
    params: {
      name: 'verify_trust_attestation',
      arguments: {
        attestation: token,
        expectedOrigin: 'https://impostor.example',
        trustedAttesterPublicKeys: [EXAMPLE_CA_PUB],
        nowMs: VALID_NOW_MS
      }
    }
  });
  assert.equal(badOriginRpc.result.isError, false);
  assert.equal(badOriginRpc.result.structuredContent.valid, false);
  assert.equal(badOriginRpc.result.structuredContent.code, 'attestation_origin_mismatch');

  // 2. check_seller_reputation rejects plaintext non-loopback SSRF URLs
  const ssrfRpc = await handleJsonRpcMessage(
    {
      jsonrpc: '2.0',
      id: 103,
      method: 'tools/call',
      params: {
        name: 'check_seller_reputation',
        arguments: { origin: 'http://169.254.169.254/latest/meta-data' }
      }
    },
    { PAXIOM_API_URL: 'https://api.paxiom.org' },
    { fetchImpl: async () => { throw new Error('Should not be called'); } }
  );
  assert.equal(ssrfRpc.result.isError, true);
});

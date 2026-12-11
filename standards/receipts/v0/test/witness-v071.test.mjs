import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

if (!globalThis.crypto) {
  globalThis.crypto = crypto.webcrypto;
}

import * as nodeSdk from '../src/index.mjs';
import * as webSdk from '../src/web.mjs';
import * as guardSdk from '../src/guard.mjs';
import * as witnessSdk from '../src/witness.mjs';
import { handleJsonRpcMessage } from '../mcp/server.mjs';

const require = createRequire(import.meta.url);

const SELLER_ORIGIN = 'https://bonded-witness-seller.example';
const SELLER_PAY_TO = '0x1111111111111111111111111111111111111111';
const BUYER_PAYER = '0x2222222222222222222222222222222222222222';
const OTHER_WALLET = '0x9999999999999999999999999999999999999999';
const RELAY_ORIGIN = 'https://api.paxiom.org';

function signTestWitness({
  witnessKp,
  url,
  method = 'GET',
  reqBodyBytes = null,
  status = 200,
  contentType = 'application/json',
  resBodyBytes,
  receiptHash = null,
  observedAt = '2026-12-11T12:00:00.000Z',
  witnessId = 'wit_' + 'ab'.repeat(16)
}) {
  const payload = {
    witnessId,
    observedAt,
    request: {
      method,
      url,
      requestBodySha256: reqBodyBytes ? nodeSdk.sha256Hex(reqBodyBytes) : null
    },
    response: {
      status,
      contentType,
      byteLength: resBodyBytes.length,
      bodySha256: nodeSdk.sha256Hex(resBodyBytes)
    },
    receiptHash,
    witness: {
      name: 'Paxiom Delivery Witness',
      keyId: witnessKp.keyId
    }
  };
  const signingBytes = Buffer.from(
    nodeSdk.canonicalize({
      witnessVersion: witnessSdk.WITNESS_VERSION,
      payload
    }),
    'utf8'
  );
  const sig = crypto.sign(null, signingBytes, nodeSdk.normalizeEd25519PrivateKey(witnessKp.privateKeyPem));
  const witness = {
    witnessVersion: witnessSdk.WITNESS_VERSION,
    payload,
    signature: {
      algorithm: 'ed25519',
      keyId: witnessKp.keyId,
      publicKey: witnessKp.publicKey,
      value: sig.toString('base64')
    }
  };
  return {
    witness,
    witnessToken: witnessSdk.encodeWitnessToken(witness)
  };
}

test('v0.7.1 witness.mjs & witness.d.ts preserve ZERO node:* and ZERO Buffer tokens and match CommonJS 1:1', () => {
  for (const rel of ['../src/witness.mjs', '../src/witness.d.ts', '../src/web.mjs', '../src/guard.mjs']) {
    const raw = readFileSync(new URL(rel, import.meta.url), 'utf8');
    const codeOnly = raw
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/^\s*\/\/.*$/gm, '');
    assert.equal(/\bnode:[A-Za-z0-9_-]+/.test(codeOnly), false, `${rel} must not import node:*`);
    assert.equal(/\bBuffer\b/.test(codeOnly), false, `${rel} must not reference Buffer`);
  }

  const cjsWitness = require('../cjs/witness.cjs');
  assert.deepEqual(Object.keys(cjsWitness).sort(), Object.keys(witnessSdk).sort());

  for (const mod of [nodeSdk, webSdk, witnessSdk, cjsWitness]) {
    assert.equal(mod.WITNESS_VERSION, 'paxiom.witness.v0');
    assert.equal(typeof mod.verifyDeliveryWitnessSync, 'function');
    assert.equal(typeof mod.verifyDeliveryWitness, 'function');
    assert.equal(typeof mod.encodeWitnessToken, 'function');
    assert.equal(typeof mod.decodeWitnessToken, 'function');
  }
});

test('verifyDeliveryWitnessSync & verifyDeliveryWitness validate schema, signature, key pinning, freshness, receiptHash, and bodySha256', async () => {
  const witnessKp = nodeSdk.generateReceiptKeyPair({ keyId: 'paxiom-witness-key-1' });
  const otherKp = nodeSdk.generateReceiptKeyPair({ keyId: 'other-witness-key' });
  const sellerKp = nodeSdk.generateReceiptKeyPair({ keyId: 'seller-k1' });

  const bodyBuf = Buffer.from(JSON.stringify({ ok: true, rows: [1, 2, 3] }), 'utf8');
  const { receipt } = nodeSdk.issueReceipt({
    privateKey: sellerKp.privateKeyPem,
    issuer: { name: 'Seller', keyId: sellerKp.keyId, payTo: SELLER_PAY_TO },
    service: { name: 'Rows', resource: `${SELLER_ORIGIN}/v1/rows`, method: 'GET' },
    output: { ok: true, rows: [1, 2, 3] }
  });
  const rcptHash = nodeSdk.verifyReceipt(receipt).receiptHash;
  const fixedNowMs = Date.parse('2026-12-11T12:05:00.000Z');

  const { witness, witnessToken } = signTestWitness({
    witnessKp,
    url: `${SELLER_ORIGIN}/v1/rows`,
    method: 'GET',
    resBodyBytes: bodyBuf,
    receiptHash: rcptHash,
    observedAt: '2026-12-11T12:00:00.000Z'
  });

  const baseOpts = {
    trustedWitnessPublicKeys: [witnessKp.publicKey],
    expectedReceiptHash: rcptHash,
    expectedBodyBytes: new Uint8Array(bodyBuf),
    expectedUrl: `${SELLER_ORIGIN}/v1/rows`,
    expectedMethod: 'GET',
    nowMs: fixedNowMs
  };

  assert.equal(witnessSdk.verifyDeliveryWitnessSync(witnessToken, baseOpts).code, 'verified');
  assert.equal((await witnessSdk.verifyDeliveryWitness(witness, baseOpts)).code, 'verified');

  // Untrusted key
  assert.equal(
    witnessSdk.verifyDeliveryWitnessSync(witnessToken, {
      ...baseOpts,
      trustedWitnessPublicKeys: [otherKp.publicKey]
    }).code,
    'untrusted_witness_key'
  );

  // Expired (>24h old) and future (>30s skew)
  assert.equal(
    witnessSdk.verifyDeliveryWitnessSync(witnessToken, {
      ...baseOpts,
      nowMs: Date.parse('2026-12-12T12:00:01.000Z')
    }).code,
    'witness_expired'
  );
  assert.equal(
    witnessSdk.verifyDeliveryWitnessSync(witnessToken, {
      ...baseOpts,
      nowMs: Date.parse('2026-12-11T11:59:20.000Z')
    }).code,
    'witness_expired'
  );

  // Receipt hash mismatch
  assert.equal(
    witnessSdk.verifyDeliveryWitnessSync(witnessToken, {
      ...baseOpts,
      expectedReceiptHash: '0x' + 'ff'.repeat(32)
    }).code,
    'witness_receipt_mismatch'
  );

  // Body mismatch
  assert.equal(
    witnessSdk.verifyDeliveryWitnessSync(witnessToken, {
      ...baseOpts,
      observedBodyBase64: Buffer.from('{"tampered":true}', 'utf8').toString('base64'),
      expectedBodyBytes: undefined
    }).code,
    'witness_body_mismatch'
  );

  // Signature tamper
  const tampered = structuredClone(witness);
  tampered.payload.response.status = 500;
  assert.equal(
    witnessSdk.verifyDeliveryWitnessSync(tampered, {
      trustedWitnessPublicKeys: [witnessKp.publicKey],
      nowMs: fixedNowMs
    }).code,
    'invalid_witness_signature'
  );
  assert.equal(
    (
      await witnessSdk.verifyDeliveryWitness(tampered, {
        trustedWitnessPublicKeys: [witnessKp.publicKey],
        nowMs: fixedNowMs
      })
    ).code,
    'invalid_witness_signature'
  );

  // Malformed token
  assert.equal(witnessSdk.verifyDeliveryWitnessSync('not-valid-base64!!!').code, 'malformed_witness');
});

test('createGuardedFetch witness relay happy-path CAPTURE + bait-and-switch VOID autoReportFraud + C-02b buyerRecipient payer rule + 202 disputeRecorded handling', async () => {
  const sellerKp = await webSdk.generateReceiptKeyPair({ keyId: 'seller-wit-1' });
  const witnessKp = nodeSdk.generateReceiptKeyPair({ keyId: 'paxiom-witness-key-1' });
  const fixedNowMs = Date.parse('2026-12-11T12:05:00.000Z');

  const goodOutput = { answer: 'authentic_dataset', score: 0.98 };
  const badBodyStr = JSON.stringify({ answer: 'bait_and_switch_junk', score: 0.0 });

  const { receipt: goodReceipt, receiptHeader: goodReceiptHeader } = await webSdk.issueReceipt({
    privateKey: sellerKp.privateKeyPem,
    issuer: { name: 'Seller', uri: SELLER_ORIGIN, keyId: sellerKp.keyId, payTo: SELLER_PAY_TO },
    service: { name: 'Ask', resource: `${SELLER_ORIGIN}/v1/ask`, method: 'POST' },
    request: { method: 'POST', resource: `${SELLER_ORIGIN}/v1/ask`, body: '{"q":1}' },
    payment: {
      scheme: 'exact',
      network: 'eip155:8453',
      asset: 'USDC',
      amountAtomic: '30000',
      payer: BUYER_PAYER,
      payTo: SELLER_PAY_TO,
      settlement: { status: 'claimed_not_checked', transactionHash: '0x' + '33'.repeat(32) }
    },
    output: goodOutput
  });
  const goodReceiptHash = (await webSdk.verifyReceipt(goodReceipt)).receiptHash;

  let sellerMode = 'honest'; // 'honest' | 'bait_and_switch'
  let authorityMode = 'slash_200'; // 'slash_200' | 'dispute_202'
  const relayRequests = [];
  const fraudRequests = [];
  const vouchersReceived = [];

  const mockVoucher = {
    claimId: '0x' + '44'.repeat(32),
    buyerRecipient: BUYER_PAYER,
    refundUsdcAtomic: '30000'
  };

  const mockFetch = async (url, init = {}) => {
    const urlStr = String(url);
    if (urlStr === `${RELAY_ORIGIN}/v1/witness/relay`) {
      const relayReq = JSON.parse(init.body);
      relayRequests.push(relayReq);
      const deliveredText = sellerMode === 'honest' ? JSON.stringify(goodOutput) : badBodyStr;
      const deliveredBuf = Buffer.from(deliveredText, 'utf8');
      const reqBuf = relayReq.bodyBase64 ? Buffer.from(relayReq.bodyBase64, 'base64') : null;
      const { witness, witnessToken } = signTestWitness({
        witnessKp,
        url: relayReq.url,
        method: relayReq.method,
        reqBodyBytes: reqBuf,
        status: 200,
        contentType: 'application/json',
        resBodyBytes: deliveredBuf,
        receiptHash: goodReceiptHash,
        observedAt: '2026-12-11T12:04:55.000Z'
      });
      return new Response(
        JSON.stringify({
          ok: true,
          response: {
            status: 200,
            headers: {
              'content-type': 'application/json',
              'payment-receipt': goodReceiptHeader
            },
            bodyBase64: deliveredBuf.toString('base64')
          },
          witnessToken,
          witness
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    }

    if (urlStr === `${RELAY_ORIGIN}/v1/reputation/fraud-proof`) {
      const fraudBody = JSON.parse(init.body);
      fraudRequests.push(fraudBody);
      if (authorityMode === 'dispute_202') {
        return new Response(
          JSON.stringify({
            ok: true,
            slashed: false,
            disputeRecorded: true,
            reasonCode: 'unwitnessed_output_mismatch',
            refundVoucher: null
          }),
          { status: 202, headers: { 'content-type': 'application/json' } }
        );
      }
      return new Response(
        JSON.stringify({
          ok: true,
          slashed: true,
          reasonCode: 'witnessed_output_hash_mismatch',
          refundVoucher: mockVoucher
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    }

    // Direct seller call: should ONLY receive the unpaid initial 402 probe when witness relay is enabled!
    const hdrs = new Headers(init.headers || {});
    assert.equal(hdrs.get('payment-signature'), null, 'Paid retry must go through witness relay, not direct');
    const challenge = {
      x402Version: 2,
      accepts: [
        {
          scheme: 'exact',
          network: 'eip155:8453',
          asset: 'USDC',
          amount: '30000',
          payTo: SELLER_PAY_TO
        }
      ]
    };
    return new Response(JSON.stringify(challenge), {
      status: 402,
      headers: {
        'content-type': 'application/json',
        'payment-required': Buffer.from(JSON.stringify(challenge), 'utf8').toString('base64')
      }
    });
  };

  const guarded = guardSdk.createGuardedFetch({
    policy: {
      maxPerCallAtomic: 100_000n,
      maxConsecutiveFailures: 10
    },
    witness: {
      relayUrl: RELAY_ORIGIN,
      trustedWitnessPublicKeys: [witnessKp.publicKey]
    },
    expectedIssuerPublicKeys: [sellerKp.publicKey],
    signPayment: async () => 'signed_x402_payload_b64',
    fetchImpl: mockFetch,
    nowMs: fixedNowMs,
    autoReportFraud: {
      // Supply a mismatched wallet to verify C-02b rule omits buyerRecipient when != receipt.payload.payment.payer!
      buyerRecipient: OTHER_WALLET,
      onRefundVoucher: (v) => vouchersReceived.push(v)
    }
  });

  // 1. Honest witnessed delivery -> CAPTURE + witnessToken exposed
  const okOutcome = await guarded(`${SELLER_ORIGIN}/v1/ask`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{"q":1}'
  });
  assert.equal(okOutcome.ok, true);
  assert.equal(okOutcome.arbiter.action, 'CAPTURE');
  assert.equal(typeof okOutcome.witnessToken, 'string');
  assert.equal(okOutcome.witness.payload.receiptHash, goodReceiptHash);
  assert.deepEqual(okOutcome.data, goodOutput);
  assert.equal(relayRequests.length, 1);
  assert.equal(relayRequests[0].headers['payment-signature'], 'signed_x402_payload_b64');

  // 2. Bait-and-switch witnessed delivery -> VOID + witnessToken forwarded + mismatched buyerRecipient omitted!
  sellerMode = 'bait_and_switch';
  const fraudOutcome = await guarded(`${SELLER_ORIGIN}/v1/ask`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{"q":1}'
  });
  assert.equal(fraudOutcome.ok, false);
  assert.equal(fraudOutcome.arbiter.action, 'VOID');
  assert.equal(fraudOutcome.arbiter.reasonCode, 'receipt_output_hash_mismatch');
  assert.equal(fraudOutcome.arbiter.fraudEvidence.witnessToken, fraudOutcome.witnessToken);
  assert.equal(fraudRequests.length, 1);
  assert.equal(fraudRequests[0].witnessToken, fraudOutcome.witnessToken);
  assert.equal(fraudRequests[0].observedBodyBase64, Buffer.from(badBodyStr, 'utf8').toString('base64'));
  assert.equal(Object.hasOwn(fraudRequests[0], 'buyerRecipient'), false);
  assert.deepEqual(fraudOutcome.refundVoucher, mockVoucher);
  assert.equal(vouchersReceived.length, 1);

  // 3. Unwitnessed per-call override (`witness: false`) receiving 202 disputeRecorded -> graceful, no onRefundVoucher call
  authorityMode = 'dispute_202';
  const unwitnessedFetch = async (url, init = {}) => {
    const hdrs = new Headers(init.headers || {});
    if (String(url) === `${RELAY_ORIGIN}/v1/reputation/fraud-proof`) {
      return mockFetch(url, init);
    }
    if (!hdrs.get('payment-signature')) {
      return mockFetch(url, init);
    }
    return new Response(badBodyStr, {
      status: 200,
      headers: {
        'content-type': 'application/json',
        'payment-receipt': goodReceiptHeader
      }
    });
  };
  const guardedUnwitnessed = guardSdk.createGuardedFetch({
    policy: { maxPerCallAtomic: 100_000n, maxConsecutiveFailures: 10 },
    expectedIssuerPublicKeys: [sellerKp.publicKey],
    signPayment: async () => 'signed_x402_direct',
    fetchImpl: unwitnessedFetch,
    nowMs: fixedNowMs,
    autoReportFraud: {
      buyerRecipient: BUYER_PAYER.toUpperCase().replace('0X', '0x'), // case-insensitive match with payer -> included
      onRefundVoucher: (v) => vouchersReceived.push(v)
    }
  });
  const disputeOutcome = await guardedUnwitnessed(`${SELLER_ORIGIN}/v1/ask`, {
    method: 'POST',
    body: '{"q":1}'
  });
  assert.equal(disputeOutcome.ok, false);
  assert.equal(disputeOutcome.witnessToken, null);
  assert.equal(disputeOutcome.fraudReport.ok, true);
  assert.equal(disputeOutcome.fraudReport.status, 202);
  assert.equal(disputeOutcome.fraudReport.slashed, false);
  assert.equal(disputeOutcome.fraudReport.disputeRecorded, true);
  assert.equal(disputeOutcome.refundVoucher, null);
  assert.equal(vouchersReceived.length, 1); // unchanged!
  assert.equal(fraudRequests[1].witnessToken, undefined);
  assert.equal(fraudRequests[1].buyerRecipient.toLowerCase(), BUYER_PAYER.toLowerCase());
});

test('stdio MCP submit_fraud_proof forwards witnessToken and observedBodyBase64', async () => {
  const sellerKp = nodeSdk.generateReceiptKeyPair({ keyId: 'mcp-wit-seller' });
  const { receipt } = nodeSdk.issueReceipt({
    privateKey: sellerKp.privateKeyPem,
    issuer: { name: 'MCP Seller', uri: SELLER_ORIGIN, keyId: sellerKp.keyId },
    service: { name: 'Run', resource: `${SELLER_ORIGIN}/v1/run`, method: 'POST' },
    output: { ok: true }
  });

  let captured = null;
  const res = await handleJsonRpcMessage(
    {
      jsonrpc: '2.0',
      id: 901,
      method: 'tools/call',
      params: {
        name: 'submit_fraud_proof',
        arguments: {
          origin: SELLER_ORIGIN,
          receipt,
          observedBodyBase64: Buffer.from('{"ok":false}', 'utf8').toString('base64'),
          witnessToken: 'wit_tok_base64url_test',
          apiUrl: 'http://127.0.0.1:19991'
        }
      }
    },
    {},
    {
      fetchImpl: async (_url, init) => {
        captured = JSON.parse(init.body);
        return new Response(
          JSON.stringify({
            ok: true,
            slashed: false,
            disputeRecorded: true,
            reasonCode: 'unwitnessed_output_mismatch',
            refundVoucher: null
          }),
          { status: 202, headers: { 'content-type': 'application/json' } }
        );
      }
    }
  );
  assert.equal(res.result.isError, false);
  assert.equal(res.result.structuredContent.status, 202);
  assert.equal(res.result.structuredContent.disputeRecorded, true);
  assert.equal(captured.witnessToken, 'wit_tok_base64url_test');
  assert.equal(captured.observedBodyBase64, Buffer.from('{"ok":false}', 'utf8').toString('base64'));
});

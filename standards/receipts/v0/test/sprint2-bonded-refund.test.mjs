import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';

if (!globalThis.crypto) {
  globalThis.crypto = crypto.webcrypto;
}

import * as nodeSdk from '../src/index.mjs';
import * as clientSdk from '../src/client.mjs';
import * as webSdk from '../src/web.mjs';
import * as guardSdk from '../src/guard.mjs';
import { handleJsonRpcMessage, SERVER_INFO } from '../mcp/server.mjs';

const SELLER_ORIGIN = 'https://bonded-seller.example';
const SELLER_PAY_TO = '0x1111111111111111111111111111111111111111';
const BUYER_RECIPIENT = '0x2222222222222222222222222222222222222222';

function encodeBase64Json(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

test('v0.7.0 web & guard preserve ZERO node:* and ZERO Buffer tokens and export submitFraudProof + getBondStatus across entrypoints', () => {
  for (const rel of ['../src/web.mjs', '../src/web.d.ts', '../src/guard.mjs', '../src/guard.d.ts']) {
    const raw = readFileSync(new URL(rel, import.meta.url), 'utf8');
    const codeOnly = raw
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/^\s*\/\/.*$/gm, '');
    assert.equal(/\bnode:[A-Za-z0-9_-]+/.test(codeOnly), false, `${rel} must not import node:*`);
    assert.equal(/\bBuffer\b/.test(codeOnly), false, `${rel} must not reference Buffer`);
  }

  for (const mod of [webSdk, clientSdk, nodeSdk]) {
    assert.equal(typeof mod.submitFraudProof, 'function');
    assert.equal(typeof mod.getBondStatus, 'function');
  }
  assert.equal(typeof guardSdk.createGuardedFetch, 'function');
  assert.equal(SERVER_INFO.version, '0.9.10');
});

test('submitFraudProof encodes observedBodyBytes to observedBodyBase64 and returns slashed + refundVoucher', async () => {
  const kp = await webSdk.generateReceiptKeyPair({ keyId: 'bonded-k1' });
  const promisedOutput = { result: 'gold_tier_dataset', rows: 100 };
  const observedRawText = JSON.stringify({ error: 'bait_and_switch_stub' });
  const observedBytes = webSdk.utf8ToBytes(observedRawText);

  const { receipt } = await webSdk.issueReceipt({
    privateKey: kp.privateKeyPem,
    issuer: { name: 'Bonded Seller', uri: SELLER_ORIGIN, keyId: kp.keyId, payTo: SELLER_PAY_TO },
    service: { name: 'Data API', resource: `${SELLER_ORIGIN}/v1/data`, method: 'POST' },
    payment: {
      scheme: 'exact',
      network: 'eip155:8453',
      asset: 'USDC',
      amountAtomic: '50000',
      payer: BUYER_RECIPIENT,
      payTo: SELLER_PAY_TO,
      settlement: { status: 'claimed_not_checked', transactionHash: '0x' + 'ab'.repeat(32) }
    },
    output: promisedOutput
  });

  const mockVoucher = {
    voucherId: 'vch_8453_001',
    chainId: 8453,
    bondPool: '0x3333333333333333333333333333333333333333',
    seller: SELLER_PAY_TO,
    buyer: BUYER_RECIPIENT,
    amountAtomic: '50000',
    signature: '0x' + 'cd'.repeat(65)
  };

  let capturedReq = null;
  const report = await nodeSdk.submitFraudProof(
    {
      origin: `${SELLER_ORIGIN}/v1/data`,
      receipt,
      observedBodyBytes: observedBytes,
      observedOutput: { error: 'bait_and_switch_stub' },
      buyerRecipient: BUYER_RECIPIENT,
      fraudEvidence: { reasonCode: 'receipt_output_hash_mismatch', nonRepudiable: true }
    },
    {
      baseUrl: 'http://127.0.0.1:18787',
      apiKey: 'pax_buyer_key',
      fetchImpl: async (url, init) => {
        capturedReq = { url, method: init.method, headers: init.headers, body: JSON.parse(init.body) };
        return new Response(
          JSON.stringify({
            ok: true,
            slashed: true,
            refundVoucher: mockVoucher,
            reputation: { origin: SELLER_ORIGIN, tier: 'unverified', fulfillmentBps: 5000 }
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
    }
  );

  assert.equal(capturedReq.url, 'http://127.0.0.1:18787/v1/reputation/fraud-proof');
  assert.equal(capturedReq.method, 'POST');
  assert.equal(capturedReq.headers['x-api-key'], 'pax_buyer_key');
  assert.equal(capturedReq.body.origin, SELLER_ORIGIN);
  assert.equal(capturedReq.body.observedBodyBase64, Buffer.from(observedRawText, 'utf8').toString('base64'));
  assert.deepEqual(capturedReq.body.observedOutput, { error: 'bait_and_switch_stub' });
  assert.equal(capturedReq.body.buyerRecipient, BUYER_RECIPIENT);

  assert.equal(report.ok, true);
  assert.equal(report.status, 200);
  assert.equal(report.slashed, true);
  assert.deepEqual(report.refundVoucher, mockVoucher);
  assert.equal(report.reputation.tier, 'unverified');
  assert.equal(report.error, null);

  // SSRF / plaintext non-loopback baseUrl must throw
  await assert.rejects(
    () =>
      nodeSdk.submitFraudProof(
        { origin: SELLER_ORIGIN, receipt },
        { baseUrl: 'http://169.254.169.254' }
      ),
    /https:\/\//
  );
});

test('getBondStatus queries GET /v1/bonds/status and normalizes bonded coverage metadata', async () => {
  let calledUrl = null;
  const res = await webSdk.getBondStatus(
    { origin: `${SELLER_ORIGIN}/v1/tool`, payTo: SELLER_PAY_TO },
    {
      baseUrl: 'http://localhost:18787',
      fetchImpl: async (url, init) => {
        calledUrl = url;
        assert.equal(init.method, 'GET');
        return new Response(
          JSON.stringify({
            ok: true,
            origin: SELLER_ORIGIN,
            payTo: SELLER_PAY_TO,
            tier: 'bonded',
            bonded: true,
            availableBondAtomic: '5000000',
            bondedMaxPerCallAtomic: '250000'
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
    }
  );

  assert.equal(
    calledUrl,
    `http://localhost:18787/v1/bonds/status?origin=${encodeURIComponent(SELLER_ORIGIN)}&payTo=${encodeURIComponent(SELLER_PAY_TO)}`
  );
  assert.equal(res.ok, true);
  assert.equal(res.status, 200);
  assert.equal(res.bonded, true);
  assert.equal(res.tier, 'bonded');
  assert.equal(res.bondedMaxPerCallAtomic, '250000');
  assert.equal(res.availableBondAtomic, '5000000');
  assert.equal(res.error, null);

  await assert.rejects(() => webSdk.getBondStatus({}), /origin and\/or payTo/);
});

test('createGuardedFetch autoReportFraud automatically reports seller-signed output_hash_mismatch bait-and-switch, delivers refundVoucher, and fails open on 503 or network outage', async () => {
  const sellerKp = await webSdk.generateReceiptKeyPair({ keyId: 'bait-seller-k1' });
  const expectedGoodOutput = { prediction: 0.991, model: 'v7' };
  const switchedBadBody = JSON.stringify({ prediction: null, error: 'switched_after_signing' });

  // Seller signs receipt binding expectedGoodOutput, then serves switchedBadBody!
  const { receiptHeader: baitReceiptHeader } = await webSdk.issueReceipt({
    privateKey: sellerKp.privateKeyPem,
    issuer: { name: 'Bait Seller', uri: SELLER_ORIGIN, keyId: sellerKp.keyId, payTo: SELLER_PAY_TO },
    service: { name: 'Infer', resource: `${SELLER_ORIGIN}/v1/predict`, method: 'POST' },
    request: { method: 'POST', resource: `${SELLER_ORIGIN}/v1/predict`, body: '{"x":1}' },
    payment: {
      scheme: 'exact',
      network: 'eip155:8453',
      asset: 'USDC',
      amountAtomic: '40000',
      payer: BUYER_RECIPIENT,
      payTo: SELLER_PAY_TO,
      settlement: { status: 'claimed_not_checked', transactionHash: '0x' + '11'.repeat(32) }
    },
    output: expectedGoodOutput
  });

  const issuedVoucher = {
    voucherId: 'vch_auto_refund_01',
    buyer: BUYER_RECIPIENT,
    seller: SELLER_PAY_TO,
    amountAtomic: '40000',
    nonce: '0x' + '22'.repeat(32),
    signature: '0x' + 'ef'.repeat(65)
  };

  let authorityMode = 'issue_voucher'; // 'issue_voucher' | '503' | 'network_throw'
  let fraudProofPosts = [];
  const receivedVouchers = [];
  const voidDecisions = [];

  const mockFetch = async (url, init = {}) => {
    const urlStr = String(url);
    if (urlStr === 'https://api.paxiom.org/v1/reputation/fraud-proof') {
      const parsedBody = JSON.parse(init.body);
      fraudProofPosts.push(parsedBody);
      if (authorityMode === 'network_throw') {
        throw new Error('connect ECONNREFUSED api.paxiom.org');
      }
      if (authorityMode === '503') {
        return new Response(
          JSON.stringify({ ok: false, error: { code: 'authority_unavailable' } }),
          { status: 503, headers: { 'content-type': 'application/json' } }
        );
      }
      return new Response(
        JSON.stringify({
          ok: true,
          slashed: true,
          refundVoucher: issuedVoucher,
          reputation: { origin: SELLER_ORIGIN, tier: 'unverified', organicScore: 10 }
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    }

    // Mock seller endpoint
    const reqHeaders = new Headers(init.headers || {});
    if (!reqHeaders.get('payment-signature')) {
      const challenge = {
        x402Version: 2,
        accepts: [
          {
            scheme: 'exact',
            network: 'eip155:8453',
            asset: 'USDC',
            amount: '40000',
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

    return new Response(switchedBadBody, {
      status: 200,
      headers: {
        'content-type': 'application/json',
        'payment-receipt': baitReceiptHeader
      }
    });
  };

  const guardedFetch = webSdk.createGuardedFetch({
    policy: {
      maxPerCallAtomic: 100_000n,
      maxConsecutiveFailures: 10
    },
    expectedIssuerPublicKeys: [sellerKp.publicKey],
    signPayment: async ({ challenge }) =>
      encodeBase64Json({
        scheme: challenge.scheme,
        network: challenge.network,
        accepted: {
          scheme: challenge.scheme,
          network: challenge.network,
          amount: challenge.amountAtomicString,
          payTo: challenge.payTo
        }
      }),
    fetchImpl: mockFetch,
    autoReportFraud: {
      buyerRecipient: BUYER_RECIPIENT,
      onRefundVoucher: async (voucher, report) => {
        receivedVouchers.push({ voucher, slashed: report.slashed });
      }
    },
    onVoid: (decision) => {
      voidDecisions.push(decision);
    }
  });

  // 1. Bait-and-switch triggers VOID + nonRepudiable fraud proof + automatic refundVoucher delivery!
  const res1 = await guardedFetch(`${SELLER_ORIGIN}/v1/predict`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{"x":1}'
  });

  assert.equal(res1.ok, false);
  assert.equal(res1.stage, 'post_delivery');
  assert.equal(res1.arbiter.action, 'VOID');
  assert.equal(res1.arbiter.reasonCode, 'receipt_output_hash_mismatch');
  assert.equal(res1.arbiter.fraudEvidence.nonRepudiable, true);
  assert.equal(fraudProofPosts.length, 1);
  assert.equal(fraudProofPosts[0].origin, SELLER_ORIGIN);
  assert.equal(fraudProofPosts[0].buyerRecipient, BUYER_RECIPIENT);
  assert.equal(
    fraudProofPosts[0].observedBodyBase64,
    Buffer.from(switchedBadBody, 'utf8').toString('base64')
  );
  assert.deepEqual(res1.refundVoucher, issuedVoucher);
  assert.deepEqual(res1.arbiter.refundVoucher, issuedVoucher);
  assert.equal(res1.fraudReport.slashed, true);
  assert.equal(receivedVouchers.length, 1);
  assert.deepEqual(receivedVouchers[0], { voucher: issuedVoucher, slashed: true });
  assert.deepEqual(voidDecisions[0].refundVoucher, issuedVoucher);

  // 2. Fail-open resilience when upstream returns HTTP 503
  authorityMode = '503';
  const res503 = await guardedFetch(`${SELLER_ORIGIN}/v1/predict`, {
    method: 'POST',
    body: '{"x":1}'
  });
  assert.equal(res503.ok, false);
  assert.equal(res503.arbiter.action, 'VOID');
  assert.equal(res503.refundVoucher, null);
  assert.equal(res503.fraudReport.ok, false);
  assert.equal(res503.fraudReport.status, 503);
  assert.equal(receivedVouchers.length, 1); // no extra callback invocation

  // 3. Fail-open resilience when upstream throws ECONNREFUSED
  authorityMode = 'network_throw';
  const resOffline = await guardedFetch(`${SELLER_ORIGIN}/v1/predict`, {
    method: 'POST',
    body: '{"x":1}'
  });
  assert.equal(resOffline.ok, false);
  assert.equal(resOffline.arbiter.action, 'VOID');
  assert.equal(resOffline.refundVoucher, null);
  assert.equal(resOffline.fraudReport, null);
});

test('MCP submit_fraud_proof tool posts base64/JSON evidence and returns refundVoucher', async () => {
  const kp = nodeSdk.generateReceiptKeyPair({ keyId: 'mcp-fraud-k1' });
  const { receipt } = nodeSdk.issueReceipt({
    privateKey: kp.privateKeyPem,
    issuer: { name: 'MCP Seller', uri: SELLER_ORIGIN, keyId: kp.keyId, payTo: SELLER_PAY_TO },
    service: { name: 'Tool', resource: `${SELLER_ORIGIN}/v1/run`, method: 'POST' },
    output: { promised: true }
  });

  const observedB64 = Buffer.from('{"actual":false}', 'utf8').toString('base64');
  const rpcRes = await handleJsonRpcMessage(
    {
      jsonrpc: '2.0',
      id: 701,
      method: 'tools/call',
      params: {
        name: 'submit_fraud_proof',
        arguments: {
          origin: SELLER_ORIGIN,
          receipt,
          observedBodyBase64: observedB64,
          buyerRecipient: BUYER_RECIPIENT,
          apiUrl: 'http://127.0.0.1:19999'
        }
      }
    },
    {},
    {
      fetchImpl: async (url, init) => {
        assert.equal(url, 'http://127.0.0.1:19999/v1/reputation/fraud-proof');
        const body = JSON.parse(init.body);
        assert.equal(body.origin, SELLER_ORIGIN);
        assert.equal(body.observedBodyBase64, observedB64);
        assert.equal(body.buyerRecipient, BUYER_RECIPIENT);
        return new Response(
          JSON.stringify({
            ok: true,
            slashed: true,
            refundVoucher: { voucherId: 'vch_mcp_701', amountAtomic: '10000' }
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
    }
  );

  assert.equal(rpcRes.result.isError, false);
  assert.equal(rpcRes.result.structuredContent.ok, true);
  assert.equal(rpcRes.result.structuredContent.slashed, true);
  assert.equal(rpcRes.result.structuredContent.refundVoucher.voucherId, 'vch_mcp_701');
});

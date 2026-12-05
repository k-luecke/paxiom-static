import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';
import {
  generateReceiptKeyPair,
  withPaxiomReceipt,
  verifyResponseReceipt,
  extractPaymentChallenges,
  evaluatePreSignPolicy,
  createMemorySpendLedger,
  paxiomCloud,
  createCloudVaultSink,
  resolveCloudVaultOrigin
} from '../src/index.mjs';
import * as webSdk from '../src/web.mjs';

const require = createRequire(import.meta.url);

test('resolveCloudVaultOrigin enforces https:// except loopback http:// and blocks credentials', () => {
  assert.equal(resolveCloudVaultOrigin(), 'https://api.paxiom.org');
  assert.equal(resolveCloudVaultOrigin('http://127.0.0.1:8787/v1'), 'http://127.0.0.1:8787');
  assert.throws(() => resolveCloudVaultOrigin('http://api.paxiom.org'), TypeError);
  assert.throws(() => resolveCloudVaultOrigin('https://user:secret@api.paxiom.org'), TypeError);
  assert.throws(() => createCloudVaultSink({ apiKey: '' }), TypeError);
});

test('paxiomCloud plugs directly into withPaxiomReceipt onReceipt hook and streams receipts + guard events', async () => {
  const capturedCalls = [];
  const mockFetch = async (url, init) => {
    capturedCalls.push({ url, method: init.method, headers: init.headers, body: init.body });
    if (url.includes('/v1/vault/ingest')) {
      return new Response(JSON.stringify({ ok: true, entry: { seq: capturedCalls.length }, chainHeadHash: 'abc123' }), {
        status: 201,
        headers: { 'content-type': 'application/json' }
      });
    }
    if (url.includes('/v1/vault/entries')) {
      return new Response(JSON.stringify({ ok: true, totalStored: 2, entries: [{ seq: 1 }, { seq: 2 }] }), {
        status: 200,
        headers: { 'content-type': 'application/json' }
      });
    }
    if (url.includes('format=csv')) {
      return new Response('seq,trustState\r\n1,verified\r\n', {
        status: 200,
        headers: { 'content-type': 'text/csv' }
      });
    }
    return new Response(JSON.stringify({ ok: true, entries: [] }), { status: 200 });
  };

  const sink = paxiomCloud({
    apiKey: 'pxm_live_test_vault_key_01',
    baseUrl: 'http://127.0.0.1:8787',
    project: 'checkout-agent',
    environment: 'staging',
    autoSettleCheck: true,
    fetch: mockFetch
  });

  const kp = generateReceiptKeyPair({ keyId: 'seller-01' });
  const handler = withPaxiomReceipt(
    async () =>
      new Response(JSON.stringify({ ok: true, price: '42.10' }), {
        status: 200,
        headers: { 'content-type': 'application/json' }
      }),
    {
      privateKey: kp.privateKeyPem,
      issuer: { name: 'Seller', keyId: kp.keyId },
      serviceName: 'Quote Service',
      onReceipt: sink
    }
  );

  const res = await handler(new Request('https://seller.example/v1/quote', { method: 'GET' }));
  assert.equal(res.status, 200);
  assert.ok(res.headers.get('Payment-Receipt'));

  await new Promise((r) => setTimeout(r, 10));
  assert.equal(capturedCalls.length, 1);
  const firstBody = JSON.parse(capturedCalls[0].body);
  assert.equal(firstBody.kind, 'receipt');
  assert.equal(firstBody.project, 'checkout-agent');
  assert.equal(firstBody.environment, 'staging');
  assert.equal(firstBody.autoSettleCheck, true);
  assert.equal(firstBody.receipt.receiptVersion, 'paxiom.receipt.v0');

  const guardRes = await sink({
    allow: false,
    code: 'spoofed_asset',
    origin: 'https://rogue.example',
    network: 'eip155:8453'
  });
  assert.equal(guardRes.ok, true);
  const secondBody = JSON.parse(capturedCalls[1].body);
  assert.equal(secondBody.kind, 'guard_event');
  assert.equal(secondBody.event.code, 'spoofed_asset');

  const listed = await sink.listEntries({ kind: 'receipt', limit: 10 });
  assert.equal(listed.ok, true);
  assert.equal(listed.totalStored, 2);

  const csvExport = await sink.exportAudit({ format: 'csv' });
  assert.equal(csvExport.ok, true);
  assert.match(csvExport.csv, /seq,trustState/);

  const cjsCloud = require('../cjs/cloud.cjs');
  assert.equal(typeof cjsCloud.paxiomCloud, 'function');
  assert.equal(typeof cjsCloud.createCloudVaultSink, 'function');
});

test('Collision-free MPP (wevm/mppx) interop: preserves MPP Payment-Receipt, binds reference into X-Paxiom-Receipt, and verifies across Node + WebCrypto', async () => {
  const kp = generateReceiptKeyPair({ keyId: 'mpp-seller-01' });
  const mppReceiptJson = {
    method: 'stripe',
    reference: 'pi_3Qx9988776655',
    status: 'success',
    timestamp: '2026-12-05T00:00:00Z'
  };
  const mppReceiptB64Url = Buffer.from(JSON.stringify(mppReceiptJson), 'utf8').toString('base64url');

  // 1. Unsigned MPP-only response (seller has not added Paxiom yet) -> present: false, mppReceiptPresent: true
  const mppOnlyRes = new Response(JSON.stringify({ data: 'hello' }), {
    status: 200,
    headers: { 'content-type': 'application/json', 'Payment-Receipt': mppReceiptB64Url }
  });
  const mppOnlyVerdict = verifyResponseReceipt(mppOnlyRes, { output: { data: 'hello' } });
  assert.equal(mppOnlyVerdict.present, false);
  assert.equal(mppOnlyVerdict.mppReceiptPresent, true);
  assert.equal(mppOnlyVerdict.mppReceipt.reference, 'pi_3Qx9988776655');

  // 2. Dual-stacked mppx + withPaxiomReceipt -> preserves MPP Payment-Receipt & signs X-Paxiom-Receipt!
  const dualHandler = withPaxiomReceipt(
    async () =>
      new Response(JSON.stringify({ data: 'protected_mpp_payload', score: 99 }), {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'Payment-Receipt': mppReceiptB64Url
        }
      }),
    {
      privateKey: kp.privateKeyPem,
      issuer: { name: 'MPP Seller', keyId: kp.keyId },
      serviceName: 'MPP Data API'
    }
  );

  const dualRes = await dualHandler(
    new Request('https://api.mpp.example/v1/score', {
      method: 'GET',
      headers: { authorization: 'Payment eyJzcHQiOiJzcHRfMTIzIn0' }
    })
  );
  // MPP Payment-Receipt MUST remain untouched for mppx/client!
  assert.equal(dualRes.headers.get('Payment-Receipt'), mppReceiptB64Url);
  assert.ok(dualRes.headers.get('X-Paxiom-Receipt'));
  assert.notEqual(dualRes.headers.get('Payment-Receipt'), dualRes.headers.get('X-Paxiom-Receipt'));

  const payload = await dualRes.json();
  const verifiedNode = verifyResponseReceipt(dualRes, {
    output: payload,
    expectedIssuerPublicKeys: [kp.publicKey]
  });
  assert.equal(verifiedNode.valid, true);
  assert.equal(verifiedNode.trustState, 'verified');
  assert.equal(verifiedNode.mppReceipt.reference, 'pi_3Qx9988776655');
  assert.equal(verifiedNode.receipt.payload.payment.scheme, 'mpp');
  assert.equal(verifiedNode.receipt.payload.payment.network, 'stripe');
  assert.equal(verifiedNode.receipt.payload.evidence[0].uri, 'urn:mpp:stripe:pi_3Qx9988776655');

  // WebCrypto verifyResponseReceipt parity (pass nodeCrypto.webcrypto for Node 18 compatibility)
  const verifiedWeb = await webSdk.verifyResponseReceipt(dualRes, {
    output: payload,
    expectedIssuerPublicKeys: [kp.publicKey],
    crypto: nodeCrypto.webcrypto
  });
  assert.equal(verifiedWeb.valid, true);
  assert.equal(verifiedWeb.trustState, 'verified');

  // 3. Tamper attack: swapping a different MPP Payment-Receipt onto a signed X-Paxiom-Receipt MUST fail!
  const swappedMppB64 = Buffer.from(
    JSON.stringify({ method: 'stripe', reference: 'pi_FORGED_OTHER', status: 'success' }),
    'utf8'
  ).toString('base64url');
  const forgedHeaders = {
    'Payment-Receipt': swappedMppB64,
    'X-Paxiom-Receipt': dualRes.headers.get('X-Paxiom-Receipt')
  };
  const forgedCheck = verifyResponseReceipt({ headers: forgedHeaders }, {
    output: payload,
    expectedIssuerPublicKeys: [kp.publicKey]
  });
  assert.equal(forgedCheck.valid, false);
  assert.equal(forgedCheck.trustState, 'settlement_failed');
});

test('Buyer Firewall (@paxiom/receipts/guard) parses RFC/MPP WWW-Authenticate: Payment challenges across Tempo & Stripe', () => {
  const tempoReq = Buffer.from(
    JSON.stringify({
      method: 'tempo',
      amountAtomic: '25000',
      asset: 'USDC',
      recipient: '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4'
    }),
    'utf8'
  ).toString('base64url');
  const wwwAuthTempo = `Payment id="ch_tempo_1", realm="api.tempo-seller.xyz", method="tempo", intent="charge", request="${tempoReq}"`;

  const challenges = extractPaymentChallenges({
    headers: { 'WWW-Authenticate': wwwAuthTempo }
  });
  assert.equal(challenges.length, 1);
  assert.equal(challenges[0].scheme, 'mpp');
  assert.equal(challenges[0].network, 'eip155:4217');
  assert.equal(challenges[0].amountAtomicString, '25000');

  const ledger = createMemorySpendLedger();
  const decision = evaluatePreSignPolicy(
    {
      url: 'https://api.tempo-seller.xyz/v1/inference',
      challenge: { headers: { 'WWW-Authenticate': wwwAuthTempo } }
    },
    {
      maxPerCallAtomic: '50000',
      maxSessionAtomic: '100000',
      allowedNetworks: ['eip155:4217'],
      allowedAssets: ['USDC'],
      allowedPayTo: ['0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4']
    },
    ledger
  );
  assert.equal(decision.allow, true);
  assert.ok(decision.reservationId);
});

test('paxiomCloud never throws into caller hot path by default when upstream vault returns 503', async () => {
  const errors = [];
  const sink = paxiomCloud({
    apiKey: 'pxm_live_test',
    fetch: async () => new Response(JSON.stringify({ error: { code: 'overloaded', message: 'Busy' } }), { status: 503 }),
    onError: (e) => errors.push(e)
  });

  const out = await sink({ allow: false, code: 'circuit_breaker_open' });
  assert.equal(out.ok, false);
  assert.equal(out.status, 503);
  assert.equal(errors.length, 1);
});

import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createServer } from '../server.mjs';
import { generateReceiptKeyPair } from '../../../standards/receipts/v0/src/issue.mjs';
import { BASE_SEPOLIA_USDC } from '../x402-testnet-echo.mjs';

async function withServer(options, fn) {
  const srv = createServer(options);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}

async function withHttpServer(handler, fn) {
  const srv = http.createServer(handler);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}

test('Base Sepolia /v1/testnet/x402/echo negotiates unpaid 402 (v1 & v2), settles via facilitator, and mints offline-verifiable Payment-Receipt', async () => {
  const kp = generateReceiptKeyPair({ keyId: 'paxiom-testnet-conformance-1' });
  const fakeTxHash = '0x' + 'ab'.repeat(32);
  const fakePayer = '0x1111111111111111111111111111111111111111';

  await withHttpServer(
    (req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        if (req.url === '/verify') {
          assert.equal(body.paymentRequirements.asset, BASE_SEPOLIA_USDC);
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ isValid: true, payer: fakePayer }));
          return;
        }
        if (req.url === '/settle') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              success: true,
              network: body.paymentRequirements.network,
              transaction: fakeTxHash,
              payer: fakePayer
            })
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });
    },
    async (facilitatorUrl) => {
      await withServer(
        {
          env: {
            PAXIOM_SIGNING_PRIVATE_KEY_PEM: kp.privateKeyPem,
            PAXIOM_SIGNING_KEY_ID: kp.keyId,
            X402_TESTNET_FACILITATOR_URL: facilitatorUrl
          }
        },
        async (base) => {
          // 1. Unpaid POST -> 402 with PAYMENT-REQUIRED header (CAIP-2 eip155:84532 default)
          const unpaidRes = await fetch(`${base}/v1/testnet/x402/echo`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ probe: 'optitransfer-x402-conformance' })
          });
          assert.equal(unpaidRes.status, 402);
          const prHeader = unpaidRes.headers.get('payment-required');
          assert.ok(prHeader, 'Expected PAYMENT-REQUIRED header on 402');
          const unpaidJson = await unpaidRes.json();
          assert.equal(unpaidJson.accepts[0].network, 'eip155:84532');
          assert.equal(unpaidJson.accepts[0].asset, BASE_SEPOLIA_USDC);
          assert.equal(unpaidJson.accepts[0].maxAmountRequired, '1000');

          // 2. Unpaid GET with ?network=base-sepolia -> 402 with v1 network label
          const unpaidV1 = await fetch(`${base}/v1/testnet/x402/echo?network=base-sepolia`);
          assert.equal(unpaidV1.status, 402);
          const unpaidV1Json = await unpaidV1.json();
          assert.equal(unpaidV1Json.accepts[0].network, 'base-sepolia');

          // 3. Paid POST -> 200 with PAYMENT-RESPONSE + Ed25519 Payment-Receipt
          const paymentToken = Buffer.from(
            JSON.stringify({
              x402Version: 2,
              scheme: 'exact',
              network: 'eip155:84532',
              payload: { signature: '0xdeadbeef' }
            }),
            'utf8'
          ).toString('base64');

          const reqBody = JSON.stringify({ caller: 'payagentic', nonce: 42 });
          const paidRes = await fetch(`${base}/v1/testnet/x402/echo`, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              'payment-signature': paymentToken
            },
            body: reqBody
          });
          assert.equal(paidRes.status, 200);
          assert.ok(paidRes.headers.get('payment-response'));
          assert.ok(paidRes.headers.get('x-payment-response'));
          const receiptHeader = paidRes.headers.get('payment-receipt');
          assert.ok(receiptHeader);
          assert.equal(receiptHeader, paidRes.headers.get('x-paxiom-receipt'));

          const paidBody = await paidRes.json();
          assert.equal(paidBody.ok, true);
          assert.equal(paidBody.settlementTxHash, fakeTxHash);
          assert.deepEqual(paidBody.echo, { caller: 'payagentic', nonce: 42 });

          // 4. Verify minted Payment-Receipt offline via POST /v1/receipt/verify
          const decodedReceipt = JSON.parse(
            Buffer.from(receiptHeader, 'base64url').toString('utf8')
          );
          const verifyRes = await fetch(`${base}/v1/receipt/verify`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              receipt: decodedReceipt,
              output: paidBody,
              expectedIssuerPublicKeys: [kp.publicKey]
            })
          });
          assert.equal(verifyRes.status, 200);
          const verifyJson = await verifyRes.json();
          assert.equal(verifyJson.trustState, 'settlement_claimed_not_checked');
          assert.equal(verifyJson.checks.schema, 'pass');
          assert.equal(verifyJson.checks.signature, 'pass');
          assert.equal(verifyJson.checks.issuerAuthorization, 'pass');
          assert.equal(verifyJson.checks.outputHash, 'pass');
        }
      );
    }
  );
});

test('DvP Clearinghouse authority routes (/v1/facilitator/preflight, /v1/clearing/execute-dvp, /v1/clearing/epoch/proof) return 404 without upstream and proxy cleanly when configured', async () => {
  await withServer({ env: {} }, async (base) => {
    for (const [m, p] of [
      ['POST', '/v1/facilitator/preflight'],
      ['POST', '/v1/clearing/execute-dvp'],
      ['GET', '/v1/clearing/epoch/proof?leafIndex=0']
    ]) {
      const r = await fetch(`${base}${p}`, {
        method: m,
        ...(m === 'POST' ? { headers: { 'content-type': 'application/json' }, body: '{}' } : {})
      });
      assert.equal(r.status, 404);
    }
  });

  await withHttpServer(
    (req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, proxiedPath: req.url, method: req.method }));
    },
    async (upstreamBase) => {
      await withServer(
        { env: { PAXIOM_AUTHORITY_UPSTREAM_URL: upstreamBase } },
        async (base) => {
          const r1 = await fetch(`${base}/v1/facilitator/preflight`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ url: 'https://seller.example/api' })
          });
          assert.equal(r1.status, 200);
          assert.deepEqual(await r1.json(), {
            ok: true,
            proxiedPath: '/v1/facilitator/preflight',
            method: 'POST'
          });

          const r2 = await fetch(`${base}/v1/clearing/execute-dvp`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ url: 'https://seller.example/api' })
          });
          assert.equal(r2.status, 200);

          const r3 = await fetch(`${base}/v1/clearing/epoch/proof?leafIndex=0`);
          assert.equal(r3.status, 200);
          assert.deepEqual(await r3.json(), {
            ok: true,
            proxiedPath: '/v1/clearing/epoch/proof?leafIndex=0',
            method: 'GET'
          });
        }
      );
    }
  );
});

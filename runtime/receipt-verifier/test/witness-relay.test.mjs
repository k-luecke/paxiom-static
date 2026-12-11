import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createServer } from '../server.mjs';
import { generateReceiptKeyPair, issueReceipt } from '../../../standards/receipts/v0/src/issue.mjs';
import { verifyReceipt } from '../../../standards/receipts/v0/src/verify.mjs';
import {
  WITNESS_VERSION,
  verifyDeliveryWitnessSync,
  verifyDeliveryWitness
} from '../../../standards/receipts/v0/src/witness.mjs';
import { sha256Hex } from '../../../standards/receipts/v0/src/hash.mjs';

async function withHttpServer(handler, fn) {
  const srv = http.createServer(handler);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  try {
    await fn(`http://127.0.0.1:${port}`, srv);
  } finally {
    srv.closeAllConnections?.();
    await new Promise((resolve) => srv.close(resolve));
  }
}

async function withGateway(options, fn) {
  const srv = createServer(options);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  try {
    await fn(`http://127.0.0.1:${port}`, srv);
  } finally {
    srv.closeAllConnections?.();
    await new Promise((resolve) => srv.close(resolve));
  }
}

test('POST /v1/witness/relay returns 404 when PAXIOM_WITNESS_SIGNING_KEY_PEM is unset (even if PAXIOM_SIGNING_PRIVATE_KEY_PEM is set)', async () => {
  const verifierKp = generateReceiptKeyPair({ keyId: 'paxiom-live-verifier-001' });
  await withGateway(
    {
      env: {
        PAXIOM_SIGNING_PRIVATE_KEY_PEM: verifierKp.privateKeyPem,
        PAXIOM_SIGNING_KEY_ID: verifierKp.keyId
      }
    },
    async (base) => {
      const postRes = await fetch(`${base}/v1/witness/relay`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ url: 'https://seller.example/v1/data', method: 'GET' })
      });
      assert.equal(postRes.status, 404);

      const keysRes = await fetch(`${base}/.well-known/paxiom-keys.json`);
      const keysJson = await keysRes.json();
      assert.equal(keysJson.keys.length, 1);
      assert.deepEqual(keysJson.witnessKeys, []);
    }
  );
});

test('POST /v1/witness/relay happy-path GET & POST, dedicated witness key in /.well-known/paxiom-keys.json, receiptHash match, and strict header allow-list', async () => {
  const verifierKp = generateReceiptKeyPair({ keyId: 'paxiom-live-verifier-001' });
  const witnessKp = generateReceiptKeyPair({ keyId: 'paxiom-witness-key-test-1' });
  const sellerKp = generateReceiptKeyPair({ keyId: 'seller-key-1' });
  const sellerPayTo = '0x1111111111111111111111111111111111111111';
  const buyerPayer = '0x2222222222222222222222222222222222222222';

  const observedUpstreamReqs = [];

  await withHttpServer(
    (req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const rawReqBuf = Buffer.concat(chunks);
        observedUpstreamReqs.push({
          method: req.method,
          url: req.url,
          headers: req.headers,
          rawBody: rawReqBuf
        });

        const fullResource = `http://127.0.0.1:${req.socket.localPort}${req.url}`;
        if (req.method === 'GET' && req.url === '/v1/quote?pair=ETH-USD') {
          const outObj = { pair: 'ETH-USD', price: '3421.55' };
          const issued = issueReceipt({
            privateKey: sellerKp.privateKeyPem,
            issuer: { name: 'Demo Seller', keyId: sellerKp.keyId, payTo: sellerPayTo },
            service: { name: 'Quote', resource: fullResource, method: 'GET' },
            request: { method: 'GET', resource: fullResource, body: '' },
            payment: {
              scheme: 'exact',
              network: 'eip155:8453',
              asset: 'USDC',
              amountAtomic: '10000',
              payer: buyerPayer,
              payTo: sellerPayTo,
              settlement: { status: 'claimed_not_checked', transactionHash: '0x' + 'aa'.repeat(32) }
            },
            output: outObj,
            statusCode: 200
          });
          res.writeHead(200, {
            'content-type': 'application/json',
            'payment-receipt': issued.receiptHeader,
            'x-paxiom-receipt': issued.receiptHeader,
            'payment-response': 'eyJzdWNjZXNzIjp0cnVlfQ==',
            'set-cookie': 'tracking=should_be_stripped'
          });
          res.end(JSON.stringify(outObj));
          return;
        }

        if (req.method === 'POST' && req.url === '/v1/infer') {
          const reqJson = JSON.parse(rawReqBuf.toString('utf8'));
          const outObj = { echoPrompt: reqJson.prompt, tokens: 17 };
          const issued = issueReceipt({
            privateKey: sellerKp.privateKeyPem,
            issuer: { name: 'Infer Seller', keyId: sellerKp.keyId, payTo: sellerPayTo },
            service: { name: 'Infer', resource: fullResource, method: 'POST' },
            request: { method: 'POST', resource: fullResource, body: rawReqBuf.toString('utf8') },
            payment: {
              scheme: 'exact',
              network: 'eip155:8453',
              asset: 'USDC',
              amountAtomic: '25000',
              payer: buyerPayer,
              payTo: sellerPayTo,
              settlement: { status: 'verify_only', transactionHash: null }
            },
            output: outObj,
            statusCode: 200
          });
          // Return receipt only in X-Paxiom-Receipt to test fallback header extraction
          res.writeHead(200, {
            'content-type': 'application/json; charset=utf-8',
            'x-paxiom-receipt': issued.receiptHeader
          });
          res.end(JSON.stringify(outObj));
          return;
        }

        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'not_found' }));
      });
    },
    async (sellerBase) => {
      await withGateway(
        {
          allowLoopbackWitnessForTest: true,
          env: {
            PAXIOM_SIGNING_PRIVATE_KEY_PEM: verifierKp.privateKeyPem,
            PAXIOM_SIGNING_KEY_ID: verifierKp.keyId,
            PAXIOM_WITNESS_SIGNING_KEY_PEM: witnessKp.privateKeyPem,
            PAXIOM_WITNESS_KEY_ID: witnessKp.keyId
          }
        },
        async (gatewayBase) => {
          // 1. Check /.well-known/paxiom-keys.json separates keys (verifier) from witnessKeys (delivery-witness)
          const wkRes = await fetch(`${gatewayBase}/.well-known/paxiom-keys.json`);
          assert.equal(wkRes.status, 200);
          const wkJson = await wkRes.json();
          assert.equal(wkJson.keys.length, 1);
          assert.equal(wkJson.keys[0].publicKey, verifierKp.publicKey);
          assert.equal(wkJson.witnessKeys.length, 1);
          assert.deepEqual(wkJson.witnessKeys[0], {
            keyId: witnessKp.keyId,
            algorithm: 'ed25519',
            purpose: 'delivery-witness',
            publicKey: witnessKp.publicKey
          });
          assert.notEqual(wkJson.keys[0].publicKey, wkJson.witnessKeys[0].publicKey);

          // 2. GET happy path + header allow-list stripping secret headers
          const getUrl = `${sellerBase}/v1/quote?pair=ETH-USD`;
          const relayGetRes = await fetch(`${gatewayBase}/v1/witness/relay`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              url: getUrl,
              method: 'GET',
              headers: {
                'payment-signature': 'pay_sig_b64_01',
                accept: 'application/json',
                authorization: 'Payment mpp_tok_01',
                cookie: 'session_secret=top_secret',
                'x-api-key': 'buyer_private_api_key',
                'x-internal-secret': 'must_not_leak'
              },
              bodyBase64: null
            })
          });
          assert.equal(relayGetRes.status, 200);
          const getBody = await relayGetRes.json();
          assert.equal(getBody.ok, true);
          assert.equal(getBody.response.status, 200);
          assert.equal(getBody.response.headers['set-cookie'], undefined);
          assert.equal(getBody.response.headers['payment-response'], 'eyJzdWNjZXNzIjp0cnVlfQ==');

          // Confirm stripped headers never reached upstream seller
          assert.equal(observedUpstreamReqs.length, 1);
          assert.equal(observedUpstreamReqs[0].headers['payment-signature'], 'pay_sig_b64_01');
          assert.equal(observedUpstreamReqs[0].headers.authorization, 'Payment mpp_tok_01');
          assert.equal(observedUpstreamReqs[0].headers.cookie, undefined);
          assert.equal(observedUpstreamReqs[0].headers['x-api-key'], undefined);
          assert.equal(observedUpstreamReqs[0].headers['x-internal-secret'], undefined);

          const rawDeliveredGet = Buffer.from(getBody.response.bodyBase64, 'base64');
          const decodedReceipt = JSON.parse(
            Buffer.from(getBody.response.headers['payment-receipt'], 'base64url').toString('utf8')
          );
          const rcptVerdict = verifyReceipt(decodedReceipt, {
            output: JSON.parse(rawDeliveredGet.toString('utf8'))
          });
          assert.equal(rcptVerdict.receiptHash, getBody.witness.payload.receiptHash);

          assert.equal(getBody.witness.witnessVersion, WITNESS_VERSION);
          assert.match(getBody.witness.payload.witnessId, /^wit_[0-9a-f]{32}$/);
          assert.equal(getBody.witness.payload.request.method, 'GET');
          assert.equal(getBody.witness.payload.request.url, getUrl);
          assert.equal(getBody.witness.payload.request.requestBodySha256, null);
          assert.equal(getBody.witness.payload.response.byteLength, rawDeliveredGet.length);
          assert.equal(getBody.witness.payload.response.bodySha256, sha256Hex(rawDeliveredGet));
          assert.equal(getBody.witness.payload.witness.name, 'Paxiom Delivery Witness');
          assert.equal(getBody.witness.payload.witness.keyId, witnessKp.keyId);

          const syncCheck = verifyDeliveryWitnessSync(getBody.witnessToken, {
            trustedWitnessPublicKeys: [witnessKp.publicKey],
            expectedReceiptHash: rcptVerdict.receiptHash,
            expectedBodyBytes: rawDeliveredGet,
            expectedUrl: getUrl,
            expectedMethod: 'GET'
          });
          assert.equal(syncCheck.valid, true);
          assert.equal(syncCheck.code, 'verified');

          const asyncCheck = await verifyDeliveryWitness(getBody.witnessToken, {
            trustedWitnessPublicKeys: [witnessKp.publicKey],
            expectedReceiptHash: rcptVerdict.receiptHash,
            observedBodyBase64: getBody.response.bodyBase64
          });
          assert.equal(asyncCheck.valid, true);

          // Verifier key must NOT validate witness token when witness key is pinned
          const wrongKeyCheck = verifyDeliveryWitnessSync(getBody.witnessToken, {
            trustedWitnessPublicKeys: [verifierKp.publicKey]
          });
          assert.equal(wrongKeyCheck.valid, false);
          assert.equal(wrongKeyCheck.code, 'untrusted_witness_key');

          // 3. POST happy path with bodyBase64 and X-Paxiom-Receipt fallback
          const postUrl = `${sellerBase}/v1/infer`;
          const postReqBuf = Buffer.from(JSON.stringify({ prompt: 'hello witness' }), 'utf8');
          const relayPostRes = await fetch(`${gatewayBase}/v1/witness/relay`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              url: postUrl,
              method: 'POST',
              headers: {
                'x-payment': 'x_pay_legacy_01',
                'content-type': 'application/json',
                accept: 'application/json'
              },
              bodyBase64: postReqBuf.toString('base64')
            })
          });
          assert.equal(relayPostRes.status, 200);
          const postBody = await relayPostRes.json();
          assert.equal(postBody.ok, true);
          assert.equal(postBody.witness.payload.request.method, 'POST');
          assert.equal(postBody.witness.payload.request.requestBodySha256, sha256Hex(postReqBuf));

          const postReceipt = JSON.parse(
            Buffer.from(postBody.response.headers['x-paxiom-receipt'], 'base64url').toString('utf8')
          );
          assert.equal(postBody.witness.payload.receiptHash, verifyReceipt(postReceipt).receiptHash);
          assert.equal(
            verifyDeliveryWitnessSync(postBody.witnessToken, {
              trustedWitnessPublicKeys: [witnessKp.publicKey],
              observedBodyBase64: postBody.response.bodyBase64
            }).valid,
            true
          );
        }
      );
    }
  );
});

test('POST /v1/witness/relay enforces SSRF private/loopback/DNS-rebinding blocks, method bounds, and rate limits in production mode', async () => {
  const witnessKp = generateReceiptKeyPair();
  let fetchCalled = false;

  await withGateway(
    {
      env: {
        PAXIOM_WITNESS_SIGNING_KEY_PEM: witnessKp.privateKeyPem,
        RATE_LIMIT_WITNESS_PER_MIN: '30'
      },
      lookupImpl: async (hostname) => {
        if (hostname === 'rebind-private.seller.example') {
          return [{ address: '10.0.0.42', family: 4 }];
        }
        if (hostname === 'rebind-metadata.seller.example') {
          return [{ address: '169.254.169.254', family: 4 }];
        }
        return [{ address: '93.184.216.34', family: 4 }];
      },
      fetchImpl: async () => {
        fetchCalled = true;
        return new Response('{}', { status: 200 });
      }
    },
    async (gatewayBase) => {
      const blockedUrls = [
        'http://seller.example/v1/data',
        'http://127.0.0.1:8080/v1/data',
        'https://127.0.0.1/admin',
        'https://10.0.0.1/internal',
        'https://169.254.169.254/latest/meta-data/',
        'https://192.168.1.1/config',
        'https://[::1]/secret',
        'https://rebind-private.seller.example/v1/data',
        'https://rebind-metadata.seller.example/v1/data',
        'https://seller.example:8443/v1/data'
      ];

      for (const badUrl of blockedUrls) {
        const res = await fetch(`${gatewayBase}/v1/witness/relay`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ url: badUrl, method: 'GET' })
        });
        assert.equal(res.status, 400, `Expected 400 SSRF/scheme block for ${badUrl}`);
      }
      assert.equal(fetchCalled, false, 'Outbound fetch must never be invoked for SSRF-blocked targets');

      // Disallowed HTTP method (PUT / DELETE) -> 400
      const badMethod = await fetch(`${gatewayBase}/v1/witness/relay`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ url: 'https://public.seller.example/v1/data', method: 'DELETE' })
      });
      assert.equal(badMethod.status, 400);
      assert.equal((await badMethod.json()).error.code, 'invalid_witness_method');
    }
  );

  // Per-IP burst rate limit test (RATE_LIMIT_WITNESS_PER_MIN=2)
  await withGateway(
    {
      env: {
        PAXIOM_WITNESS_SIGNING_KEY_PEM: witnessKp.privateKeyPem,
        RATE_LIMIT_WITNESS_PER_MIN: '2'
      },
      lookupImpl: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchImpl: async () =>
        new Response('{"ok":true}', { status: 200, headers: { 'content-type': 'application/json' } })
    },
    async (gatewayBase) => {
      for (let i = 0; i < 2; i++) {
        const okRes = await fetch(`${gatewayBase}/v1/witness/relay`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ url: 'https://public.seller.example/v1/data', method: 'GET' })
        });
        assert.equal(okRes.status, 200);
      }
      const limitedRes = await fetch(`${gatewayBase}/v1/witness/relay`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ url: 'https://public.seller.example/v1/data', method: 'GET' })
      });
      assert.equal(limitedRes.status, 429);
      assert.ok(limitedRes.headers.get('retry-after'));
    }
  );
});

test('POST /v1/witness/relay blocks upstream redirects, rejects >256 KiB upstream bodies, and enforces upstream timeouts', async () => {
  const witnessKp = generateReceiptKeyPair();
  const pendingResponses = new Set();

  await withHttpServer(
    (req, res) => {
      if (req.url === '/redirect') {
        res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' });
        res.end();
        return;
      }
      if (req.url === '/oversized-cl') {
        const big = Buffer.alloc(256 * 1024 + 1024, 0x61);
        res.writeHead(200, {
          'content-type': 'application/octet-stream',
          'content-length': String(big.length)
        });
        res.end(big);
        return;
      }
      if (req.url === '/oversized-stream') {
        res.writeHead(200, { 'content-type': 'application/octet-stream' });
        const chunk = Buffer.alloc(64 * 1024, 0x62);
        for (let i = 0; i < 5; i++) {
          res.write(chunk);
        }
        res.end();
        return;
      }
      if (req.url === '/hang') {
        pendingResponses.add(res);
        return;
      }
      res.writeHead(200);
      res.end('ok');
    },
    async (sellerBase) => {
      await withGateway(
        {
          allowLoopbackWitnessForTest: true,
          witnessTimeoutMs: 200,
          env: {
            PAXIOM_WITNESS_SIGNING_KEY_PEM: witnessKp.privateKeyPem
          }
        },
        async (gatewayBase) => {
          // 1. Upstream 302 redirect blocked -> 502 upstream_redirect_blocked
          const redirRes = await fetch(`${gatewayBase}/v1/witness/relay`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ url: `${sellerBase}/redirect`, method: 'GET' })
          });
          assert.equal(redirRes.status, 502);
          assert.equal((await redirRes.json()).error.code, 'upstream_redirect_blocked');

          // 2. >256 KiB upstream body with Content-Length -> 502 upstream_response_too_large
          const bigClRes = await fetch(`${gatewayBase}/v1/witness/relay`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ url: `${sellerBase}/oversized-cl`, method: 'GET' })
          });
          assert.equal(bigClRes.status, 502);
          assert.equal((await bigClRes.json()).error.code, 'upstream_response_too_large');

          // 3. >256 KiB chunked upstream stream -> 502 upstream_response_too_large
          const bigStreamRes = await fetch(`${gatewayBase}/v1/witness/relay`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ url: `${sellerBase}/oversized-stream`, method: 'GET' })
          });
          assert.equal(bigStreamRes.status, 502);
          assert.equal((await bigStreamRes.json()).error.code, 'upstream_response_too_large');

          // 4. >256 KiB inbound relay request JSON -> 413 body_too_large
          const hugeReqRes = await fetch(`${gatewayBase}/v1/witness/relay`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              url: `${sellerBase}/ok`,
              method: 'POST',
              bodyBase64: Buffer.alloc(220 * 1024, 0x41).toString('base64')
            })
          });
          assert.equal(hugeReqRes.status, 413);

          // 5. Upstream timeout -> 504 upstream_timeout
          const hangRes = await fetch(`${gatewayBase}/v1/witness/relay`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ url: `${sellerBase}/hang`, method: 'GET' })
          });
          assert.equal(hangRes.status, 504);
          assert.equal((await hangRes.json()).error.code, 'upstream_timeout');
        }
      );

      for (const r of pendingResponses) r.destroy();
    }
  );
});

test('POST /mcp remote submit_fraud_proof forwards witnessToken and observedBodyBase64 exclusively to configured upstream', async () => {
  const sellerKp = generateReceiptKeyPair({ keyId: 'mcp-http-seller-1' });
  const { receipt } = issueReceipt({
    privateKey: sellerKp.privateKeyPem,
    issuer: { name: 'Seller', uri: 'https://seller.example', keyId: sellerKp.keyId },
    service: { name: 'Data', resource: 'https://seller.example/v1/data', method: 'GET' },
    output: { promised: 1 }
  });

  let capturedUpstreamBody = null;
  await withHttpServer(
    (req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        if (req.method === 'POST' && req.url === '/v1/reputation/fraud-proof') {
          capturedUpstreamBody = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              slashed: true,
              refundVoucher: { claimId: '0x' + '11'.repeat(32), refundUsdcAtomic: '10000' }
            })
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });
    },
    async (authorityBase) => {
      await withGateway(
        {
          env: {
            PAXIOM_AUTHORITY_UPSTREAM_URL: authorityBase
          }
        },
        async (gatewayBase) => {
          const obsB64 = Buffer.from('{"actual":0}', 'utf8').toString('base64');
          const mcpRes = await fetch(`${gatewayBase}/mcp`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              jsonrpc: '2.0',
              id: 88,
              method: 'tools/call',
              params: {
                name: 'submit_fraud_proof',
                arguments: {
                  origin: 'https://seller.example',
                  receipt,
                  observedBodyBase64: obsB64,
                  witnessToken: 'eyJ3aXRuZXNzVmVyc2lvbiI6InBheGlvbS53aXRuZXNzLnYwIn0',
                  apiUrl: 'http://127.0.0.1:1' // must be ignored by remote HTTP MCP to prevent SSRF!
                }
              }
            })
          });
          assert.equal(mcpRes.status, 200);
          const rpcBody = await mcpRes.json();
          assert.equal(rpcBody.result.isError, false);
          assert.equal(rpcBody.result.structuredContent.slashed, true);
          assert.ok(capturedUpstreamBody);
          assert.equal(capturedUpstreamBody.observedBodyBase64, obsB64);
          assert.equal(
            capturedUpstreamBody.witnessToken,
            'eyJ3aXRuZXNzVmVyc2lvbiI6InBheGlvbS53aXRuZXNzLnYwIn0'
          );
        }
      );
    }
  );
});

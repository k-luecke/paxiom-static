import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { createServer } from '../server.mjs';
import { ERC20_TRANSFER_TOPIC0, NETWORK_CONFIGS } from '../onchain-settlement.mjs';
import { generateReceiptKeyPair, issueReceipt } from '../../../standards/receipts/v0/src/issue.mjs';

function padAddressTopic(addr) {
  return '0x' + addr.toLowerCase().replace(/^0x/, '').padStart(64, '0');
}

function padUint256Hex(num) {
  return '0x' + BigInt(num).toString(16).padStart(64, '0');
}

async function withHttpServer(handler, fn) {
  const srv = http.createServer(handler);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  try {
    await fn(`http://127.0.0.1:${port}`, srv);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}

async function withGatewayServer(options, fn) {
  const srv = createServer(options);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}

test('without PAXIOM_AUTHORITY_UPSTREAM_URL configured, all authority routes keep 404 behavior', async () => {
  await withGatewayServer({ env: {} }, async (base) => {
    const checks = [
      ['POST', '/v1/attestation/renew'],
      ['POST', '/v1/reputation/fraud-proof'],
      ['GET', '/v1/reputation?origin=https%3A%2F%2Fseller.example'],
      ['GET', '/v1/reputation/leaderboard'],
      ['GET', '/v1/bonds/status?origin=https%3A%2F%2Fseller.example'],
      ['POST', '/v1/bonds/sync'],
      ['GET', '/v1/directory/feed'],
      ['GET', '/v1/badge.svg?origin=https%3A%2F%2Fseller.example']
    ];
    for (const [method, route] of checks) {
      const res = await fetch(`${base}${route}`, {
        method,
        ...(method === 'POST'
          ? { headers: { 'content-type': 'application/json' }, body: '{}' }
          : {})
      });
      assert.equal(res.status, 404, `Expected 404 when upstream unset for ${method} ${route}`);
    }
  });
});

test('gateway transparently proxies renew, reputation, leaderboard, fraud-proof, bonds, directory feed, and SVG badge to PAXIOM_AUTHORITY_UPSTREAM_URL', async () => {
  const upstreamHits = [];

  await withHttpServer(
    (req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const rawBody = Buffer.concat(chunks).toString('utf8');
        const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
        upstreamHits.push({
          method: req.method,
          pathname: urlObj.pathname,
          search: urlObj.search,
          headers: req.headers,
          rawBody
        });

        if (req.method === 'POST' && urlObj.pathname === '/v1/attestation/renew') {
          const parsed = JSON.parse(rawBody);
          res.writeHead(200, {
            'content-type': 'application/json',
            'cache-control': 'no-store',
            'x-paxiom-attestation': 'tok_renewed_01'
          });
          res.end(JSON.stringify({ ok: true, origin: parsed.origin, attestationToken: 'tok_renewed_01' }));
          return;
        }

        if (req.method === 'GET' && urlObj.pathname === '/v1/reputation') {
          res.writeHead(200, {
            'content-type': 'application/json',
            'cache-control': 'public, max-age=30'
          });
          res.end(
            JSON.stringify({
              ok: true,
              origin: urlObj.searchParams.get('origin'),
              tier: 'bonded',
              organicScore: 96,
              fulfillmentBps: 9995
            })
          );
          return;
        }

        if (req.method === 'GET' && urlObj.pathname === '/v1/reputation/leaderboard') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              tierFilter: urlObj.searchParams.get('tier'),
              sellers: [{ origin: 'https://seller.example', tier: 'bonded' }]
            })
          );
          return;
        }

        if (req.method === 'POST' && urlObj.pathname === '/v1/reputation/fraud-proof') {
          const parsed = JSON.parse(rawBody);
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              slashed: true,
              refundVoucher: {
                voucherId: 'vch_proxied_01',
                buyer: parsed.buyerRecipient || null,
                amountAtomic: '25000'
              }
            })
          );
          return;
        }

        if (req.method === 'GET' && urlObj.pathname === '/v1/bonds/status') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              origin: urlObj.searchParams.get('origin'),
              payTo: urlObj.searchParams.get('payTo'),
              bonded: true,
              tier: 'bonded',
              bondedMaxPerCallAtomic: '100000'
            })
          );
          return;
        }

        if (req.method === 'POST' && urlObj.pathname === '/v1/bonds/sync') {
          res.writeHead(202, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, synced: true }));
          return;
        }

        if (req.method === 'GET' && urlObj.pathname === '/v1/directory/feed') {
          res.writeHead(200, {
            'content-type': 'application/json',
            'cache-control': 'public, max-age=60'
          });
          res.end(JSON.stringify({ ok: true, entries: [{ origin: 'https://seller.example' }] }));
          return;
        }

        if (req.method === 'GET' && urlObj.pathname === '/v1/badge.svg') {
          const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="160" height="20"><text x="8" y="14">Paxiom Bonded</text></svg>`;
          res.writeHead(200, {
            'content-type': 'image/svg+xml; charset=utf-8',
            'cache-control': 'public, max-age=300',
            'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'"
          });
          res.end(svg);
          return;
        }

        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false }));
      });
    },
    async (upstreamBase) => {
      await withGatewayServer(
        {
          env: {
            PAXIOM_AUTHORITY_UPSTREAM_URL: upstreamBase
          }
        },
        async (gatewayBase) => {
          // 1. POST /v1/attestation/renew
          const renewRes = await fetch(`${gatewayBase}/v1/attestation/renew`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ origin: 'https://seller.example', payTo: '0x1111111111111111111111111111111111111111' })
          });
          assert.equal(renewRes.status, 200);
          assert.equal(renewRes.headers.get('cache-control'), 'no-store');
          assert.equal(renewRes.headers.get('x-paxiom-attestation'), 'tok_renewed_01');
          assert.equal(renewRes.headers.get('access-control-allow-origin'), '*');
          const renewJson = await renewRes.json();
          assert.equal(renewJson.attestationToken, 'tok_renewed_01');

          // 2. GET /v1/reputation
          const repRes = await fetch(`${gatewayBase}/v1/reputation?origin=https%3A%2F%2Fseller.example`);
          assert.equal(repRes.status, 200);
          assert.equal(repRes.headers.get('cache-control'), 'public, max-age=30');
          const repJson = await repRes.json();
          assert.equal(repJson.tier, 'bonded');
          assert.equal(repJson.organicScore, 96);

          // 3. GET /v1/reputation/leaderboard
          const lbRes = await fetch(`${gatewayBase}/v1/reputation/leaderboard?tier=bonded`);
          assert.equal(lbRes.status, 200);
          const lbJson = await lbRes.json();
          assert.equal(lbJson.tierFilter, 'bonded');
          assert.equal(lbJson.sellers.length, 1);

          // 4. POST /v1/reputation/fraud-proof
          const fpRes = await fetch(`${gatewayBase}/v1/reputation/fraud-proof`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              origin: 'https://seller.example',
              buyerRecipient: '0x2222222222222222222222222222222222222222',
              receipt: { receiptVersion: 'paxiom.receipt.v0' }
            })
          });
          assert.equal(fpRes.status, 200);
          const fpJson = await fpRes.json();
          assert.equal(fpJson.slashed, true);
          assert.equal(fpJson.refundVoucher.voucherId, 'vch_proxied_01');

          // 5. GET /v1/bonds/status & POST /v1/bonds/sync
          const bsRes = await fetch(
            `${gatewayBase}/v1/bonds/status?origin=https%3A%2F%2Fseller.example&payTo=0x1111111111111111111111111111111111111111`
          );
          assert.equal(bsRes.status, 200);
          const bsJson = await bsRes.json();
          assert.equal(bsJson.bonded, true);
          assert.equal(bsJson.bondedMaxPerCallAtomic, '100000');

          const syncRes = await fetch(`${gatewayBase}/v1/bonds/sync`, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              authorization: 'Bearer sync_token_test'
            },
            body: JSON.stringify({ seller: '0x1111111111111111111111111111111111111111' })
          });
          assert.equal(syncRes.status, 202);
          assert.equal((await syncRes.json()).synced, true);

          // 6. GET /v1/directory/feed
          const feedRes = await fetch(`${gatewayBase}/v1/directory/feed`);
          assert.equal(feedRes.status, 200);
          assert.equal((await feedRes.json()).entries.length, 1);

          // 7. GET /v1/badge.svg preserves image/svg+xml, cache-control, and CSP
          const svgRes = await fetch(`${gatewayBase}/v1/badge.svg?origin=https%3A%2F%2Fseller.example`);
          assert.equal(svgRes.status, 200);
          assert.match(svgRes.headers.get('content-type') || '', /image\/svg\+xml/);
          assert.equal(svgRes.headers.get('cache-control'), 'public, max-age=300');
          assert.match(svgRes.headers.get('content-security-policy') || '', /default-src 'none'/);
          const svgText = await svgRes.text();
          assert.match(svgText, /<svg\b/);
        }
      );
    }
  );

  assert.equal(upstreamHits.length, 8);
});

test('gateway returns 502 authority_unavailable when upstream is unreachable', async () => {
  // Bind and immediately close an ephemeral port so connections deterministically ECONNREFUSED
  const closedServer = http.createServer();
  await new Promise((resolve) => closedServer.listen(0, '127.0.0.1', resolve));
  const deadPort = closedServer.address().port;
  await new Promise((resolve) => closedServer.close(resolve));

  await withGatewayServer(
    {
      env: {
        PAXIOM_AUTHORITY_UPSTREAM_URL: `http://127.0.0.1:${deadPort}`
      }
    },
    async (gatewayBase) => {
      const res = await fetch(`${gatewayBase}/v1/reputation?origin=https%3A%2F%2Fseller.example`);
      assert.equal(res.status, 502);
      const body = await res.json();
      assert.deepEqual(body, {
        ok: false,
        error: { code: 'authority_unavailable' }
      });
    }
  );
});

test('gateway returns 503 authority_warming_up + Retry-After when upstream exceeds PAXIOM_AUTHORITY_PROXY_TIMEOUT_MS', async () => {
  // Upstream that accepts the connection but never answers (simulates a cold-starting instance)
  const pending = new Set();
  await withHttpServer(
    (req, res) => {
      pending.add(res);
    },
    async (slowBase, slowSrv) => {
      await withGatewayServer(
        {
          env: {
            PAXIOM_AUTHORITY_UPSTREAM_URL: slowBase,
            PAXIOM_AUTHORITY_PROXY_TIMEOUT_MS: '1000'
          }
        },
        async (gatewayBase) => {
          const t0 = Date.now();
          const res = await fetch(`${gatewayBase}/v1/reputation/leaderboard`);
          const elapsed = Date.now() - t0;
          assert.equal(res.status, 503);
          assert.equal(res.headers.get('retry-after'), '15');
          assert.deepEqual(await res.json(), { ok: false, error: { code: 'authority_warming_up' } });
          assert.ok(elapsed >= 900 && elapsed < 5000, `timeout honored (${elapsed}ms)`);
        }
      );
      for (const r of pending) r.destroy();
      slowSrv.closeAllConnections?.();
    }
  );
});

test('resolveAuthorityProxyTimeoutMs clamps env override to 1s..90s and defaults to 10s', async () => {
  const { resolveAuthorityProxyTimeoutMs } = await import('../server.mjs');
  assert.equal(resolveAuthorityProxyTimeoutMs({}), 10_000);
  assert.equal(resolveAuthorityProxyTimeoutMs({ PAXIOM_AUTHORITY_PROXY_TIMEOUT_MS: 'abc' }), 10_000);
  assert.equal(resolveAuthorityProxyTimeoutMs({ PAXIOM_AUTHORITY_PROXY_TIMEOUT_MS: '50' }), 1_000);
  assert.equal(resolveAuthorityProxyTimeoutMs({ PAXIOM_AUTHORITY_PROXY_TIMEOUT_MS: '60000' }), 60_000);
  assert.equal(resolveAuthorityProxyTimeoutMs({ PAXIOM_AUTHORITY_PROXY_TIMEOUT_MS: '999999' }), 90_000);
});

test('POST /v1/receipt/verify-live fires HMAC-SHA256-authenticated telemetry ingest to upstream authority on verified settlement', async () => {
  const sellerKp = generateReceiptKeyPair({ keyId: 'telemetry-seller-01' });
  const verifierKp = generateReceiptKeyPair({ keyId: 'paxiom-live-verifier-001' });
  const sellerOrigin = 'https://telemetry-seller.example';
  const sellerPayTo = '0x1111111111111111111111111111111111111111';
  const buyerPayer = '0x2222222222222222222222222222222222222222';
  const txHash = '0x' + 'ab'.repeat(32);
  const hmacSecret = 'pax_ingest_hmac_secret_sprint2_test';
  const output = { ok: true, result: 42 };

  const { receipt: claimedReceipt } = issueReceipt({
    privateKey: sellerKp.privateKeyPem,
    issuer: {
      name: 'Telemetry Seller',
      uri: sellerOrigin,
      keyId: sellerKp.keyId,
      payTo: sellerPayTo
    },
    service: { name: 'Telemetry API', resource: `${sellerOrigin}/v1/compute`, method: 'POST' },
    payment: {
      scheme: 'x402',
      network: 'eip155:8453',
      asset: 'USDC',
      amountAtomic: '15000',
      amountDisplay: '0.015',
      payer: buyerPayer,
      payTo: sellerPayTo,
      settlement: { status: 'claimed_not_checked', transactionHash: txHash }
    },
    output
  });

  let resolveIngest;
  const ingestReceivedPromise = new Promise((resolve) => {
    resolveIngest = resolve;
  });

  await withHttpServer(
    (req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const rawBody = Buffer.concat(chunks).toString('utf8');
        if (req.method === 'POST' && req.url === '/v1/reputation/ingest') {
          resolveIngest({
            headers: req.headers,
            rawBody,
            parsed: JSON.parse(rawBody)
          });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, ingested: 1 }));
          return;
        }
        res.writeHead(404);
        res.end();
      });
    },
    async (upstreamBase) => {
      await withHttpServer(
        (req, res) => {
          const chunks = [];
          req.on('data', (c) => chunks.push(c));
          req.on('end', () => {
            const rpcReq = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            res.writeHead(200, { 'content-type': 'application/json' });
            if (rpcReq.method === 'eth_blockNumber') {
              res.end(JSON.stringify({ jsonrpc: '2.0', id: rpcReq.id, result: '0x505' }));
              return;
            }
            if (rpcReq.method === 'eth_getTransactionReceipt') {
              res.end(
                JSON.stringify({
                  jsonrpc: '2.0',
                  id: rpcReq.id,
                  result: {
                    status: '0x1',
                    blockNumber: '0x500',
                    logs: [
                      {
                        address: NETWORK_CONFIGS.base.usdcAddress,
                        topics: [
                          ERC20_TRANSFER_TOPIC0,
                          padAddressTopic(buyerPayer),
                          padAddressTopic(sellerPayTo)
                        ],
                        data: padUint256Hex(15000)
                      }
                    ]
                  }
                })
              );
              return;
            }
            res.end(JSON.stringify({ jsonrpc: '2.0', id: rpcReq.id, result: null }));
          });
        },
        async (mockRpcUrl) => {
          await withGatewayServer(
            {
              env: {
                LIVE_VERIFY_ENABLED: 'true',
                BASE_RPC_URL: mockRpcUrl,
                PAXIOM_SIGNING_PRIVATE_KEY_PEM: verifierKp.privateKeyPem,
                PAXIOM_SIGNING_KEY_ID: verifierKp.keyId,
                PAXIOM_AUTHORITY_UPSTREAM_URL: upstreamBase,
                PAXIOM_INGEST_HMAC_SECRET: hmacSecret
              }
            },
            async (gatewayBase) => {
              const verifyRes = await fetch(`${gatewayBase}/v1/receipt/verify-live`, {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({
                  receipt: claimedReceipt,
                  output,
                  expectedPayTo: sellerPayTo
                })
              });
              assert.equal(verifyRes.status, 200);
              const verifyJson = await verifyRes.json();
              assert.equal(verifyJson.valid, true);
              assert.equal(verifyJson.trustState, 'verified');

              const ingested = await ingestReceivedPromise;
              const sigHeader = String(ingested.headers['x-paxiom-signature'] || '');
              const expectedHmacHex = crypto
                .createHmac('sha256', hmacSecret)
                .update(ingested.rawBody, 'utf8')
                .digest('hex');
              assert.equal(sigHeader, `sha256=${expectedHmacHex}`);
              assert.equal(ingested.parsed.events.length, 1);
              const ev = ingested.parsed.events[0];
              assert.equal(ev.origin, sellerOrigin);
              assert.equal(ev.payTo.toLowerCase(), sellerPayTo.toLowerCase());
              assert.equal(ev.payer.toLowerCase(), buyerPayer.toLowerCase());
              assert.equal(ev.network, 'eip155:8453');
              assert.equal(ev.amountAtomic, '15000');
              assert.equal(ev.txHash, txHash);
              assert.equal(ev.deliveredOk, true);
              assert.equal(typeof ev.timestampMs, 'number');
            }
          );
        }
      );
    }
  );
});

test('authenticated private-VPC SEV-SNP enclave relay rejects unconfigured, non-private-VPC, or invalid-token calls and relays cleanly when valid', async () => {
  const rpcToken = crypto.randomBytes(32).toString('hex');
  await withHttpServer(
    (req, res) => {
      if (req.headers['x-paxiom-enclave-token'] !== rpcToken || req.headers['x-spoofed']) {
        res.writeHead(401, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: false }));
      }
      if (req.method === 'GET' && (req.url === '/enclave/public-key' || req.url === '/health')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, enclaveKeyId: 'enclave-snp-test0001', vmpl: 0 }));
      }
      if (req.method === 'POST' && req.url === '/enclave/execute-sealed') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, confidentialReply: { envelopeVersion: 'paxiom.enclave-seal.v1' } }));
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false }));
    },
    async (mockEnclaveBase) => {
      // 1. Non-private hostname rejected as 404
      await withGatewayServer(
        {
          env: {
            PAXIOM_SEV_ENCLAVE_VPC_URL: 'http://203.0.113.10:8791',
            PAXIOM_ENCLAVE_RPC_TOKEN: rpcToken
          }
        },
        async (gwBase) => {
          const r = await fetch(`${gwBase}/_internal/sev-enclave/public-key`, {
            headers: { 'x-paxiom-enclave-token': rpcToken }
          });
          assert.equal(r.status, 404);
        }
      );

      // 2. Valid private/loopback VPC target requires constant-time token match & strips extra headers
      await withGatewayServer(
        {
          env: {
            PAXIOM_SEV_ENCLAVE_VPC_URL: mockEnclaveBase,
            PAXIOM_ENCLAVE_RPC_TOKEN: rpcToken
          }
        },
        async (gwBase) => {
          const badTok = await fetch(`${gwBase}/_internal/sev-enclave/public-key`, {
            headers: { 'x-paxiom-enclave-token': 'wrong' }
          });
          assert.equal(badTok.status, 401);

          const goodGet = await fetch(`${gwBase}/_internal/sev-enclave/public-key`, {
            headers: { 'x-paxiom-enclave-token': rpcToken, 'x-spoofed': 'evil' }
          });
          assert.equal(goodGet.status, 200);
          const getJson = await goodGet.json();
          assert.equal(getJson.enclaveKeyId, 'enclave-snp-test0001');

          const goodPost = await fetch(`${gwBase}/_internal/sev-enclave/execute-sealed`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', 'x-paxiom-enclave-token': rpcToken },
            body: JSON.stringify({ confidentialEnvelope: {} })
          });
          assert.equal(goodPost.status, 200);
          const postJson = await goodPost.json();
          assert.equal(postJson.ok, true);
        }
      );

      // 3. Spot ASG rotation self-healing: register-vpc-ip succeeds even when initial PAXIOM_SEV_ENCLAVE_VPC_URL is unset
      await withGatewayServer(
        {
          env: {
            PAXIOM_ENCLAVE_RPC_TOKEN: rpcToken
          }
        },
        async (gwBase) => {
          const beforeReg = await fetch(`${gwBase}/_internal/sev-enclave/public-key`, {
            headers: { 'x-paxiom-enclave-token': rpcToken }
          });
          assert.equal(beforeReg.status, 404);

          const regRes = await fetch(`${gwBase}/_internal/sev-enclave/register-vpc-ip`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', 'x-paxiom-enclave-token': rpcToken },
            body: JSON.stringify({ vpcUrl: mockEnclaveBase })
          });
          assert.equal(regRes.status, 200);

          const afterReg = await fetch(`${gwBase}/_internal/sev-enclave/public-key`, {
            headers: { 'x-paxiom-enclave-token': rpcToken }
          });
          assert.equal(afterReg.status, 200);
          const afterJson = await afterReg.json();
          assert.equal(afterJson.enclaveKeyId, 'enclave-snp-test0001');
        }
      );
    }
  );
});

test('/v1/guard/demo-preview enforces rolling daily trial cap (default 25/day) alongside per-minute burst limit and tracks guardDemoDailyCapReached', async () => {
  await withHttpServer(
    (req, res) => {
      if (req.method === 'POST' && req.url === '/v1/guard/demo-preview') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, demoPreview: true, verdict: 'CLEAN', allowed: true }));
      }
      res.writeHead(404);
      res.end();
    },
    async (mockAuthority) => {
      await withGatewayServer(
        {
          env: {
            PAXIOM_AUTHORITY_UPSTREAM_URL: mockAuthority,
            RATE_LIMIT_GUARD_DEMO_PER_MIN: '10',
            RATE_LIMIT_GUARD_DEMO_PER_DAY: '3'
          }
        },
        async (gwBase) => {
          for (let i = 0; i < 3; i += 1) {
            const okRes = await fetch(`${gwBase}/v1/guard/demo-preview`, {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ trustedIntent: 'test', untrustedContext: 'clean' })
            });
            assert.equal(okRes.status, 200);
          }

          const cappedRes = await fetch(`${gwBase}/v1/guard/demo-preview`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ trustedIntent: 'test', untrustedContext: 'clean' })
          });
          assert.equal(cappedRes.status, 429);
          assert.equal(cappedRes.headers.get('x-ratelimit-daily-limit'), '3');
          assert.equal(cappedRes.headers.get('x-ratelimit-daily-remaining'), '0');
          const cappedBody = await cappedRes.json();
          assert.equal(cappedBody.error.code, 'demo_daily_quota_exceeded');
          assert.equal(cappedBody.error.upgradeUrl, 'https://paxiom.org/cloud.html#guard');

          const statsRes = await fetch(`${gwBase}/stats`);
          const statsBody = await statsRes.json();
          assert.equal(statsBody.commercial.guardDemoPreviewCalls, 3);
          assert.equal(statsBody.commercial.guardDemoRateLimited, 1);
          assert.equal(statsBody.commercial.guardDemoDailyCapReached, 1);
        }
      );
    }
  );
});

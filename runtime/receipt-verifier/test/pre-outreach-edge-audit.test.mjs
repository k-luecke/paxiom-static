import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createServer, normalizeRateLimitIpKey } from '../server.mjs';
import { createCommercialKeyStore, handleMppCreditPackPurchase } from '../stripe-billing.mjs';
import { createLocalReplicaDiskStore } from '../replica-daemon.mjs';
import { createVaultReplicaHub, signReplicaRequestHeaders } from '../vault-replica.mjs';
import { computeVaultEntryHash, GENESIS_CHAIN_HASH } from '../cloud-vault.mjs';
import { generateReceiptKeyPair, issueReceipt } from '../../../standards/receipts/v0/src/issue.mjs';

async function withServer(options, fn) {
  const srv = createServer(options);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    return await fn(base);
  } finally {
    srv.closeAllConnections?.();
    await new Promise((resolve) => srv.close(resolve));
  }
}

function decodeGatewayMeterClaims(meterHeader, secret) {
  assert.ok(typeof meterHeader === 'string' && meterHeader.includes('.'), 'Expected signed x-paxiom-gateway-meter');
  const [claimsB64, macB64] = meterHeader.split('.');
  const expectedMac = crypto.createHmac('sha256', secret).update(claimsB64, 'utf8').digest('base64url');
  assert.equal(macB64, expectedMac);
  return JSON.parse(Buffer.from(claimsB64, 'base64url').toString('utf8'));
}

test('[CRIT-EDGE-1] 20 concurrent requests on a pxm_live_ key with 2 credits remaining cannot overdraw beyond 2 credits, and failed upstream 500s or body overflows release holds cleanly', async () => {
  const meterSecret = 'pre-outreach-audit-meter-secret-2026-hmac';
  const keyStore = createCommercialKeyStore({ env: {} });

  // Provision a prepaid key and consume down to exactly 2 credits remaining
  const chatPack = keyStore.provisionApiKey({
    plan: 'credits_5',
    customerId: 'cus_edge_burst_chat',
    paymentIntentId: 'pi_edge_burst_chat'
  });
  keyStore.consumeKeyQuota(chatPack.record.keyDigest, 4998);
  assert.equal(chatPack.record.creditsRemaining, 2);

  const guardPack = keyStore.provisionApiKey({
    plan: 'credits_5',
    customerId: 'cus_edge_burst_guard',
    paymentIntentId: 'pi_edge_burst_guard'
  });
  keyStore.consumeKeyQuota(guardPack.record.keyDigest, 4998);
  assert.equal(guardPack.record.creditsRemaining, 2);

  let failUpstream500 = false;
  let overflowBody = false;
  const observedJtis = new Set();
  const observedAvailableAtomics = [];

  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    await new Promise((r) => setTimeout(r, 40));
    const hdrs = init.headers || {};
    assert.equal(hdrs.authorization, undefined, 'Plaintext pxm_live_ key must never be forwarded upstream');
    const claims = decodeGatewayMeterClaims(hdrs['x-paxiom-gateway-meter'], meterSecret);
    assert.ok(typeof claims.jti === 'string' && claims.jti.length >= 16, 'Expected unique jti claim');
    assert.equal(observedJtis.has(claims.jti), false, 'jti must be unique per upstream call');
    observedJtis.add(claims.jti);
    observedAvailableAtomics.push(claims.availableAtomic);

    if (failUpstream500) {
      return new Response(JSON.stringify({ ok: false, error: 'upstream_boom' }), {
        status: 500,
        headers: { 'content-type': 'application/json' }
      });
    }
    if (overflowBody) {
      return new Response('x'.repeat(300 * 1024), {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'x-paxiom-metered-atomic': '500'
        }
      });
    }
    if (u.endsWith('/v1/chat/completions')) {
      return new Response(
        JSON.stringify({
          id: 'chatcmpl_audit_1',
          object: 'chat.completion',
          choices: [{ index: 0, message: { role: 'assistant', content: 'ok' } }]
        }),
        {
          status: 200,
          headers: {
            'content-type': 'application/json',
            'x-paxiom-metered-atomic': '1000'
          }
        }
      );
    }
    if (u.endsWith('/v1/guard/inspect')) {
      return new Response(
        JSON.stringify({ ok: true, verdict: 'CLEAN', allowed: true }),
        {
          status: 200,
          headers: {
            'content-type': 'application/json',
            'x-paxiom-metered-atomic': '500'
          }
        }
      );
    }
    throw new Error(`Unexpected upstream URL: ${u}`);
  };

  await withServer(
    {
      keyStore,
      fetchImpl: mockFetch,
      env: {
        PAXIOM_PUBLIC_INFERENCE_DISCOVERY_ENABLED: 'true',
        PAXIOM_AUTHORITY_UPSTREAM_URL: 'http://172.31.24.10:8788',
        PAXIOM_ENCLAVE_RPC_TOKEN: meterSecret
      }
    },
    async (base) => {
      // 1. Upstream 500 burst: 20 concurrent calls fail with 500 and release 100% of holds (2 credits intact)
      failUpstream500 = true;
      const failedBurst = await Promise.all(
        Array.from({ length: 20 }, () =>
          fetch(`${base}/v1/chat/completions`, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${chatPack.apiKey}`,
              'content-type': 'application/json'
            },
            body: JSON.stringify({ model: 'paxiom/monad-1', messages: [{ role: 'user', content: 'hi' }] })
          })
        )
      );
      assert.ok(failedBurst.some((r) => r.status === 500));
      assert.ok(failedBurst.some((r) => r.status === 429));
      assert.equal(chatPack.record.creditsRemaining, 2, 'Failed upstream 500 must release full hold back to 2 credits');

      // 2. Oversized non-SSE response overflow (>256 KiB on guard/inspect) releases hold instead of charging!
      failUpstream500 = false;
      overflowBody = true;
      const overflowRes = await fetch(`${base}/v1/guard/inspect`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${guardPack.apiKey}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ untrustedContext: 'test' })
      });
      assert.equal(overflowRes.status, 502);
      assert.equal(guardPack.record.creditsRemaining, 2, 'Mid-stream body overflow must release hold without charging');
      overflowBody = false;

      // 3. 20 concurrent chat completions against 2 credits remaining:
      //    Pessimistic reservation caps signed availableAtomic <= 2000, rejects excess concurrent requests with 429,
      //    and never overdraws beyond 2 credits!
      observedAvailableAtomics.length = 0;
      const chatBurst = await Promise.all(
        Array.from({ length: 20 }, () =>
          fetch(`${base}/v1/chat/completions`, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${chatPack.apiKey}`,
              'content-type': 'application/json'
            },
            body: JSON.stringify({ model: 'paxiom/monad-1', messages: [{ role: 'user', content: 'hi' }] })
          })
        )
      );
      const chat200 = chatBurst.filter((r) => r.status === 200).length;
      const chat429 = chatBurst.filter((r) => r.status === 429).length;
      assert.ok(chat200 >= 1 && chat200 <= 2, `Expected 1..2 chat 200s on 2 credits, got ${chat200}`);
      assert.equal(chat200 + chat429, 20);
      assert.ok(chat429 >= 18, `Expected excess concurrent requests to get 429, got ${chat429}`);
      assert.ok(chatPack.record.creditsRemaining >= 0 && chatPack.record.creditsRemaining <= 2);
      assert.equal(chatPack.record.creditsRemaining, 2 - chat200 * 1);
      for (const atomic of observedAvailableAtomics) {
        assert.ok(atomic <= 2000, `Signed availableAtomic (${atomic}) must not exceed held 2000 atomic`);
      }

      // 4. 20 concurrent guard/inspect calls (0.5 credits each) against 2 credits remaining:
      //    Exactly 4 succeed (4 * 0.5 = 2.0 credits) and 16 excess concurrent requests get 429!
      const guardBurst = await Promise.all(
        Array.from({ length: 20 }, () =>
          fetch(`${base}/v1/guard/inspect`, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${guardPack.apiKey}`,
              'content-type': 'application/json'
            },
            body: JSON.stringify({ untrustedContext: 'check concurrency' })
          })
        )
      );
      const guard200 = guardBurst.filter((r) => r.status === 200).length;
      const guard429 = guardBurst.filter((r) => r.status === 429).length;
      assert.equal(guard200, 4);
      assert.equal(guard429, 16);
      assert.equal(guardPack.record.creditsRemaining, 0);
    }
  );
});

test('[CRIT-EDGE-1] H-04 & M-03: cold-boot waitForHydration, revoked deterministic key guard, MPP replayed PI GET check, and MCP double-charge / fail-closed / atomic quota fixes', async () => {
  // 1. Revoked deterministic key cannot be resurrected via provisionApiKey, and replayed MPP PI checks GET /v1/payment_intents/:id
  const stripeEnv = { STRIPE_SECRET_KEY: 'sk_test_h04_mpp_replay' };
  let hydrationWaited = false;
  const store1 = createCommercialKeyStore({
    env: stripeEnv,
    waitForHydration: async () => {
      hydrationWaited = true;
    }
  });

  const sptCred = Buffer.from(JSON.stringify({ sharedPaymentToken: 'spt_test_h04_token' }), 'utf8').toString('base64url');
  const firstMint = await handleMppCreditPackPurchase(
    { headers: { authorization: `Payment ${sptCred}` } },
    { pack: 'credits_5' },
    {
      env: stripeEnv,
      keyStore: store1,
      fetchImpl: async (url, init) => {
        if (String(url).endsWith('/v1/payment_intents') && init.method === 'POST') {
          return new Response(
            JSON.stringify({ id: 'pi_h04_01', status: 'succeeded', created: Math.floor(Date.now() / 1000) }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
    }
  );
  assert.equal(firstMint.status, 200);
  assert.equal(hydrationWaited, true);
  const deterministicKey = firstMint.body.apiKey;
  const deterministicDigest = crypto.createHash('sha256').update(deterministicKey, 'utf8').digest('hex');

  // Rotate key -> revokes deterministicDigest; provisionApiKey with pregeneratedApiKey must refuse resurrection
  const rotated = await store1.rotateApiKey(deterministicDigest, { fetchImpl: async () => new Response('{}', { status: 200 }) });
  assert.ok(rotated && rotated.apiKey);
  const resurrectAttempt = store1.provisionApiKey({
    plan: 'credits_5',
    pregeneratedApiKey: deterministicKey
  });
  assert.equal(resurrectAttempt.apiKey, null);
  assert.equal(resurrectAttempt.revoked, true);

  // Cold-boot fresh store2: Stripe POST replays cached T=0 PI response (`idempotent-replayed: true`) without paxiom_redeemed,
  // but GET /v1/payment_intents/pi_h04_01 reveals `metadata.paxiom_redeemed: 'true'` -> 409 blocked!
  const store2 = createCommercialKeyStore({ env: stripeEnv });
  let fetchedFreshPi = false;
  const coldReplay = await handleMppCreditPackPurchase(
    { headers: { authorization: `Payment ${sptCred}` } },
    { pack: 'credits_5' },
    {
      env: stripeEnv,
      keyStore: store2,
      fetchImpl: async (url, init) => {
        const u = String(url);
        if (u.endsWith('/v1/payment_intents') && init.method === 'POST') {
          return new Response(
            JSON.stringify({ id: 'pi_h04_01', status: 'succeeded', metadata: { paxiom_pack: 'credits_5' } }),
            {
              status: 200,
              headers: {
                'content-type': 'application/json',
                'idempotent-replayed': 'true'
              }
            }
          );
        }
        if (u.endsWith('/v1/payment_intents/pi_h04_01') && init.method === 'GET') {
          fetchedFreshPi = true;
          return new Response(
            JSON.stringify({
              id: 'pi_h04_01',
              status: 'succeeded',
              metadata: { paxiom_pack: 'credits_5', paxiom_redeemed: 'true' }
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        throw new Error(`Unexpected URL: ${u}`);
      }
    }
  );
  assert.equal(fetchedFreshPi, true);
  assert.equal(coldReplay.status, 409);
  assert.equal(coldReplay.body.error.code, 'payment_intent_already_redeemed');

  // 2. MCP M-03 checks: fail-closed 503 without meter secret, no double-charge with paymentSignature,
  //    x-paxiom-metered-atomic: 0 honored, brokerId/leaseId included, and atomic quotaRemainingAtomic
  const mcpStore = createCommercialKeyStore({ env: {} });
  const mcpKey = mcpStore.provisionApiKey({
    plan: 'credits_5',
    customerId: 'cus_m03'
  });
  mcpKey.record.brokerId = 'brk_lease_01';
  mcpKey.record.leaseId = 'lse_snp_99';

  // Fail closed (503) when meterSecret is missing; never leak pxm_live_ upstream
  let leakedUpstream = false;
  await withServer(
    {
      keyStore: mcpStore,
      fetchImpl: async () => {
        leakedUpstream = true;
        return new Response('{}', { status: 200 });
      },
      env: {
        PAXIOM_PUBLIC_INFERENCE_DISCOVERY_ENABLED: 'true',
        PAXIOM_AUTHORITY_UPSTREAM_URL: 'http://172.31.24.10:8788'
      }
    },
    async (base) => {
      const mcp503 = await (
        await fetch(`${base}/mcp`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'tools/call',
            params: {
              name: 'inspect_prompt_injection',
              arguments: { apiKey: mcpKey.apiKey, untrustedContext: 'probe' }
            }
          })
        })
      ).json();
      assert.equal(leakedUpstream, false);
      assert.equal(mcp503.result.isError, true);
      assert.equal(mcp503.result.structuredContent.status, 503);
    }
  );

  const meterSecret = 'm03-valid-enclave-meter-secret-0123456789';
  let lastGuardHeaders = null;
  let nextMeteredAtomic = '0';
  await withServer(
    {
      keyStore: mcpStore,
      fetchImpl: async (url, init = {}) => {
        const u = String(url);
        if (u.endsWith('/v1/guard/inspect')) {
          lastGuardHeaders = init.headers || {};
          return new Response(JSON.stringify({ ok: true, verdict: 'CLEAN' }), {
            status: 200,
            headers: {
              'content-type': 'application/json',
              'x-paxiom-metered-atomic': nextMeteredAtomic
            }
          });
        }
        if (u.endsWith('/v1/chat/completions')) {
          return new Response(
            JSON.stringify({ id: 'c1', choices: [{ index: 0, message: { role: 'assistant', content: 'done' } }] }),
            {
              status: 200,
              headers: {
                'content-type': 'application/json',
                'x-paxiom-metered-atomic': '1500'
              }
            }
          );
        }
        throw new Error(`Unexpected URL: ${u}`);
      },
      env: {
        PAXIOM_PUBLIC_INFERENCE_DISCOVERY_ENABLED: 'true',
        PAXIOM_AUTHORITY_UPSTREAM_URL: 'http://172.31.24.10:8788',
        PAXIOM_ENCLAVE_RPC_TOKEN: meterSecret
      }
    },
    async (base) => {
      // Both apiKey + paymentSignature -> paymentSignature wins, 0 credits debited from pxm_live_
      nextMeteredAtomic = '500';
      const dualCredRes = await (
        await fetch(`${base}/mcp`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 2,
            method: 'tools/call',
            params: {
              name: 'inspect_prompt_injection',
              arguments: {
                apiKey: mcpKey.apiKey,
                paymentSignature: 'x402-sig-b64',
                untrustedContext: 'dual cred test'
              }
            }
          })
        })
      ).json();
      assert.equal(dualCredRes.result.isError, false);
      assert.equal(mcpKey.record.creditsRemaining, 5000);
      assert.equal(lastGuardHeaders['x-paxiom-gateway-meter'], undefined);
      assert.equal(lastGuardHeaders.authorization, undefined);
      assert.equal(lastGuardHeaders['payment-signature'], 'x402-sig-b64');

      // Lease passthrough x-paxiom-metered-atomic: 0 -> 0 credits debited, brokerId & leaseId signed into meter claims
      nextMeteredAtomic = '0';
      const zeroMeterRes = await (
        await fetch(`${base}/mcp`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 3,
            method: 'tools/call',
            params: {
              name: 'inspect_prompt_injection',
              arguments: {
                apiKey: mcpKey.apiKey,
                untrustedContext: 'lease passthrough'
              }
            }
          })
        })
      ).json();
      assert.equal(zeroMeterRes.result.isError, false);
      assert.equal(mcpKey.record.creditsRemaining, 5000);
      const guardClaims = decodeGatewayMeterClaims(lastGuardHeaders['x-paxiom-gateway-meter'], meterSecret);
      assert.equal(guardClaims.brokerId, 'brk_lease_01');
      assert.equal(guardClaims.leaseId, 'lse_snp_99');

      // execute_verified_chat_completion sets quotaRemainingAtomic in micro-USD (4998500) + quotaRemainingCredits (4998.5)
      const chatRes = await (
        await fetch(`${base}/mcp`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 4,
            method: 'tools/call',
            params: {
              name: 'execute_verified_chat_completion',
              arguments: {
                apiKey: mcpKey.apiKey,
                messages: [{ role: 'user', content: 'test atomic remaining' }]
              }
            }
          })
        })
      ).json();
      assert.equal(chatRes.result.isError, false);
      assert.equal(chatRes.result.structuredContent.quotaRemainingAtomic, '4998500');
      assert.equal(chatRes.result.structuredContent.quotaRemainingCredits, '4998.5');

      const statsJson = await (await fetch(`${base}/stats`)).json();
      assert.equal(statsJson.discovery.mcpToolCalls.inspect_prompt_injection, 2);
    }
  );
});

test('[HIGH-EDGE-2] MCP check_seller_reputation and submit_fraud_proof succeed against private-VPC http://172.31.24.10:8788 with X-Forwarded-For and batch rate limits', async () => {
  const sellerKp = generateReceiptKeyPair({ keyId: 'vpc-seller-k1' });
  const { receipt } = issueReceipt({
    privateKey: sellerKp.privateKeyPem,
    issuer: { name: 'VPC Seller', uri: 'https://seller.example', keyId: sellerKp.keyId },
    service: { name: 'Svc', resource: 'https://seller.example/v1/run', method: 'POST' },
    output: { ok: true }
  });

  const observedCalls = [];
  const mockVpcFetch = async (url, init = {}) => {
    const u = String(url);
    observedCalls.push({ url: u, method: init.method || 'GET', headers: init.headers || {}, body: init.body });
    if (u.startsWith('http://172.31.24.10:8788/v1/reputation?')) {
      return new Response(
        JSON.stringify({
          ok: true,
          origin: 'https://seller.example',
          tier: 'bonded',
          organicScore: 93,
          fulfillmentBps: 9980
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    }
    if (u === 'http://172.31.24.10:8788/v1/reputation/fraud-proof') {
      return new Response(
        JSON.stringify({
          ok: true,
          slashed: true,
          refundVoucher: { claimId: '0x' + 'ab'.repeat(32), amountAtomic: '10000' }
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    }
    throw new Error(`Unexpected VPC URL: ${u}`);
  };

  await withServer(
    {
      fetchImpl: mockVpcFetch,
      env: {
        PAXIOM_AUTHORITY_UPSTREAM_URL: 'http://172.31.24.10:8788',
        TRUST_PROXY: 'true',
        RATE_LIMIT_MCP_PER_MIN: '4'
      }
    },
    async (base) => {
      // 1. check_seller_reputation hits http://172.31.24.10:8788/v1/reputation directly without falling back to unrated!
      const repRpc = await (
        await fetch(`${base}/mcp`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.42' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'tools/call',
            params: { name: 'check_seller_reputation', arguments: { origin: 'https://seller.example' } }
          })
        })
      ).json();
      assert.equal(repRpc.result.isError, false);
      assert.equal(repRpc.result.structuredContent.ok, true);
      assert.equal(repRpc.result.structuredContent.reputation.tier, 'bonded');
      assert.equal(repRpc.result.structuredContent.reputation.organicScore, 93);
      assert.equal(observedCalls[0].headers['x-forwarded-for'], '203.0.113.42');

      // 2. submit_fraud_proof hits http://172.31.24.10:8788/v1/reputation/fraud-proof directly and returns 200 slashed!
      const fraudRpc = await (
        await fetch(`${base}/mcp`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.42' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 2,
            method: 'tools/call',
            params: {
              name: 'submit_fraud_proof',
              arguments: {
                origin: 'https://seller.example',
                receipt,
                observedOutput: { tampered: true }
              }
            }
          })
        })
      ).json();
      assert.equal(fraudRpc.result.isError, false);
      assert.equal(fraudRpc.result.structuredContent.ok, true);
      assert.equal(fraudRpc.result.structuredContent.slashed, true);
      assert.equal(observedCalls[1].headers['x-forwarded-for'], '203.0.113.42');

      // 3. JSON-RPC batch charges per batch item: 2 of 4/min used above; a 5-item batch from 203.0.113.42 exceeds 4/min -> 429!
      const batch5 = Array.from({ length: 5 }, (_, idx) => ({ jsonrpc: '2.0', id: 100 + idx, method: 'ping' }));
      const batchRes = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.42' },
        body: JSON.stringify(batch5)
      });
      assert.equal(batchRes.status, 429);
    }
  );
});

test('[HIGH-EDGE-3] Global micro-trial daily cap survives 4,200 distinct IP hits without FIFO eviction, and IPv6 /64 + ::ffff: addresses share one per-IP bucket', async () => {
  assert.equal(normalizeRateLimitIpKey('::ffff:198.51.100.9'), '198.51.100.9');
  assert.equal(normalizeRateLimitIpKey('::ffff:c633:6409'), '198.51.100.9');
  assert.equal(
    normalizeRateLimitIpKey('2606:4700:4700:1111::1'),
    normalizeRateLimitIpKey('2606:4700:4700:1111:dead:beef:cafe:9999')
  );
  assert.notEqual(
    normalizeRateLimitIpKey('2606:4700:4700:1111::1'),
    normalizeRateLimitIpKey('2606:4700:4700:2222::1')
  );

  const meterSecret = 'micro-trial-global-cap-eviction-proof-2026';
  let upstreamPlaygroundForwardedIp = '';
  const mockFetch = async (_url, init = {}) => {
    upstreamPlaygroundForwardedIp = String((init.headers && init.headers['x-forwarded-for']) || '');
    return new Response(
      JSON.stringify({
        id: 'cmpl_trial',
        choices: [{ index: 0, message: { role: 'assistant', content: 'ok' } }]
      }),
      { status: 200, headers: { 'content-type': 'application/json' } }
    );
  };

  await withServer(
    {
      fetchImpl: mockFetch,
      env: {
        PAXIOM_PUBLIC_INFERENCE_DISCOVERY_ENABLED: 'true',
        PAXIOM_AUTHORITY_UPSTREAM_URL: 'http://172.31.24.10:8788',
        PAXIOM_ENCLAVE_RPC_TOKEN: meterSecret,
        TRUST_PROXY: 'true',
        RATE_LIMIT_MICRO_TRIAL_PER_MIN: '50',
        RATE_LIMIT_PLAYGROUND_PER_DAY: '2',
        PAXIOM_MICRO_TRIAL_GLOBAL_DAILY_CAP: '4'
      }
    },
    async (base) => {
      // 1. Two distinct IPv6 addresses in the same /64 share one per-IP daily quota (cap = 2)
      const v6a = await fetch(`${base}/v1/x402/playground/try`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-forwarded-for': '2606:4700:4700:1111::1' },
        body: JSON.stringify({ prompt: 'First /64 call' })
      });
      assert.equal(v6a.status, 200);
      assert.equal(upstreamPlaygroundForwardedIp, '2606:4700:4700:1111::1');
      assert.equal((await v6a.json()).trialsRemainingToday, 1);

      const v6b = await fetch(`${base}/v1/x402/playground/try`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-forwarded-for': '2606:4700:4700:1111:aaaa:bbbb:cccc:dddd' },
        body: JSON.stringify({ prompt: 'Second /64 call from rotated IID' })
      });
      assert.equal(v6b.status, 200);
      assert.equal((await v6b.json()).trialsRemainingToday, 0);

      const v6c = await fetch(`${base}/v1/x402/playground/try`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-forwarded-for': '2606:4700:4700:1111:1234:5678:9abc:def0' },
        body: JSON.stringify({ prompt: 'Third /64 call blocked by per-subnet daily cap' })
      });
      assert.equal(v6c.status, 429);
      assert.equal((await v6c.json()).error.code, 'ip_daily_quota_exceeded');

      // 2. ::ffff:198.51.100.88 and 198.51.100.88 share one per-IP bucket and exhaust the remaining 2 global slots (total = 4)
      const v4Mapped = await fetch(`${base}/v1/x402/playground/try`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-forwarded-for': '::ffff:198.51.100.88' },
        body: JSON.stringify({ prompt: 'Third global call' })
      });
      assert.equal(v4Mapped.status, 200);
      assert.equal((await v4Mapped.json()).trialsRemainingToday, 1);

      const v4Plain = await fetch(`${base}/v1/x402/playground/try`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.88' },
        body: JSON.stringify({ prompt: 'Fourth global call' })
      });
      assert.equal(v4Plain.status, 200);
      assert.equal((await v4Plain.json()).trialsRemainingToday, 0);

      // 3. Hammer from 4,200 distinct public IPv4 addresses (exceeding 4,096-entry checkDailyRateLimit Map!)
      //    Every single one MUST hit 429 global_daily_circuit_breaker (zero eviction)!
      const batchSize = 140;
      for (let offset = 0; offset < 4200; offset += batchSize) {
        const batch = await Promise.all(
          Array.from({ length: batchSize }, (_, j) => {
            const n = offset + j + 1;
            const b2 = (n >> 8) & 0xff;
            const b3 = n & 0xff;
            const distinctIp = `198.18.${b2}.${b3}`;
            return fetch(`${base}/v1/x402/playground/try`, {
              method: 'POST',
              headers: { 'content-type': 'application/json', 'x-forwarded-for': distinctIp },
              body: JSON.stringify({ prompt: 'Eviction probe' })
            });
          })
        );
        for (const r of batch) {
          assert.equal(r.status, 429);
        }
        const sampleBody = await batch[batch.length - 1].json();
        assert.equal(sampleBody.error.code, 'global_daily_circuit_breaker');
      }
    }
  );
});

test('[HIGH-EDGE-4] buildHydrationChunks splits 3,000 settledTxHashes into < 96 KiB payloads accepted by /v1/internal/vault-replica/hydrate, isolates bad tenants, detects replica journal gaps, and allows 8 MiB partner rollups', async () => {
  // 1. Self-hosted vault-replica defaults to disabled (404) without PAXIOM_VAULT_REPLICA_PUBLIC_KEY or RENDER=true,
  //    and detects journal sequence gaps when MAX_JOURNAL_ENTRIES overflows
  const selfHostedHub = createVaultReplicaHub({ env: {} });
  assert.equal(selfHostedHub.verifyRequest({ headers: {}, method: 'POST' }, '/v1/internal/vault-replica/poll', '{}').status, 404);

  const replicaKp = crypto.generateKeyPairSync('ed25519');
  const replicaPrivPem = replicaKp.privateKey.export({ format: 'pem', type: 'pkcs8' });
  const spki = replicaKp.publicKey.export({ format: 'der', type: 'spki' });
  const replicaPubBase64 = spki.subarray(spki.length - 32).toString('base64');

  const gapHub = createVaultReplicaHub({ env: { PAXIOM_VAULT_REPLICA_PUBLIC_KEY: replicaPubBase64 } });
  gapHub.markHydrated();
  for (let i = 0; i < 8200; i += 1) {
    gapHub.recordBillingEvent({ op: 'webhook_event', eventId: `evt_${i}` });
  }
  assert.equal(gapHub.snapshot().gapDetected, true);
  const gapPoll = await gapHub.handlePoll({ body: { bootId: gapHub.bootId, ackedSeq: 0, waitMs: 0 }, req: null });
  assert.equal(gapPoll.gapDetected, true);

  // 2. Seed 3,000 settledTxHashes on replica disk -> buildHydrationChunks keeps every chunk strictly < 96 KiB -> 200 OK hydrate!
  const replicaDir = mkdtempSync(join(tmpdir(), 'paxiom-hydrate-3000-'));
  try {
    const tenantId = 'tnt_whale_3000';
    let prevHash = GENESIS_CHAIN_HASH;
    const lines = [];
    for (let seq = 1; seq <= 3000; seq += 1) {
      const txHash = '0x' + seq.toString(16).padStart(64, '0');
      const core = {
        seq,
        prevChainHash: prevHash,
        recordedAt: '2026-12-22T00:00:00.000Z',
        tenantId,
        kind: 'receipt',
        project: 'prod',
        environment: 'production',
        trustState: 'verified',
        valid: true,
        settlementUpgraded: true,
        subjectHash: 'a'.repeat(64),
        summary: {
          network: 'eip155:8453',
          transactionHash: txHash,
          amountAtomic: '1000'
        }
      };
      const entryHash = computeVaultEntryHash(core);
      prevHash = entryHash;
      lines.push(JSON.stringify({ ...core, entryHash }));
    }
    writeFileSync(join(replicaDir, 'tenant-index.json'), JSON.stringify({ [tenantId]: tenantId }), 'utf8');
    writeFileSync(join(replicaDir, `vault-${tenantId}.jsonl`), lines.join('\n') + '\n', 'utf8');

    const diskStore = createLocalReplicaDiskStore(replicaDir);

    // Also test >256 KiB (e.g. 512 KiB) partner rollup proxy, /v1/internal/* proxy block, operator token lock, and demo-preview 8 KiB cap
    let manifestUpstreamCalls = 0;
    let lastProxyForwardedHeaders = null;
    const largeRollupPayload = JSON.stringify({
      ok: true,
      csv: 'row_data_' + 'R'.repeat(400 * 1024)
    });

    await withServer(
      {
        fetchImpl: async (url, init = {}) => {
          const u = String(url);
          lastProxyForwardedHeaders = init.headers || {};
          if (u.endsWith('/v1/partner/rollup')) {
            return new Response(largeRollupPayload, {
              status: 200,
              headers: { 'content-type': 'application/json' }
            });
          }
          if (u.endsWith('/v1/x402/manifest.json')) {
            manifestUpstreamCalls += 1;
            return new Response(
              JSON.stringify({
                x402Version: 2,
                accepts: [{ scheme: 'exact', network: 'eip155:8453', amount: '2200' }]
              }),
              { status: 200, headers: { 'content-type': 'application/json' } }
            );
          }
          if (u.endsWith('/v1/guard/demo-preview')) {
            return new Response(JSON.stringify({ ok: true, verdict: 'CLEAN' }), {
              status: 200,
              headers: { 'content-type': 'application/json' }
            });
          }
          throw new Error(`Unexpected upstream URL: ${u}`);
        },
        env: {
          PAXIOM_VAULT_REPLICA_PUBLIC_KEY: replicaPubBase64,
          PAXIOM_AUTHORITY_UPSTREAM_URL: 'http://172.31.24.10:8788',
          PAXIOM_PUBLIC_INFERENCE_DISCOVERY_ENABLED: 'true',
          PAXIOM_OPERATOR_BYPASS_TOKEN: 'real-operator-token-secret',
          RATE_LIMIT_GUARD_DEMO_PER_DAY: '1'
        }
      },
      async (base) => {
        const pollBody = JSON.stringify({ bootId: '', ackedSeq: 0, waitMs: 0 });
        const pollRes = await fetch(`${base}/v1/internal/vault-replica/poll`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            ...signReplicaRequestHeaders({
              method: 'POST',
              path: '/v1/internal/vault-replica/poll',
              rawBody: pollBody,
              privateKeyPem: replicaPrivPem
            })
          },
          body: pollBody
        });
        assert.equal(pollRes.status, 200);
        const { bootId } = await pollRes.json();

        const chunks = diskStore.buildHydrationChunks(bootId);
        assert.ok(chunks.length >= 4, `Expected multiple <96 KiB chunks for 3,000 txs, got ${chunks.length}`);

        // Inject a corrupted second tenant on the final chunk to prove per-tenant error isolation does NOT block markHydrated()
        chunks[chunks.length - 1].tenants.tnt_corrupt_isolated = {
          entries: [{ seq: 1, prevChainHash: 'bad_genesis', entryHash: 'bad_hash' }],
          settledTxHashes: []
        };

        let lastHydrateJson = null;
        for (const chunk of chunks) {
          const rawChunk = JSON.stringify(chunk);
          const byteLen = Buffer.byteLength(rawChunk, 'utf8');
          assert.ok(byteLen < 96 * 1024, `Hydration chunk (${byteLen} bytes) must stay strictly < 96 KiB`);
          const hydRes = await fetch(`${base}/v1/internal/vault-replica/hydrate`, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              ...signReplicaRequestHeaders({
                method: 'POST',
                path: '/v1/internal/vault-replica/hydrate',
                rawBody: rawChunk,
                privateKeyPem: replicaPrivPem
              })
            },
            body: rawChunk
          });
          assert.equal(hydRes.status, 200);
          lastHydrateJson = await hydRes.json();
        }
        assert.equal(lastHydrateJson.ok, true);
        assert.equal(lastHydrateJson.hydrated, true);
        assert.ok(Array.isArray(lastHydrateJson.tenantErrors) && lastHydrateJson.tenantErrors.length === 1);
        assert.equal(lastHydrateJson.tenantErrors[0].tenantId, 'tnt_corrupt_isolated');

        // 3. 400 KiB partner rollup succeeds (8 MiB cap) and strips spoofed cf-ipcountry + spoofed x-paxiom-operator-token
        const rollupRes = await fetch(`${base}/v1/partner/rollup`, {
          headers: {
            'cf-ipcountry': 'CH',
            'x-paxiom-operator-token': 'spoofed-attacker-token'
          }
        });
        assert.equal(rollupRes.status, 200);
        const rollupJson = await rollupRes.json();
        assert.equal(rollupJson.csv.length, 400 * 1024 + 9);
        assert.equal(lastProxyForwardedHeaders['cf-ipcountry'], undefined);
        assert.equal(lastProxyForwardedHeaders['x-paxiom-operator-token'], undefined);

        // 4. Arbitrary /v1/internal/* route is NEVER proxied to authority upstream (404)
        const internalProbe = await fetch(`${base}/v1/internal/admin-dump`);
        assert.equal(internalProbe.status, 404);

        // 5. Spoofed x-paxiom-operator-token cannot bypass cachedAuthorityX402Manifest
        await fetch(`${base}/.well-known/x402.json`);
        assert.equal(manifestUpstreamCalls, 1);
        await fetch(`${base}/.well-known/x402.json`, {
          headers: { 'x-paxiom-operator-token': 'spoofed-cache-buster' }
        });
        assert.equal(manifestUpstreamCalls, 1, 'Spoofed operator token must not bust x402 manifest cache');

        // 6. Oversized >8 KiB /v1/guard/demo-preview returns 413 WITHOUT burning the 1/day quota, and 2nd valid call hits updated $49/$199 message
        const bigDemo = await fetch(`${base}/v1/guard/demo-preview`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ untrustedContext: 'A'.repeat(9000) })
        });
        assert.equal(bigDemo.status, 413);

        const okDemo = await fetch(`${base}/v1/guard/demo-preview`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ untrustedContext: 'fits inside 8 KiB' })
        });
        assert.equal(okDemo.status, 200);

        const cappedDemo = await fetch(`${base}/v1/guard/demo-preview`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ untrustedContext: 'second call hits daily cap' })
        });
        assert.equal(cappedDemo.status, 429);
        const cappedJson = await cappedDemo.json();
        assert.ok(
          cappedJson.error.message.includes('$49/mo Starter for 10,000 scans ($199/mo Pro for 100,000 scans) + Audit Vault')
        );
      }
    );
  } finally {
    rmSync(replicaDir, { recursive: true, force: true });
  }
});

test('[HIGH-EDGE-4] GET /v1/ratings/seller?domain=__proto__ returns 404 (found: false), exhausted prepaid keys cannot bulk-scrape leaderboard, and GET /v1 returns 200 OK', async () => {
  const keyStore = createCommercialKeyStore({ env: {} });
  const emptyPrepaid = keyStore.provisionApiKey({ plan: 'credits_5', customerId: 'cus_empty_lb' });
  keyStore.consumeKeyQuota(emptyPrepaid.record.keyDigest, 5000);
  assert.equal(emptyPrepaid.record.creditsRemaining, 0);

  await withServer({ keyStore, env: {} }, async (base) => {
    for (const query of ['domain=__proto__', 'domain=constructor', 'domain=toString', 'payTo=__proto__', 'payTo=constructor']) {
      const res = await fetch(`${base}/v1/ratings/seller?${query}`);
      assert.equal(res.status, 404, `Expected 404 for ${query}`);
      const body = await res.json();
      assert.equal(body.found, false);
      assert.equal(body.ok, false);
    }

    // Exhausted 0-credit prepaid key blocked (429) on bulk leaderboard pagination
    const bulkExhausted = await fetch(`${base}/v1/ratings/leaderboard?limit=50&offset=25`, {
      headers: { authorization: `Bearer ${emptyPrepaid.apiKey}` }
    });
    assert.equal(bulkExhausted.status, 429);

    // GET /v1 and GET /v1/ return 200 OK index
    for (const v1Path of ['/v1', '/v1/']) {
      const v1Res = await fetch(`${base}${v1Path}`);
      assert.equal(v1Res.status, 200);
      const v1Json = await v1Res.json();
      assert.deepEqual(v1Json, {
        ok: true,
        apiVersion: 'v1',
        openaiCompatibleBaseUrl: 'https://api.paxiom.org/v1',
        endpoints: {
          models: 'GET /v1/models',
          chatCompletions: 'POST /v1/chat/completions',
          guardInspect: 'POST /v1/guard/inspect',
          enclaveAttestation: 'GET /v1/x402/enclave/public-key',
          playgroundTry: 'POST /v1/x402/playground/try',
          partnerRollup: 'GET /v1/partner/rollup'
        },
        docs: 'https://paxiom.org/cloud.html'
      });
    }
  });

  // Pre-open embargo gates GET /v1 with 404 until PAXIOM_PUBLIC_OPEN_AT or valid operator bypass token
  const futureOpen = new Date(Date.now() + 3600_000).toISOString();
  await withServer(
    {
      env: {
        PAXIOM_PUBLIC_OPEN_AT: futureOpen,
        PAXIOM_OPERATOR_BYPASS_TOKEN: 'v1-embargo-op-secret'
      }
    },
    async (base) => {
      assert.equal((await fetch(`${base}/v1`)).status, 404);
      const unlocked = await fetch(`${base}/v1`, {
        headers: { 'x-paxiom-operator-token': 'v1-embargo-op-secret' }
      });
      assert.equal(unlocked.status, 200);
    }
  );
});

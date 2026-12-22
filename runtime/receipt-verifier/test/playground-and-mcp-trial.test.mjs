import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { createServer } from '../server.mjs';
import { createCommercialKeyStore } from '../stripe-billing.mjs';

function verifyGatewayMeterHeader(rawHdr, secret) {
  assert.ok(rawHdr && rawHdr.includes('.'), 'missing x-paxiom-gateway-meter');
  const [claimsB64, macB64] = String(rawHdr).split('.');
  const expectedMac = crypto.createHmac('sha256', secret).update(claimsB64, 'utf8').digest('base64url');
  assert.equal(macB64, expectedMac);
  return JSON.parse(Buffer.from(claimsB64, 'base64url').toString('utf8'));
}

test('Live zero-login Monad-1 playground, MCP first-call trial, pxm_live_ MCP chat debiting, and global float circuit breaker work end-to-end', async () => {
  const meterSecret = 'enclave-rpc-shared-secret-test-2026-prod';
  const observedUpstreamCalls = [];

  const keyStore = createCommercialKeyStore({ env: {} });
  const provisioned = keyStore.provisionApiKey({
    plan: 'credits_5',
    customerId: 'cus_mcp_chat_1',
    paymentIntentId: 'pi_mcp_chat_1',
    customerEmail: 'dev@example.com'
  });

  const mockUpstreamFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.endsWith('/v1/chat/completions')) {
      const hdrs = init.headers || {};
      const meterHdr = hdrs['x-paxiom-gateway-meter'] || '';
      const body = JSON.parse(String(init.body || '{}'));
      observedUpstreamCalls.push({ headers: hdrs, body });

      if (!meterHdr && !hdrs.authorization && !hdrs['payment-signature']) {
        return new Response(
          JSON.stringify({
            x402Version: 2,
            accepts: [
              {
                scheme: 'exact',
                network: 'eip155:8453',
                amount: '800',
                payTo: '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3',
                asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'
              }
            ]
          }),
          { status: 402, headers: { 'content-type': 'application/json' } }
        );
      }

      const claims = verifyGatewayMeterHeader(meterHdr, meterSecret);
      return new Response(
        JSON.stringify({
          id: 'chatcmpl_trial_1',
          object: 'chat.completion',
          model: 'paxiom/monad-1',
          choices: [
            {
              index: 0,
              message: { role: 'assistant', content: `Verified SEV-SNP reply for ${claims.tenantId}` }
            }
          ],
          usage: { prompt_tokens: 24, completion_tokens: 36, total_tokens: 60 }
        }),
        {
          status: 200,
          headers: {
            'content-type': 'application/json',
            'payment-receipt': 'eyJ2ZXJzaW9uIjoicGF4aW9tLnJlY2VpcHQudjAifQ==',
            'x-paxiom-applied-posture': 'ephemeral_ram;disclosure=zero_topology',
            'x-paxiom-metered-atomic': '1250'
          }
        }
      );
    }
    throw new Error(`Unexpected upstream URL: ${u}`);
  };

  const srv = createServer({
    fetchImpl: mockUpstreamFetch,
    keyStore,
    env: {
      PAXIOM_PUBLIC_INFERENCE_DISCOVERY_ENABLED: 'true',
      PAXIOM_AUTHORITY_UPSTREAM_URL: 'https://authority.internal.paxiom.org',
      PAXIOM_ENCLAVE_RPC_TOKEN: meterSecret,
      TRUST_PROXY: 'true',
      RATE_LIMIT_MICRO_TRIAL_PER_MIN: '10',
      RATE_LIMIT_PLAYGROUND_PER_DAY: '3',
      RATE_LIMIT_MCP_TRIAL_PER_DAY: '2',
      PAXIOM_MICRO_TRIAL_GLOBAL_DAILY_CAP: '6'
    }
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${srv.address().port}`;

  try {
    // 1. Invalid empty prompt returns 400 without consuming daily trial quota
    const badRes = await fetch(`${base}/v1/x402/playground/try`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.10' },
      body: JSON.stringify({ prompt: '   ' })
    });
    assert.equal(badRes.status, 400);

    // 2. Three valid playground calls succeed for IP 198.51.100.10, clamping max_tokens=160 & ephemeral_ram+zero_topology
    for (const expectedRem of [2, 1, 0]) {
      const r = await fetch(`${base}/v1/x402/playground/try`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.10' },
        body: JSON.stringify({ prompt: 'Explain EIP-3009 replay nonces.' })
      });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.ok, true);
      assert.equal(j.model, 'paxiom/monad-1');
      assert.equal(j.trialsRemainingToday, expectedRem);
      assert.equal(j.paymentReceiptHeader, 'eyJ2ZXJzaW9uIjoicGF4aW9tLnJlY2VpcHQudjAifQ==');
      assert.equal(j.appliedPosture, 'ephemeral_ram;disclosure=zero_topology');
      assert.match(j.content, /public_playground_trial/);
    }
    const lastPlaygroundUpstream = observedUpstreamCalls[observedUpstreamCalls.length - 1];
    assert.equal(lastPlaygroundUpstream.body.max_tokens, 160);
    assert.equal(lastPlaygroundUpstream.headers['x-paxiom-persistence-mode'], 'ephemeral_ram');
    assert.equal(lastPlaygroundUpstream.headers['x-paxiom-disclosure-mode'], 'zero_topology');

    // 4th playground call from same IP hits 429 ip_daily_quota_exceeded without burning global cap
    const fourthRes = await fetch(`${base}/v1/x402/playground/try`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.10' },
      body: JSON.stringify({ prompt: 'Fourth call.' })
    });
    assert.equal(fourthRes.status, 429);
    const fourthJson = await fourthRes.json();
    assert.equal(fourthJson.error.code, 'ip_daily_quota_exceeded');
    assert.equal(fourthJson.error.card5CheckoutUrl, 'https://api.paxiom.org/v1/billing/checkout-redirect?plan=credits_5');

    // 3. Unauthenticated /mcp execute_verified_chat_completion gets 2 free <=160-token trial calls, then 402 on call #3
    for (const expectedMcpRem of [1, 0]) {
      const mcpRes = await (await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.20' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 10 + expectedMcpRem,
          method: 'tools/call',
          params: {
            name: 'execute_verified_chat_completion',
            arguments: {
              messages: [{ role: 'user', content: 'Hello MCP enclave!' }],
              max_tokens: 900
            }
          }
        })
      })).json();
      assert.equal(mcpRes.result.isError, false);
      assert.equal(mcpRes.result.structuredContent.status, 200);
      assert.equal(mcpRes.result.structuredContent.trial.freeTrialApplied, true);
      assert.equal(mcpRes.result.structuredContent.trial.trialsRemainingToday, expectedMcpRem);
    }
    const lastMcpTrialUpstream = observedUpstreamCalls[observedUpstreamCalls.length - 1];
    assert.equal(lastMcpTrialUpstream.body.max_tokens, 160);

    // 3rd unauthenticated MCP call from 198.51.100.20 returns 402 challenge with self-serve URLs
    const mcpThird = await (await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.20' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 13,
        method: 'tools/call',
        params: {
          name: 'execute_verified_chat_completion',
          arguments: { messages: [{ role: 'user', content: 'Third call.' }] }
        }
      })
    })).json();
    assert.equal(mcpThird.result.structuredContent.paymentRequired, true);
    assert.equal(mcpThird.result.structuredContent.status, 402);
    assert.equal(
      mcpThird.result.structuredContent.instantCardOrApplePayUrl,
      'https://api.paxiom.org/v1/billing/checkout-redirect?plan=credits_5'
    );

    // 4. Global daily circuit breaker (cap=6: 3 used by .10 + 2 used by .20 = 5 used; 1 left for .30, then .40 blocked!)
    const sixthGlobal = await fetch(`${base}/v1/x402/playground/try`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.30' },
      body: JSON.stringify({ prompt: 'Sixth global call.' })
    });
    assert.equal(sixthGlobal.status, 200);

    const seventhGlobal = await fetch(`${base}/v1/x402/playground/try`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.40' },
      body: JSON.stringify({ prompt: 'Seventh global call exceeds cap=6.' })
    });
    assert.equal(seventhGlobal.status, 429);
    const seventhJson = await seventhGlobal.json();
    assert.equal(seventhJson.error.code, 'global_daily_circuit_breaker');

    // 5. Paid pxm_live_... Stripe key over /mcp execute_verified_chat_completion works even after global free cap is full and debits exact 1.25 credits
    const beforeCredits = provisioned.record.creditsRemaining;
    const paidMcp = await (await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.40' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 99,
        method: 'tools/call',
        params: {
          name: 'execute_verified_chat_completion',
          arguments: {
            apiKey: provisioned.apiKey,
            messages: [{ role: 'user', content: 'Paid Stripe MCP completion.' }],
            max_tokens: 512
          }
        }
      })
    })).json();
    assert.equal(paidMcp.result.isError, false);
    assert.equal(paidMcp.result.structuredContent.status, 200);
    assert.equal(paidMcp.result.structuredContent.trial, undefined);
    assert.equal(provisioned.record.creditsRemaining, beforeCredits - 1.25);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});

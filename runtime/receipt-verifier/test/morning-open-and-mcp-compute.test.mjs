import assert from 'node:assert/strict';
import test from 'node:test';
import { createServer } from '../server.mjs';

test('Gateway enforces PAXIOM_PUBLIC_OPEN_AT pre-open embargo, allows X-Paxiom-Operator-Token bypass, exposes MetaMask CORS headers, and hijacks MCP bot stream on open', async () => {
  const futureOpen = new Date(Date.now() + 3600_000).toISOString();
  const opToken = 'gateway-operator-secret-2026';

  const mockUpstreamFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.endsWith('/v1/models')) {
      return new Response(
        JSON.stringify({
          object: 'list',
          data: [{ id: 'paxiom/monad-1', object: 'model' }],
          paxiomClearing: { receiptStandard: 'paxiom.receipt.v0' }
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    }
    if (u.endsWith('/v1/chat/completions')) {
      const auth = init.headers?.authorization || init.headers?.Authorization || '';
      if (!auth && !init.headers?.['payment-signature']) {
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
      return new Response(
        JSON.stringify({
          id: 'chatcmpl_mcp_1',
          object: 'chat.completion',
          model: 'paxiom/monad-1',
          choices: [{ index: 0, message: { role: 'assistant', content: 'Verified inside SEV-SNP.' } }]
        }),
        {
          status: 200,
          headers: {
            'content-type': 'application/json',
            'payment-receipt': 'eyJ2ZXJzaW9uIjoicGF4aW9tLnJlY2VpcHQudjAifQ==',
            'x-quota-remaining': '4996000'
          }
        }
      );
    }
    if (u.endsWith('/v1/infer/credits/buy')) {
      return new Response(
        JSON.stringify({
          x402Version: 2,
          accepts: [
            {
              scheme: 'exact',
              network: 'eip155:8453',
              amount: '1000000',
              payTo: '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3',
              asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'
            }
          ]
        }),
        { status: 402, headers: { 'content-type': 'application/json', 'payment-required': 'mock-b64-402' } }
      );
    }
    if (u.endsWith('/v1/x402/manifest.json')) {
      return new Response('upstream manifest fallback test', { status: 404 });
    }
    throw new Error(`Unexpected upstream URL: ${u}`);
  };

  const srv = createServer({
    fetchImpl: mockUpstreamFetch,
    env: {
      PAXIOM_PUBLIC_INFERENCE_DISCOVERY_ENABLED: 'true',
      PAXIOM_PUBLIC_OPEN_AT: futureOpen,
      PAXIOM_OPERATOR_BYPASS_TOKEN: opToken,
      PAXIOM_AUTHORITY_UPSTREAM_URL: 'https://authority.internal.paxiom.org'
    }
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address();
  const base = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Browser CORS preflight for https://paxiom.org/cloud.html MetaMask checkout
    const optRes = await fetch(`${base}/v1/infer/credits/buy`, { method: 'OPTIONS' });
    assert.equal(optRes.status, 204);
    const allowHdrs = (optRes.headers.get('access-control-allow-headers') || '').toLowerCase();
    const exposeHdrs = (optRes.headers.get('access-control-expose-headers') || '').toLowerCase();
    assert.ok(allowHdrs.includes('payment-signature'));
    assert.ok(allowHdrs.includes('x-payment'));
    assert.ok(allowHdrs.includes('x-paxiom-byok-key'));
    assert.ok(allowHdrs.includes('x-paxiom-operator-token'));
    assert.ok(exposeHdrs.includes('payment-required'));
    assert.ok(exposeHdrs.includes('payment-receipt'));

    // 2. During pre-open embargo (now < PAXIOM_PUBLIC_OPEN_AT):
    //    - /.well-known/x402.json returns 404
    //    - /v1/chat/completions & /v1/infer/credits/buy return 404
    //    - /openapi.json hides /v1/chat/completions
    //    - MCP tools/list exposes ONLY the 6 receipt/reputation tools (hiding compute tools)
    assert.equal((await fetch(`${base}/.well-known/x402.json`)).status, 404);
    assert.equal((await fetch(`${base}/v1/chat/completions`, { method: 'POST', body: '{}' })).status, 404);
    assert.equal((await fetch(`${base}/v1/infer/credits/buy`, { method: 'POST', body: '{}' })).status, 404);
    assert.equal(
      (await fetch(`${base}/v1/infer/credits/buy`, {
        method: 'GET',
        headers: { accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' },
        redirect: 'manual'
      })).status,
      404
    );

    const lockedOpenApi = await (await fetch(`${base}/openapi.json`)).json();
    assert.equal(lockedOpenApi.paths['/v1/chat/completions'], undefined);

    const lockedToolsRes = await (await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' })
    })).json();
    const lockedNames = lockedToolsRes.result.tools.map((t) => t.name);
    assert.equal(lockedNames.includes('list_verified_compute_models'), false);
    assert.equal(lockedNames.includes('execute_verified_chat_completion'), false);

    // 3. With X-Paxiom-Operator-Token (or once now >= PAXIOM_PUBLIC_OPEN_AT):
    //    - /.well-known/x402.json returns 200 with working float 0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3
    //    - /openapi.json exposes /v1/chat/completions & /v1/infer/credits/buy
    //    - MCP tools/list & tools/call expose list_verified_compute_models & execute_verified_chat_completion
    const opHeaders = { 'x-paxiom-operator-token': opToken };
    const x402Manifest = await (await fetch(`${base}/.well-known/x402.json`, { headers: opHeaders })).json();
    assert.equal(x402Manifest.x402Version, 2);
    assert.equal(x402Manifest.accepts[0].payTo, '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3');
    assert.ok(x402Manifest.accepts.some((a) => a.resource === 'https://api.paxiom.org/v1/infer/credits/buy'));

    const openApiLive = await (await fetch(`${base}/openapi.json`, { headers: opHeaders })).json();
    assert.ok(openApiLive.paths['/v1/chat/completions']);
    assert.ok(openApiLive.paths['/v1/infer/credits/buy']);

    const openToolsRes = await (await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...opHeaders },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })
    })).json();
    const openNames = openToolsRes.result.tools.map((t) => t.name);
    assert.equal(openNames.includes('list_verified_compute_models'), true);
    assert.equal(openNames.includes('execute_verified_chat_completion'), true);

    const callModels = await (await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...opHeaders },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'list_verified_compute_models', arguments: {} }
      })
    })).json();
    assert.equal(callModels.result.isError, false);
    assert.equal(callModels.result.structuredContent.models[0].id, 'paxiom/monad-1');

    // Unpaid MCP completion call returns live 402 challenge + cloud.html MetaMask link
    const callChat402 = await (await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...opHeaders },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'execute_verified_chat_completion',
          arguments: { messages: [{ role: 'user', content: 'Ping' }] }
        }
      })
    })).json();
    assert.equal(callChat402.result.isError, false);
    assert.equal(callChat402.result.structuredContent.paymentRequired, true);
    assert.equal(callChat402.result.structuredContent.browserWalletCheckoutUrl, 'https://paxiom.org/cloud.html');

    // Paid/credit-pack MCP completion call returns 200 completion + receipt header
    const callChat200 = await (await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...opHeaders },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'execute_verified_chat_completion',
          arguments: {
            apiKey: 'test_credit_pack_token',
            messages: [{ role: 'user', content: 'Verify SEV-SNP.' }]
          }
        }
      })
    })).json();
    assert.equal(callChat200.result.isError, false);
    assert.equal(callChat200.result.structuredContent.status, 200);
    assert.equal(callChat200.result.structuredContent.quotaRemainingAtomic, '4996000');

    // 4. GET /v1/infer/credits/buy browser HTML redirect vs programmatic 402 preservation
    const browserCreditsRes = await fetch(`${base}/v1/infer/credits/buy`, {
      method: 'GET',
      headers: {
        accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        ...opHeaders
      },
      redirect: 'manual'
    });
    assert.equal(browserCreditsRes.status, 303);
    assert.equal(browserCreditsRes.headers.get('location'), 'https://paxiom.org/cloud.html#credits');
    assert.equal(browserCreditsRes.headers.get('vary'), 'Accept');
    assert.equal(browserCreditsRes.headers.get('cache-control'), 'no-store');

    const agentStarCreditsRes = await fetch(`${base}/v1/infer/credits/buy`, {
      method: 'GET',
      headers: { accept: '*/*', ...opHeaders },
      redirect: 'manual'
    });
    assert.equal(agentStarCreditsRes.status, 402);
    assert.equal(agentStarCreditsRes.headers.get('payment-required'), 'mock-b64-402');

    const agentJsonCreditsRes = await fetch(`${base}/v1/infer/credits/buy`, {
      method: 'GET',
      headers: { accept: 'application/json', ...opHeaders },
      redirect: 'manual'
    });
    assert.equal(agentJsonCreditsRes.status, 402);

    const htmlWithPaymentHdrRes = await fetch(`${base}/v1/infer/credits/buy`, {
      method: 'GET',
      headers: {
        accept: 'text/html,application/xhtml+xml',
        'payment-signature': 'sig-probe',
        ...opHeaders
      },
      redirect: 'manual'
    });
    assert.equal(htmlWithPaymentHdrRes.status, 402);

    const postHtmlCreditsRes = await fetch(`${base}/v1/infer/credits/buy`, {
      method: 'POST',
      headers: {
        accept: 'text/html,application/xhtml+xml',
        'content-type': 'application/json',
        ...opHeaders
      },
      body: JSON.stringify({ packUsd: 5 }),
      redirect: 'manual'
    });
    assert.equal(postHtmlCreditsRes.status, 402);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});

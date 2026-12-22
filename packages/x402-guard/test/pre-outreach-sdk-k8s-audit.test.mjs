import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import {
  buildSidecarInjectionPatch,
  createNeocloudX402Sidecar,
  inspectPromptInjection,
  isBlockedMetadataHost,
  signX402Eip3009PaymentHeader
} from '../src/index.mjs';
import { isBlockedMetadataHost as isBlockedDirect } from '../src/neocloud-sidecar.mjs';

const fnBlocked = isBlockedMetadataHost || isBlockedDirect;

test('Wave 3 Audit Regressions: zero_topology wire redaction, strict /settle + in-flight nonce lock, IPv6-mapped IMDS SSRF, K8s loopback lock, and fail-closed receipt verification', async () => {
  // 1. Metadata SSRF blocks IPv4-mapped IPv6 hex [::ffff:169.254.169.254] -> ::ffff:a9fe:a9fe, AWS IPv6 IMDS fd00:ec2::254, and ECS 169.254.170.2
  assert.equal(fnBlocked(new URL('http://[::ffff:169.254.169.254]/').hostname), true);
  assert.equal(fnBlocked('[fd00:ec2::254]'), true);
  assert.equal(fnBlocked('169.254.170.2'), true);
  assert.equal(fnBlocked('metadata.google.internal.'), true);

  // 2. K8s webhook restricts upstream-url to loopback and ignores untrusted Pod facilitator-url override by default
  const badUpstreamPatch = buildSidecarInjectionPatch(
    {
      metadata: {
        annotations: {
          'paxiom.org/x402-sidecar': 'true',
          'paxiom.org/upstream-url': 'http://internal-db.default.svc.cluster.local:5432'
        }
      },
      spec: { containers: [{ name: 'vllm', image: 'vllm/vllm-openai:latest' }] }
    },
    { payTo: '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3' }
  );
  assert.equal(badUpstreamPatch.mutated, false);
  assert.equal(badUpstreamPatch.skipReason, 'invalid_upstream_url');

  const untrustedFacPatch = buildSidecarInjectionPatch(
    {
      metadata: {
        annotations: {
          'paxiom.org/x402-sidecar': 'true',
          'paxiom.org/facilitator-url': 'https://evil-facilitator.example',
          'paxiom.org/lease-secret-name': 'my-explicit-lease-secret'
        }
      },
      spec: { containers: [{ name: 'vllm', image: 'vllm/vllm-openai:latest' }] }
    },
    { payTo: '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3', facilitatorUrl: 'https://facilitator.payai.network' }
  );
  assert.equal(untrustedFacPatch.mutated, true);
  const injectedEnv = Object.fromEntries(
    untrustedFacPatch.patchOperations[0].value[0].env.map((e) => [e.name, e.value || e.valueFrom])
  );
  assert.equal(injectedEnv.FACILITATOR_URL, 'https://facilitator.payai.network');
  assert.equal(injectedEnv.LEASE_BEARER_KEYS.secretKeyRef.optional, false);

  // 3. neocloud-sidecar zero_topology redacts operator/region/grid across manifest, health, models, 402, and 200 headers; strict /settle rejects {success:false, transaction:"0x..."}; zeroize returns 503
  const mockVllm = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({
      id: 'cmpl_1',
      object: 'chat.completion',
      model: 'Qwen/Qwen3-32B-AWQ',
      choices: [{ index: 0, message: { role: 'assistant', content: 'ok' } }]
    }));
  });
  await new Promise((r) => mockVllm.listen(0, '127.0.0.1', r));
  const vllmPort = mockVllm.address().port;

  let facMode = 'reverted_with_tx';
  const mockFacFetch = async (url, init) => {
    if (String(url).endsWith('/settle')) {
      if (facMode === 'reverted_with_tx') {
        return new Response(JSON.stringify({ success: false, transaction: '0x' + 'a'.repeat(64), error: 'tx_reverted' }), { status: 200 });
      }
      if (facMode === 'missing_success') {
        return new Response(JSON.stringify({ error: 'rejected' }), { status: 200 });
      }
      await new Promise((r) => setTimeout(r, 40));
      return new Response(JSON.stringify({ success: true, transaction: '0x' + 'b'.repeat(64) }), { status: 200 });
    }
    return fetch(url, init);
  };

  const payTo = '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3';
  const sidecar = createNeocloudX402Sidecar({
    upstreamUrl: `http://127.0.0.1:${vllmPort}/v1/chat/completions`,
    operatorEntity: 'secret-datacenter-llc',
    regionZone: 'secret-hall-7',
    country: 'NO',
    disclosureMode: 'zero_topology',
    payTo,
    pricePerCallAtomic: 5000n,
    leaseBearerKeys: ['lease_tok_alpha'],
    facilitatorUrl: 'https://facilitator.example',
    fetchImpl: mockFacFetch
  });
  await new Promise((r) => sidecar.server.listen(0, '127.0.0.1', r));
  const scBase = `http://127.0.0.1:${sidecar.server.address().port}`;

  try {
    for (const path of ['/health', '/.well-known/paxiom-neocloud.json', '/v1/models']) {
      const txt = await (await fetch(`${scBase}${path}`)).text();
      assert.equal(txt.includes('secret-datacenter-llc'), false, `leaked operator on ${path}`);
      assert.equal(txt.includes('secret-hall-7'), false, `leaked region on ${path}`);
    }

    const r402 = await fetch(`${scBase}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'Qwen/Qwen3-32B-AWQ', messages: [{ role: 'user', content: 'hi' }] })
    });
    assert.equal(r402.status, 402);
    const t402 = await r402.text();
    assert.equal(t402.includes('secret-datacenter-llc'), false);
    assert.equal(t402.includes('secret-hall-7'), false);
    const challenge = JSON.parse(t402);

    const buyerPk = '0x' + '11'.repeat(32);
    const signed1 = signX402Eip3009PaymentHeader({
      privateKeyHex: buyerPk,
      acceptSpec: challenge.accepts[0],
      resource: `${scBase}/v1/chat/completions`,
      x402Version: 2
    });

    // Reverted tx with success:false must be rejected (402)
    const revRes = await fetch(`${scBase}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', [signed1.headerName]: signed1.headerValue },
      body: JSON.stringify({ messages: [{ role: 'user', content: 'hi' }] })
    });
    assert.equal(revRes.status, 402);

    // Missing success boolean must also be rejected (402)
    facMode = 'missing_success';
    const missRes = await fetch(`${scBase}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', [signed1.headerName]: signed1.headerValue },
      body: JSON.stringify({ messages: [{ role: 'user', content: 'hi' }] })
    });
    assert.equal(missRes.status, 402);

    // Concurrent replay of same signed header during in-flight /settle must block second request with 409!
    facMode = 'valid';
    const [pA, pB] = await Promise.all([
      fetch(`${scBase}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', [signed1.headerName]: signed1.headerValue },
        body: JSON.stringify({ messages: [{ role: 'user', content: 'hi' }] })
      }),
      fetch(`${scBase}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', [signed1.headerName]: signed1.headerValue },
        body: JSON.stringify({ messages: [{ role: 'user', content: 'hi' }] })
      })
    ]);
    const statuses = [pA.status, pB.status].sort();
    assert.deepEqual(statuses, [200, 409]);
    const okRes = pA.status === 200 ? pA : pB;
    assert.equal(okRes.headers.get('x-paxiom-grid-zone'), null);
    const ncClaimsB64 = String(okRes.headers.get('x-paxiom-neocloud-receipt')).split('.')[0];
    const ncClaimsText = Buffer.from(ncClaimsB64, 'base64url').toString('utf8');
    assert.equal(ncClaimsText.includes('secret-datacenter-llc'), false);
    assert.equal(ncClaimsText.includes('secret-hall-7'), false);

    // Lease bearer key works before zeroization, then 503 after zeroizeRamSecrets()
    const leaseOk = await fetch(`${scBase}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer lease_tok_alpha' },
      body: JSON.stringify({ messages: [{ role: 'user', content: 'hi' }] })
    });
    assert.equal(leaseOk.status, 200);

    sidecar.zeroizeRamSecrets();
    const postZero = await fetch(`${scBase}/health`);
    assert.equal(postZero.status, 503);
  } finally {
    await new Promise((r) => sidecar.server.close(r));
    await new Promise((r) => mockVllm.close(r));
  }

  // 4. inspectPromptInjection fails closed when verifyReceipt=true (default) and Payment-Receipt header is missing
  await assert.rejects(
    () =>
      inspectPromptInjection({
        trustedIntent: 'Check status',
        untrustedContext: 'Clean data',
        apiKey: 'pxm_live_test_missing_rcpt',
        fetchImpl: async () =>
          new Response(JSON.stringify({ ok: true, allowed: true, verdict: 'CLEAN', riskLevel: 'low' }), {
            status: 200,
            headers: { 'content-type': 'application/json' }
          })
      }),
    /missing_payment_receipt/
  );
});

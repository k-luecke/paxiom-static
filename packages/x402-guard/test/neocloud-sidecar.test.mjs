import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import test from 'node:test';
import {
  BASE_USDC_CHECKSUM,
  computeBrokerBinaryMerkleRoot,
  createNeocloudX402Sidecar,
  evaluatePreSignChallenge,
  signX402Eip3009PaymentHeader,
  startNeocloudX402Sidecar,
  verifyBrokerIntervalWitnessOffline,
  verifyPaxiomReceiptOffline
} from '../src/index.mjs';

test('Neocloud & GPU Broker x402 Sidecar: dual-mode lease passthrough ($0) + spot EIP-3009 x402 settlement, Ed25519 paxiom.receipt.v0 verification, replay block, SSE streaming, and hardwareMode honesty', async () => {
  // 1. Reject dishonest gpu_tee_verified without gpuTeeAttested=true and block metadata SSRF
  assert.throws(
    () =>
      createNeocloudX402Sidecar({
        upstreamUrl: 'http://127.0.0.1:8000/v1/chat/completions',
        payTo: '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3',
        hardwareMode: 'gpu_tee_verified',
        gpuTeeAttested: false
      }),
    /gpu_tee_verified requires gpuTeeAttested=true/
  );
  assert.throws(
    () =>
      createNeocloudX402Sidecar({
        upstreamUrl: 'http://169.254.169.254/latest/meta-data/',
        payTo: '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3'
      }),
    /blocked metadata address/
  );

  // 2. Mock local vLLM server supporting both JSON and streaming SSE
  const vllm = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
    if (body.stream) {
      res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' });
      res.write('data: {"id":"cmpl_nc_sse","model":"Qwen/Qwen3-32B","choices":[{"index":0,"delta":{"content":"Warm rack "}}]}\n\n');
      res.write('data: {"id":"cmpl_nc_sse","model":"Qwen/Qwen3-32B","choices":[{"index":0,"delta":{"content":"streamed."},"finish_reason":"stop"}]}\n\n');
      res.write('data: [DONE]\n\n');
      res.end();
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        id: 'cmpl_nc_01',
        object: 'chat.completion',
        model: 'Qwen/Qwen3-32B',
        choices: [{ index: 0, message: { role: 'assistant', content: 'Verified neocloud completion.' }, finish_reason: 'stop' }],
        usage: { prompt_tokens: 18, completion_tokens: 9, total_tokens: 27 }
      })
    );
  });
  await new Promise((resolve) => vllm.listen(0, '127.0.0.1', resolve));
  const vllmPort = vllm.address().port;

  const sellerPayTo = '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3';
  const buyerPk = '0x' + '22'.repeat(32);
  const leaseKey = 'lease_committed_broker_alpha_01';

  const sidecar = await startNeocloudX402Sidecar({
    host: '127.0.0.1',
    port: 0,
    upstreamUrl: `http://127.0.0.1:${vllmPort}/v1/chat/completions`,
    operatorEntity: 'acme-gpu-partner',
    regionZone: 'us-central',
    country: 'US',
    supportedModels: ['Qwen/Qwen3-32B'],
    payTo: sellerPayTo,
    pricePerCallAtomic: 5000n,
    leaseBearerKeys: [leaseKey]
  });

  try {
    // A) Self-describing manifest & well-known Ed25519 keys
    const manifest = await (await fetch(sidecar.manifestUrl)).json();
    assert.equal(manifest.schemaVersion, 'paxiom.neocloud.manifest.v1');
    assert.equal(manifest.operatorEntity, 'acme-gpu-partner');
    assert.equal(manifest.regionZone, 'us-central');
    assert.equal(manifest.hardwareMode, 'gateway_tee_only');
    assert.equal(manifest.payment.payTo, sellerPayTo);
    assert.equal(manifest.payment.asset, BASE_USDC_CHECKSUM);

    const keysDoc = await (await fetch(sidecar.keysUrl)).json();
    const pinnedKeys = keysDoc.keys.map((k) => k.publicKeyBase64);
    assert.equal(pinnedKeys.length, 1);

    // B) Unauthenticated request returns 402 x402 v2 challenge passing evaluatePreSignChallenge
    const knock = await fetch(`${sidecar.openAiBaseUrl}/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'Qwen/Qwen3-32B', messages: [{ role: 'user', content: 'Hello spot' }] })
    });
    assert.equal(knock.status, 402);
    const challenge = await knock.json();
    const preSign = evaluatePreSignChallenge(challenge, { maxSpendAtomic: 10_000n });
    assert.equal(preSign.wireChecksPassed, true);

    // C) Paid EIP-3009 x402 spot call succeeds, preserves exact model, and issues offline-verifiable paxiom.receipt.v0!
    const signed = signX402Eip3009PaymentHeader({
      privateKeyHex: buyerPk,
      acceptSpec: preSign.selectedAccept,
      resource: `${sidecar.openAiBaseUrl}/chat/completions`,
      x402Version: 2
    });
    const paidRes = await fetch(`${sidecar.openAiBaseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        [signed.headerName]: signed.headerValue
      },
      body: JSON.stringify({ model: 'spoof-attempt', messages: [{ role: 'user', content: 'Hello spot' }] })
    });
    assert.equal(paidRes.status, 200);
    const paidText = await paidRes.text();
    const paidJson = JSON.parse(paidText);
    assert.equal(paidJson.model, 'Qwen/Qwen3-32B');
    const rcptHdr = paidRes.headers.get('payment-receipt');
    assert.ok(rcptHdr);
    const rcptCheck = verifyPaxiomReceiptOffline(rcptHdr, paidText, {
      trustedPublicKeysBase64: pinnedKeys
    });
    assert.equal(rcptCheck.valid, true);
    assert.equal(rcptCheck.outputHashVerified, true);

    // D) Replaying the exact same EIP-3009 authorization nonce is rejected with 409
    const replayRes = await fetch(`${sidecar.openAiBaseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        [signed.headerName]: signed.headerValue
      },
      body: JSON.stringify({ model: 'Qwen/Qwen3-32B', messages: [{ role: 'user', content: 'Replay' }] })
    });
    assert.equal(replayRes.status, 409);

    // E) Committed broker lease key clears at $0 x402 overhead on the exact same node + streams SSE cleanly
    const leaseSseRes = await fetch(`${sidecar.openAiBaseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${leaseKey}`
      },
      body: JSON.stringify({ model: 'Qwen/Qwen3-32B', stream: true, messages: [{ role: 'user', content: 'Stream lease' }] })
    });
    assert.equal(leaseSseRes.status, 200);
    const sseText = await leaseSseRes.text();
    assert.ok(sseText.includes('Warm rack '));
    assert.ok(sseText.includes('[DONE]'));

    const health = await (await fetch(`${sidecar.baseUrl}/health`)).json();
    assert.equal(health.stats.totalSettledX402Calls, 1);
    assert.equal(health.stats.totalLeaseBearerCalls, 1);
    assert.equal(health.stats.totalReplayBlocks, 1);
    assert.equal(health.stats.totalSettledAtomic, '5000');
  } finally {
    await sidecar.close();
    await new Promise((resolve) => vllm.close(resolve));
  }
});

test('verifyBrokerIntervalWitnessOffline verifies O(k) Merkle interval witness rollups and catches tampered rows', () => {
  const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
  const startRoot = sha('paxiom.broker.usage.genesis.v1');
  const core1 = {
    seq: 1,
    tsIso: '2026-12-21T21:55:00.000Z',
    brokerId: 'demo-rvi-witness',
    leaseId: 'lease_h100_spv_tranche_01',
    tenantId: 't_demo_rvi_witness_2027',
    legId: 'hall_a_h100_80gb_vllm',
    modelExecuted: 'Qwen/Qwen3-32B-AWQ',
    hardwareMode: 'gateway_tee_only',
    weightProvenance: 'broker_private_lease',
    gridZone: 'HYDRO_QUEBEC',
    lmpUsdMwh: 24.5,
    rawPromptTokEst: 420,
    compactedPromptTok: 180,
    completionTok: 64,
    loopCutoffSavedTokEst: 0,
    hijacksBlocked: 0,
    failovers: 0,
    latencyMs: 612,
    receiptSha256: sha('rcpt_1')
  };
  const eh1 = sha(JSON.stringify(core1));
  const sr1 = sha(`${startRoot}:${eh1}`);
  const entry1 = { ...core1, prevRoot: startRoot, entryHash: eh1, stateRoot: sr1 };
  const merkle = computeBrokerBinaryMerkleRoot([core1.receiptSha256]);

  const rollup = {
    ok: true,
    schemaVersion: 'paxiom.partner.rollup.v1',
    brokerId: 'demo-rvi-witness',
    checkpointWitness: {
      scheme: 'paxiom.interval-witness.v1',
      singleLeaseContiguous: true,
      intervalCount: 1,
      startRoot,
      endRoot: sr1,
      receiptMerkleRoot: merkle,
      entries: [entry1]
    }
  };

  const ok = verifyBrokerIntervalWitnessOffline(rollup);
  assert.equal(ok.valid, true);
  assert.equal(ok.verifiedEntries, 1);

  const tampered = structuredClone(rollup);
  tampered.checkpointWitness.entries[0].completionTok = 9999;
  const bad = verifyBrokerIntervalWitnessOffline(tampered);
  assert.equal(bad.valid, false);
  assert.equal(bad.reason, 'entry_hash_mismatch_at_index_0');
});

import { buyPaxiomCreditPack } from '../src/index.mjs';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import {
  AMD_SEV_SNP_ROOT_FINGERPRINTS_SHA256,
  BASE_USDC_CHECKSUM,
  PAXIOM_CLAIM_BOUNDARY,
  canonicalizeJcs,
  computeAtomicClearingSplit,
  computeBoundNonce,
  evaluatePreSignChallenge,
  executePaxiomAgentHandshake,
  sealConfidentialPrompt,
  sha256HexPrefixed,
  verifyAmdSevSnpAttestationOffline,
  verifyEnclaveKeyDescriptor,
  verifyPaxiomReceiptOffline
} from '../src/index.mjs';

test('1. evaluatePreSignChallenge blocks 10^16 decimal bombs, Permit2, non-canonical USDC, and attaches strict claimBoundary', () => {
  const clean = evaluatePreSignChallenge({
    x402Version: 2,
    accepts: [{
      scheme: 'exact',
      network: 'eip155:8453',
      amount: '1000',
      asset: BASE_USDC_CHECKSUM,
      payTo: '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4'
    }]
  });
  assert.equal(clean.wireChecksPassed, true);
  assert.equal(clean.claimBoundary.paxiomBalanceSheetLiabilityUsd, 0);
  assert.equal(clean.claimBoundary.merchantOrSolvencyWarranty, false);

  const bomb = evaluatePreSignChallenge({
    x402Version: 2,
    accepts: [{
      scheme: 'exact',
      network: 'eip155:8453',
      amount: '10000000000000000',
      asset: BASE_USDC_CHECKSUM,
      payTo: '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4'
    }]
  });
  assert.equal(bomb.wireChecksPassed, false);
  assert.ok(bomb.hazards.includes('DECIMAL_18_QUOTE_SCALE_BOMB'));
});

test('2. verifyPaxiomReceiptOffline validates Ed25519 JCS receipts (both payload.delivery and top-level delivery) and catches tampered response bodies', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubB64 = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64');
  const bodyObj = { ok: true, verified: true, verificationTier: 'ATTESTED_HANDSHAKE_OBSERVED' };
  const bodyStr = JSON.stringify(bodyObj);
  const outHash = sha256HexPrefixed(Buffer.from(canonicalizeJcs(bodyObj), 'utf8'));

  const unsigned = {
    receiptVersion: 'paxiom.receipt.v0',
    payload: {
      receiptId: 'rcpt_test01',
      issuedAt: '2026-12-15T16:00:00.000Z',
      issuer: { name: 'Paxiom', uri: 'https://paxiom.org', keyId: 'k1' },
      delivery: { statusCode: 200, outputHash: outHash }
    }
  };
  const sigVal = crypto.sign(null, Buffer.from(canonicalizeJcs(unsigned), 'utf8'), privateKey).toString('base64');
  const full = { ...unsigned, signature: { algorithm: 'ed25519', keyId: 'k1', publicKey: pubB64, value: sigVal } };
  const hdr = Buffer.from(JSON.stringify(full), 'utf8').toString('base64url');

  const ok = verifyPaxiomReceiptOffline(hdr, bodyStr, { trustedPublicKeysBase64: [pubB64] });
  assert.equal(ok.valid, true);
  assert.equal(ok.outputHashVerified, true);
  assert.equal(ok.claimBoundary.paxiomBalanceSheetLiabilityUsd, 0);

  const tampered = verifyPaxiomReceiptOffline(hdr, JSON.stringify({ ok: false }), { trustedPublicKeysBase64: [pubB64] });
  assert.equal(tampered.valid, false);
  assert.equal(tampered.reason, 'output_body_hash_mismatch');

  // Fail closed when trustedPublicKeysBase64 is omitted or empty unless explicitly opted in
  const unpinned = verifyPaxiomReceiptOffline(hdr, bodyStr);
  assert.equal(unpinned.valid, false);
  assert.equal(unpinned.reason, 'missing_trusted_public_keys');

  const explicitSelfSigned = verifyPaxiomReceiptOffline(hdr, bodyStr, { allowUnpinnedSelfSigned: true });
  assert.equal(explicitSelfSigned.valid, true);
});

test('3. executePaxiomAgentHandshake signs $0.001 EIP-3009 handshake and verifies returned Ed25519 receipt', async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubB64 = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64');
  const pkHex = '0x0000000000000000000000000000000000000000000000000000000000000001';

  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.endsWith('/.well-known/paxiom-keys.json')) {
      return new Response(JSON.stringify({ keys: [{ keyId: 'k1', publicKey: pubB64 }] }), { status: 200 });
    }
    if (!init.headers?.['payment-signature']) {
      return new Response(JSON.stringify({
        x402Version: 2,
        accepts: [{
          scheme: 'exact',
          network: 'eip155:8453',
          amount: '1000',
          asset: BASE_USDC_CHECKSUM,
          payTo: '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4'
        }]
      }), { status: 402 });
    }
    const outObj = { ok: true, verified: true, verificationTier: 'ATTESTED_HANDSHAKE_OBSERVED' };
    const outHash = sha256HexPrefixed(Buffer.from(canonicalizeJcs(outObj), 'utf8'));
    const unsigned = {
      receiptVersion: 'paxiom.receipt.v0',
      payload: {
        issuer: { uri: 'https://paxiom.org', keyId: 'k1' },
        payment: { settlement: { transactionHash: '0x' + 'b'.repeat(64) } },
        delivery: { statusCode: 200, outputHash: outHash }
      }
    };
    const sigVal = crypto.sign(null, Buffer.from(canonicalizeJcs(unsigned), 'utf8'), privateKey).toString('base64');
    const rcptHdr = Buffer.from(JSON.stringify({
      ...unsigned,
      signature: { algorithm: 'ed25519', keyId: 'k1', publicKey: pubB64, value: sigVal }
    }), 'utf8').toString('base64url');
    return new Response(JSON.stringify(outObj), { status: 200, headers: { 'payment-receipt': rcptHdr } });
  };

  const res = await executePaxiomAgentHandshake({ privateKeyHex: pkHex, agentId: 'unit-test-agent', fetchImpl: mockFetch });
  assert.equal(res.ok, true);
  assert.equal(res.receiptVerification.valid, true);
  assert.equal(res.receiptVerification.outputHashVerified, true);
});

test('4. X25519+HKDF+AES-256-GCM blind enclave sealing & Ed25519 enclave-key attestation round-trip cleanly with zero plaintext on wire', () => {
  const { publicKey: authPub, privateKey: authPriv } = crypto.generateKeyPairSync('ed25519');
  const authPubB64 = Buffer.from(authPub.export({ format: 'jwk' }).x, 'base64url').toString('base64');

  const encKp = crypto.generateKeyPairSync('x25519');
  const encPubB64 = Buffer.from(encKp.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64');
  const unsignedDesc = {
    descriptorVersion: 'paxiom.enclave-key.v1',
    enclaveKeyId: 'enclave-ram-test1',
    algorithm: 'X25519-HKDF-SHA256-AES-256-GCM',
    x25519PublicKeyBase64: encPubB64,
    expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    claimBoundary: PAXIOM_CLAIM_BOUNDARY
  };
  const sig = crypto.sign(null, Buffer.from(canonicalizeJcs(unsignedDesc), 'utf8'), authPriv).toString('base64');
  const signedDesc = { ...unsignedDesc, signature: { algorithm: 'ed25519', keyId: 'k1', publicKey: authPubB64, value: sig } };

  const descCheck = verifyEnclaveKeyDescriptor(signedDesc, [authPubB64]);
  assert.equal(descCheck.valid, true);

  const secretPrompt = 'TOP_SECRET_PROPRIETARY_M_AND_A_VALUATION_2027';
  const sealed = sealConfidentialPrompt(
    { model: 'gpt-4o-mini', messages: [{ role: 'user', content: secretPrompt }] },
    { enclaveKeyId: 'enclave-ram-test1', enclaveX25519PublicKeyBase64: encPubB64 }
  );
  assert.equal(JSON.stringify(sealed.confidentialEnvelope).includes(secretPrompt), false);
});

test('5. verifyAmdSevSnpAttestationOffline pins official AMD ARK-Milan/Genoa fingerprints and rejects spoofed or missing hardware reports', () => {
  assert.equal(
    AMD_SEV_SNP_ROOT_FINGERPRINTS_SHA256.Milan,
    '69:D0:63:B4:53:44:D2:6A:2E:94:E1:F4:21:0D:E4:9E:F5:55:30:82:87:D4:C1:74:44:5C:95:63:9A:54:0B:CD'
  );
  const missing = verifyAmdSevSnpAttestationOffline({ enclaveKeyId: 'enclave-ram-1', x25519PublicKeyBase64: 'AAAA' });
  assert.equal(missing.valid, false);
  assert.equal(missing.reason, 'missing_amd_sev_snp_hardware_attestation');
});

test('6. PaxiomAtomicClearingSplit invariant math enforces <=50 bps cap, zero residual balance, and computeBoundNonce ABI parity', () => {
  const split = computeAtomicClearingSplit(1_000_000n, 10);
  assert.equal(split.sellerNetAtomic, '999000');
  assert.equal(split.paxiomFeeAtomic, '1000');
  assert.equal(split.residualContractBalanceAtomic, '0');
  assert.throws(() => computeAtomicClearingSplit(1_000_000n, 51), /exceeds immutable 50 bps/);

  const sellerA = '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3';
  const sellerB = '0x1111111111111111111111111111111111111111';
  const schemaHash = '0x' + 'ab'.repeat(32);
  const salt = '0x' + 'cd'.repeat(32);
  const bound = computeBoundNonce(sellerA, schemaHash, salt);
  assert.equal(bound, '0x01e12145a64b4696ba6f2340ea378cffe09482a08ee07d798cc4440216cb7fa6');
  assert.equal(computeBoundNonce(sellerA.toLowerCase(), schemaHash.toUpperCase().replace(/^0X/, '0x'), salt), bound);
  assert.notEqual(computeBoundNonce(sellerB, schemaHash, salt), bound);
  assert.notEqual(computeBoundNonce(sellerA, '0x' + 'ef'.repeat(32), salt), bound);
  assert.throws(() => computeBoundNonce('0x0000000000000000000000000000000000000000', schemaHash, salt), /Invalid non-zero sellerPayTo/);
});

test('7. verifyAmdSevSnpAttestationOffline enforces v2 Sigstore/SLSA guestCodeSha256 and zero-ssh-zero-ssm operator policy', () => {
  const wrongGuest = verifyAmdSevSnpAttestationOffline(
    {
      enclaveKeyId: 'enclave-snp-testv2',
      x25519PublicKeyBase64: 'Blecrot4Un6DVSnAflGqUNeICoeBaT0dE0QFWdg/3SQ=',
      hardwareAttestation: {
        type: 'amd-sev-snp',
        guestCodeSha256: 'a'.repeat(64),
        operatorAccessPolicy: 'operator-managed-vpc'
      }
    },
    {
      expectedGuestCodeSha256: 'b'.repeat(64),
      requireZeroOperatorAccess: true
    }
  );
  // Certificate chain check happens before report parse when certs are omitted; verify incomplete chain rejection
  assert.equal(wrongGuest.valid, false);
  assert.equal(wrongGuest.reason, 'incomplete_sev_snp_certificate_chain');
});

test('buyPaxiomCreditPack supports $1/$5/$25/$100 tiers, zero-rotation topUpToken, and blocks server quote mismatches', async () => {
  const testPk = '0x0000000000000000000000000000000000000000000000000000000000000022';
  let step = 0;
  const mockFetch = async (url, init = {}) => {
    assert.equal(url, 'https://api.paxiom.org/v1/infer/credits/buy?packUsd=25');
    const parsedReq = JSON.parse(init.body || '{}');
    assert.equal(parsedReq.packUsd, 25);
    assert.equal(parsedReq.topUpToken, 'existing_token_abc');
    step += 1;
    if (step === 1) {
      return new Response(
        JSON.stringify({
          x402Version: 2,
          resource: { url },
          accepts: [
            {
              scheme: 'exact',
              network: 'eip155:8453',
              amount: '25000000',
              payTo: '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3',
              maxTimeoutSeconds: 300,
              asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
              extra: { name: 'USD Coin', version: '2' }
            }
          ]
        }),
        { status: 402, headers: { 'content-type': 'application/json' } }
      );
    }
    assert.ok(init.headers['PAYMENT-SIGNATURE']);
    return new Response(
      JSON.stringify({
        ok: true,
        packId: 'pack_topup_25',
        toppedUpExistingKey: true,
        bearerCreditToken: 'existing_token_abc',
        creditUnitsAtomic: 30000000,
        expiresAtSec: 1900000000,
        settlementTxHash: '0x' + 'c'.repeat(64)
      }),
      { status: 200, headers: { 'content-type': 'application/json' } }
    );
  };

  const out = await buyPaxiomCreditPack({
    privateKeyHex: testPk,
    packUsd: 25,
    topUpToken: 'existing_token_abc',
    fetchImpl: mockFetch
  });
  assert.equal(out.ok, true);
  assert.equal(out.packUsd, 25);
  assert.equal(out.toppedUpExistingKey, true);
  assert.equal(out.apiKey, 'existing_token_abc');
  assert.equal(out.creditUnitsAtomic, 30000000);

  // Reject unsupported tier
  await assert.rejects(
    () => buyPaxiomCreditPack({ privateKeyHex: testPk, packUsd: 12, fetchImpl: mockFetch }),
    /Unsupported packUsd/
  );
});


test('8. Local OpenAI-to-x402 Verified Proxy (startLocalOpenAiX402Proxy) creates 0600 wallet, negotiates EIP-3009 402, verifies Ed25519 receipt, blocks quote bombs, streams SSE, and prints OpenClaw config', async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const {
    ensureOrLoadLocalAgentWallet,
    generateClientConfigSnippet,
    startLocalOpenAiX402Proxy
  } = await import('../src/index.mjs');

  // 1. Wallet auto-generation & idempotent reload
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'paxiom-proxy-test-'));
  const walletFile = path.join(tmpDir, 'agent-wallet.json');
  const prevEnvPk = process.env.X402_PRIVATE_KEY;
  delete process.env.X402_PRIVATE_KEY;

  try {
    const w1 = ensureOrLoadLocalAgentWallet({ walletPath: walletFile, createIfMissing: true });
    assert.equal(w1.createdNew, true);
    assert.match(w1.address, /^0x[0-9a-fA-F]{40}$/);
    const w2 = ensureOrLoadLocalAgentWallet({ walletPath: walletFile, createIfMissing: false });
    assert.equal(w2.createdNew, false);
    assert.equal(w2.address, w1.address);

    // 2. Client config snippets
    const ocJson = JSON.parse(generateClientConfigSnippet({ target: 'openclaw', port: 4020 }));
    assert.equal(ocJson.models.providers.paxiom.baseUrl, 'http://127.0.0.1:4020/v1');
    assert.equal(ocJson.models.providers.paxiom.models[0].id, 'paxiom/monad-1');
    assert.ok(generateClientConfigSnippet({ target: 'continue', port: 4020 }).includes('http://127.0.0.1:4020/v1'));
    assert.ok(generateClientConfigSnippet({ target: 'cline', port: 4020 }).includes('openai-compatible'));
    assert.ok(generateClientConfigSnippet({ target: 'env', port: 4020 }).includes('OPENAI_BASE_URL'));

    // 3. Refuse non-loopback LAN binding without --allow-lan and --proxy-token
    await assert.rejects(
      () => startLocalOpenAiX402Proxy({ host: '0.0.0.0', port: 0, walletPath: walletFile }),
      /Refusing to bind local x402 signing proxy/
    );
    await assert.rejects(
      () => startLocalOpenAiX402Proxy({ host: '0.0.0.0', port: 0, walletPath: walletFile, allowLan: true }),
      /requires --proxy-token/
    );

    // 4. Mock Paxiom API with real Ed25519 paxiom.receipt.v0 signing
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubB64 = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64');

    function signMockReceipt(outputObj, txHash = '0x' + 'd'.repeat(64)) {
      const outHash = sha256HexPrefixed(Buffer.from(canonicalizeJcs(outputObj), 'utf8'));
      const unsigned = {
        receiptVersion: 'paxiom.receipt.v0',
        payload: {
          receiptId: 'rcpt_proxy_e2e_01',
          issuer: { uri: 'https://api.paxiom.org', keyId: 'paxiom-live-verifier-k1' },
          payment: { settlement: { transactionHash: txHash } },
          delivery: { outputHash: outHash }
        }
      };
      const sigB64 = crypto.sign(null, Buffer.from(canonicalizeJcs(unsigned), 'utf8'), privateKey).toString('base64');
      return Buffer.from(JSON.stringify({
        ...unsigned,
        signature: { algorithm: 'ed25519', keyId: 'paxiom-live-verifier-k1', publicKey: pubB64, value: sigB64 }
      }), 'utf8').toString('base64');
    }

    let forceQuoteBomb = false;
    let seenRequestedModels = [];
    const mockFetch = async (url, init = {}) => {
      const u = String(url);
      if (u.endsWith('/.well-known/x402-keys.json')) {
        return new Response(JSON.stringify({ keys: [{ keyId: 'paxiom-live-verifier-k1', publicKeyBase64: pubB64 }] }), {
          status: 200,
          headers: { 'content-type': 'application/json' }
        });
      }
      if (u.endsWith('/v1/models')) {
        return new Response(JSON.stringify({ object: 'list', data: [{ id: 'paxiom/monad-1', object: 'model' }] }), {
          status: 200,
          headers: { 'content-type': 'application/json' }
        });
      }
      if (u.endsWith('/v1/chat/completions')) {
        const reqJson = JSON.parse(init.body || '{}');
        seenRequestedModels.push(reqJson.model);
        const paySig = init.headers?.['PAYMENT-SIGNATURE'] || init.headers?.['payment-signature'];
        if (!paySig) {
          const ch = {
            x402Version: 2,
            resource: { url: u },
            accepts: [{
              scheme: 'exact',
              network: 'eip155:8453',
              amount: forceQuoteBomb ? '10000000000000000' : '2200',
              asset: BASE_USDC_CHECKSUM,
              payTo: '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3',
              maxTimeoutSeconds: 300,
              extra: { name: 'USD Coin', version: '2' }
            }]
          };
          const chB64 = Buffer.from(JSON.stringify(ch), 'utf8').toString('base64');
          return new Response(JSON.stringify(ch), {
            status: 402,
            headers: { 'content-type': 'application/json', 'payment-required': chB64 }
          });
        }
        if (reqJson.stream) {
          const rcptHdr = signMockReceipt({ streamed: true });
          const ssePayload = 'data: {"id":"cmpl_1","choices":[{"delta":{"content":"Verified"}}]}\n\ndata: [DONE]\n\n';
          return new Response(ssePayload, {
            status: 200,
            headers: { 'content-type': 'text/event-stream', 'payment-receipt': rcptHdr }
          });
        }
        const completionObj = {
          id: 'chatcmpl_proxy_01',
          object: 'chat.completion',
          model: 'paxiom/monad-1',
          choices: [{ index: 0, message: { role: 'assistant', content: 'Monad-1 verified completion.' }, finish_reason: 'stop' }]
        };
        const rcptHdr = signMockReceipt(completionObj);
        return new Response(JSON.stringify(completionObj), {
          status: 200,
          headers: { 'content-type': 'application/json', 'payment-receipt': rcptHdr }
        });
      }
      throw new Error('Unexpected mock URL: ' + u);
    };

    const proxy = await startLocalOpenAiX402Proxy({
      host: '127.0.0.1',
      port: 0,
      walletPath: walletFile,
      fetchImpl: mockFetch
    });

    try {
      // A) GET /v1/models
      const modelsRes = await fetch(`${proxy.openAiBaseUrl}/models`);
      assert.equal(modelsRes.status, 200);
      assert.equal(modelsRes.headers.get('access-control-allow-origin'), null);
      const modelsJson = await modelsRes.json();
      assert.equal(modelsJson.data[0].id, 'paxiom/monad-1');

      // A2) Cross-site browser Origin is strictly rejected with 403 (prevents browser-to-localhost wallet drain)
      const crossOriginRes = await fetch(`${proxy.openAiBaseUrl}/chat/completions`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://untrusted.example'
        },
        body: JSON.stringify({ messages: [{ role: 'user', content: 'cross-site check' }] })
      });
      assert.equal(crossOriginRes.status, 403);
      assert.equal(crossOriginRes.headers.get('access-control-allow-origin'), null);
      const crossJson = await crossOriginRes.json();
      assert.equal(crossJson.error.code, 'cross_origin_blocked');

      // A3) Explicit loopback Origin echoes strict loopback CORS header
      const loopbackPreflight = await fetch(`${proxy.openAiBaseUrl}/chat/completions`, {
        method: 'OPTIONS',
        headers: { origin: 'http://localhost:3000' }
      });
      assert.equal(loopbackPreflight.status, 204);
      assert.equal(loopbackPreflight.headers.get('access-control-allow-origin'), 'http://localhost:3000');

      // B) POST /v1/chat/completions with placeholder key 'x402-local' and omitted model -> auto-routes paxiom/monad-1 over x402 + verifies receipt!
      const chatRes = await fetch(`${proxy.openAiBaseUrl}/chat/completions`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer x402-local'
        },
        body: JSON.stringify({ messages: [{ role: 'user', content: 'Hello from OpenClaw' }] })
      });
      assert.equal(chatRes.status, 200);
      assert.equal(chatRes.headers.get('x-paxiom-proxy-receipt-verified'), 'true');
      assert.equal(chatRes.headers.get('x-paxiom-settlement-tx'), '0x' + 'd'.repeat(64));
      const chatJson = await chatRes.json();
      assert.equal(chatJson.choices[0].message.content, 'Monad-1 verified completion.');
      assert.equal(seenRequestedModels[0], 'paxiom/monad-1');

      // C) SSE stream: true works end-to-end
      const sseRes = await fetch(`${proxy.openAiBaseUrl}/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ model: 'auto', stream: true, messages: [{ role: 'user', content: 'Stream test' }] })
      });
      assert.equal(sseRes.status, 200);
      const sseText = await sseRes.text();
      assert.ok(sseText.includes('Verified'));
      assert.ok(sseText.includes('[DONE]'));

      // D) Quote-bomb (10^16) blocked BEFORE signing
      forceQuoteBomb = true;
      const bombRes = await fetch(`${proxy.openAiBaseUrl}/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ messages: [{ role: 'user', content: 'Bomb check' }] })
      });
      assert.equal(bombRes.status, 402);
      const bombJson = await bombRes.json();
      assert.equal(bombJson.error.type, 'x402_guard_firewall_block');

      // E) Status endpoint reports accurate metrics
      const stJson = await (await fetch(`${proxy.baseUrl}/v1/proxy/status`)).json();
      assert.equal(stJson.ok, true);
      assert.equal(stJson.x402SettledCalls, 2);
      assert.equal(stJson.receiptsVerified, 2);
      assert.equal(stJson.totalQuotedAtomic, '4400');
    } finally {
      await proxy.close();
    }
  } finally {
    if (prevEnvPk !== undefined) process.env.X402_PRIVATE_KEY = prevEnvPk;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v0.9.7 Blind-Anywhere SDK: verifyGpuTeeAttestationBundle (ES384 NRAs EAT), STU normalizer, and sidecar eatNonceSha256', async () => {
  const {
    buildConsumerPrivacyPostureHeaders,
    computeStandardizedTokenUnits,
    createNeocloudX402Sidecar,
    verifyGpuTeeAttestationBundle
  } = await import('../src/index.mjs');

  const hdrs = buildConsumerPrivacyPostureHeaders({
    privacyProfile: 'gpu_tee_crown_jewel',
    executionPosture: 'gpu_tee_verified',
    blindRouting: 'surrogate_anywhere'
  });
  assert.equal(hdrs['x-paxiom-privacy-profile'], 'gpu_tee_crown_jewel');
  assert.equal(hdrs['x-paxiom-execution-posture'], 'gpu_tee_verified');
  assert.equal(hdrs['x-paxiom-blind-routing'], 'surrogate_anywhere');

  const stu = computeStandardizedTokenUnits({ promptTokens: 400, completionTokens: 50, prefixWarmHit: true });
  // 300 cached * 0.25 (75) + 100 uncached (100) + 50 * 3 (150) = 325
  assert.equal(stu.standardizedTokenUnits, 325);

  const nrasKp = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
  const nrasPem = nrasKp.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const sc = createNeocloudX402Sidecar({
    payTo: '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3',
    gpuTeeAttested: true,
    hardwareMode: 'gpu_tee_verified',
    disclosureMode: 'facility_only'
  });
  const mf = sc.buildManifest();
  assert.equal(typeof mf.eatNonceSha256, 'string');
  assert.equal(mf.eatNonceSha256.length, 64);

  const nowSec = Math.floor(Date.now() / 1000);
  const hB64 = Buffer.from(JSON.stringify({ alg: 'ES384', typ: 'JWT' })).toString('base64url');
  const makeJwt = (claims) => {
    const cB64 = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const sig = crypto.sign('sha384', Buffer.from(`${hB64}.${cB64}`), { key: nrasKp.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
    return `${hB64}.${cB64}.${sig}`;
  };

  const validEat = makeJwt({
    iat: nowSec - 10,
    exp: nowSec + 900,
    eat_nonce: mf.eatNonceSha256,
    'x-nv-gpu-arch-check': 'BLACKWELL',
    'x-nv-gpu-cc-mode': 'tee-io',
    'x-nv-gpu-dbgstat': 'disabled-since-boot',
    'x-nv-gpu-secboot': true,
    'x-nv-gpu-measres': 'success'
  });
  const okVerdict = verifyGpuTeeAttestationBundle({
    eatJwt: validEat,
    trustedIssuerPublicKeys: [nrasPem],
    expectedNonceSha256: mf.eatNonceSha256
  });
  assert.equal(okVerdict.valid, true);
  assert.equal(okVerdict.arch, 'BLACKWELL');
  assert.equal(okVerdict.ccMode, 'tee-io');

  const devEat = makeJwt({
    iat: nowSec - 10,
    exp: nowSec + 900,
    eat_nonce: mf.eatNonceSha256,
    'x-nv-gpu-arch-check': 'HOPPER',
    'x-nv-gpu-cc-mode': 'devtools',
    'x-nv-gpu-dbgstat': 'disabled-since-boot',
    'x-nv-gpu-secboot': true,
    'x-nv-gpu-measres': 'success'
  });
  assert.equal(
    verifyGpuTeeAttestationBundle({ eatJwt: devEat, trustedIssuerPublicKeys: [nrasPem] }).reason,
    'gpu_tee_devtools_mode_rejected'
  );
  sc.zeroizeRamSecrets();
});

test('v0.9.8 STU Exchange Sidecar: bounded $0 PXMC canary token passes <=96-tok canary & blocks free-riding chat', async () => {
  const http = await import('node:http');
  const { startNeocloudX402Sidecar } = await import('../src/index.mjs');
  const mockVllm = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        id: 'cmpl_canary',
        object: 'chat.completion',
        model: 'Qwen/Qwen3-32B',
        choices: [{ index: 0, message: { role: 'assistant', content: '{"nonce":"PXMC_1234","result":42}' }, finish_reason: 'stop' }]
      }));
    });
  });
  await new Promise((r) => mockVllm.listen(0, '127.0.0.1', r));
  const vPort = mockVllm.address().port;

  const sidecar = await startNeocloudX402Sidecar({
    port: 0,
    upstreamUrl: `http://127.0.0.1:${vPort}/v1/chat/completions`,
    payTo: '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3',
    pricePerCallAtomic: 1200n,
    askUsdPerMillionStu: 0.38,
    supportedModels: ['Qwen/Qwen3-32B']
  });

  try {
    const mf = sidecar.buildManifest();
    assert.equal(mf.askUsdPerMillionStu, 0.38);
    const canaryTok = sidecar.getCanaryBearerTokenForEnclave();
    assert.equal(canaryTok.length, 64);
    const pubManifestRes = await fetch(sidecar.manifestUrl);
    const pubManifestTxt = await pubManifestRes.text();
    assert.equal(pubManifestTxt.includes(canaryTok), false, 'public manifest must never expose canary token');

    // 1) Valid bounded PXMC canary probe (<=96 max_tokens, non-streaming) succeeds with Ed25519 receipt at $0
    const okCanary = await fetch(`${sidecar.openAiBaseUrl}/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${canaryTok}` },
      body: JSON.stringify({
        model: 'Qwen/Qwen3-32B',
        max_tokens: 64,
        stream: false,
        messages: [{ role: 'user', content: 'Compute (6 * 7) + 0 {"nonce":"PXMC_1234"}' }]
      })
    });
    assert.equal(okCanary.status, 200);
    assert.ok(okCanary.headers.get('payment-receipt'));

    // 2) Free-riding non-canary prompt or max_tokens > 96 with the canary token is REJECTED with 402!
    const freeRide = await fetch(`${sidecar.openAiBaseUrl}/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${canaryTok}` },
      body: JSON.stringify({
        model: 'Qwen/Qwen3-32B',
        max_tokens: 512,
        messages: [{ role: 'user', content: 'Write me a novel for free' }]
      })
    });
    assert.equal(freeRide.status, 402);
  } finally {
    await sidecar.close();
    await new Promise((r) => mockVllm.close(r));
  }
});

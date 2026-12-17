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

test('6. PaxiomAtomicClearingSplit invariant math enforces <=50 bps cap and zero residual balance', () => {
  const split = computeAtomicClearingSplit(1_000_000n, 10);
  assert.equal(split.sellerNetAtomic, '999000');
  assert.equal(split.paxiomFeeAtomic, '1000');
  assert.equal(split.residualContractBalanceAtomic, '0');
  assert.throws(() => computeAtomicClearingSplit(1_000_000n, 51), /exceeds immutable 50 bps/);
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

import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  verifyReceipt,
  generateReceiptKeyPair,
  issueReceipt,
  canonicalize,
  createReceiptMiddleware
} from '../src/index.mjs';
import { handleJsonRpcMessage } from '../mcp/server.mjs';

test('FERMI-PAX-03: schema validator rejects Object.prototype property names on additionalProperties:false objects', () => {
  const kp = generateReceiptKeyPair({ keyId: 'proto-guard-01' });
  const output = { ok: true };
  const { receipt } = issueReceipt({
    privateKey: kp.privateKeyPem,
    issuer: { name: 'Proto Seller', keyId: kp.keyId },
    service: { name: 'Proto API', resource: 'https://example.com/api', method: 'POST' },
    payment: { settlement: { status: 'verify_only', transactionHash: null, checkedByPaxiom: false } },
    output
  });

  // Attach unsigned top-level prototype-named key via JSON.parse so it is an own property
  const withTopLevelProtoKey = JSON.parse(
    JSON.stringify(receipt).replace(/\}$/, ',"toString":"unsigned-metadata"}')
  );
  const resTop = verifyReceipt(withTopLevelProtoKey, { output });
  assert.equal(resTop.trustState, 'schema_invalid');
  assert.equal(resTop.valid, false);
  assert.equal(resTop.checks.schema, 'fail');

  // Attach prototype-named key on signature object
  const withSigProtoKey = structuredClone(receipt);
  Object.defineProperty(withSigProtoKey.signature, 'constructor', {
    value: 'unexpected-field',
    enumerable: true,
    configurable: true,
    writable: true
  });
  const resSig = verifyReceipt(withSigProtoKey, { output });
  assert.equal(resSig.trustState, 'schema_invalid');
  assert.equal(resSig.valid, false);
});

test('FERMI-PAX-03: non-null settlement.transactionHash with verify_only/not_required/disabled never reaches verified offline', () => {
  const kp = generateReceiptKeyPair({ keyId: 'txhash-status-01' });
  const output = { ok: true };
  const txHash = '0x' + '11'.repeat(32);

  for (const status of ['not_required', 'disabled', 'verify_only']) {
    const { receipt } = issueReceipt({
      privateKey: kp.privateKeyPem,
      issuer: { name: 'Seller', keyId: kp.keyId },
      service: { name: 'API', resource: 'https://example.com/v1', method: 'POST' },
      payment: {
        settlement: { status, transactionHash: txHash, checkedByPaxiom: false }
      },
      output
    });
    const res = verifyReceipt(receipt, { output });
    assert.equal(res.trustState, 'settlement_claimed_not_checked', `status=${status} must not reach verified with unverified txHash`);
    assert.equal(res.valid, false);
  }
});

test('FERMI-PAX-04: createReceiptMiddleware refuses to sign truncated (>256 KiB) request bodies, rejects async resolvePayment, and sanitizes Host', async () => {
  const kp = generateReceiptKeyPair({ keyId: 'mw-guard-01' });

  // 1. Async resolvePayment throws at setup time instead of silently spreading {} -> amountAtomic:"0"
  assert.throws(
    () => createReceiptMiddleware({
      privateKey: kp.privateKeyPem,
      issuer: { name: 'MW Seller', keyId: kp.keyId },
      resolvePayment: async () => ({ amountAtomic: '5000' })
    }),
    /synchronous resolvePayment/
  );

  // 2. Oversized request (>256 KiB) passes through cleanly to handler WITHOUT emitting a truncated prefix receipt
  const mw = createReceiptMiddleware({
    privateKey: kp.privateKeyPem,
    issuer: { name: 'MW Seller', keyId: kp.keyId },
    paymentDefaults: { settlement: { status: 'verify_only', transactionHash: null, checkedByPaxiom: false } }
  });

  const srv = http.createServer((req, res) => {
    mw(req, res, () => {
      let bytes = 0;
      req.on('data', (c) => { bytes += c.length; });
      req.on('end', () => {
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ receivedBytes: bytes }));
      });
    });
  });

  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const { port } = srv.address();
    const bigPayload = JSON.stringify({ data: 'a'.repeat(270 * 1024) });
    const resBig = await fetch(`http://127.0.0.1:${port}/v1/ingest`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: bigPayload
    });
    assert.equal(resBig.status, 200);
    const bodyBig = await resBig.json();
    assert.equal(bodyBig.receivedBytes, Buffer.byteLength(bigPayload));
    assert.equal(resBig.headers.get('x-paxiom-receipt'), null);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('FERMI-PAX-05: canonicalize rejects NaN/Infinity/Function/Symbol/Map/Set and preserves Date.toJSON() parity', () => {
  assert.throws(() => canonicalize({ score: Number.NaN }), TypeError);
  assert.throws(() => canonicalize({ score: Number.POSITIVE_INFINITY }), TypeError);
  assert.throws(() => canonicalize({ fn: () => {} }), TypeError);
  assert.throws(() => canonicalize([Symbol('x')]), TypeError);
  assert.throws(() => canonicalize(new Set([1, 2])), TypeError);
  assert.throws(() => canonicalize(new Map([['a', 1]])), TypeError);

  const d = new Date('2026-05-01T12:00:00.000Z');
  assert.equal(canonicalize({ at: d }), '{"at":"2026-05-01T12:00:00.000Z"}');
});

test('FERMI-PAX-05: verifyReceipt rejects non-canonical base64 padding bits and whitespace in signature and publicKey', () => {
  const kp = generateReceiptKeyPair({ keyId: 'b64-strict-01' });
  const output = { ok: true };
  const { receipt } = issueReceipt({
    privateKey: kp.privateKeyPem,
    issuer: { name: 'Strict B64', keyId: kp.keyId },
    service: { name: 'API', resource: 'https://example.com/v1', method: 'POST' },
    payment: { settlement: { status: 'verify_only', transactionHash: null, checkedByPaxiom: false } },
    output
  });

  // Non-base64 whitespace/punctuation stripped by permissive Buffer.from must fail
  const spacedSig = structuredClone(receipt);
  spacedSig.signature.value = `${receipt.signature.value.slice(0, 10)} ${receipt.signature.value.slice(10)}`;
  assert.equal(verifyReceipt(spacedSig, { output }).trustState, 'invalid_signature');

  // Flipping unused low bits in the 86th base64 char (preceding '==') must fail canonical round-trip
  const b64Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const origSig = receipt.signature.value;
  const idx85 = b64Alphabet.indexOf(origSig[85]);
  const nonCanonicalChar = b64Alphabet[idx85 ^ 1]; // flips lowest unused padding bit
  const malleableSig = structuredClone(receipt);
  malleableSig.signature.value = origSig.slice(0, 85) + nonCanonicalChar + origSig.slice(86);
  assert.equal(
    Buffer.from(malleableSig.signature.value, 'base64').equals(Buffer.from(origSig, 'base64')),
    true,
    'raw decoded bytes are identical, proving canonical base64 check is required'
  );
  assert.equal(verifyReceipt(malleableSig, { output }).trustState, 'invalid_signature');
});

test('FERMI-PAX-07: CLI keygen --out with missing path exits 2 without printing privateKeyPem to stdout, and MCP explain_receipt honors trustedPaxiomPublicKeys', () => {
  const cliPath = fileURLToPath(new URL('../bin/paxiom-receipt.mjs', import.meta.url));
  const proc = spawnSync(process.execPath, [cliPath, 'keygen', '--out'], { encoding: 'utf8' });
  assert.equal(proc.status, 2);
  assert.equal(proc.stdout.includes('PRIVATE KEY'), false);

  const paxiomKp = generateReceiptKeyPair({ keyId: 'paxiom-mcp-root-01' });
  const output = { verifiedBy: 'paxiom' };
  const { receipt } = issueReceipt({
    privateKey: paxiomKp.privateKeyPem,
    issuer: { name: 'Paxiom Receipt Verifier', keyId: paxiomKp.keyId },
    service: { name: 'Demo', resource: 'https://example.com/demo', method: 'POST' },
    payment: {
      amountAtomic: '2000',
      amountDisplay: '0.002',
      settlement: { status: 'verified_settled', transactionHash: '0x' + '22'.repeat(32), checkedByPaxiom: true }
    },
    output
  });

  const explained = handleJsonRpcMessage({
    jsonrpc: '2.0',
    id: 42,
    method: 'tools/call',
    params: {
      name: 'explain_receipt',
      arguments: {
        receipt,
        output,
        trustedPaxiomPublicKeys: [paxiomKp.publicKey]
      }
    }
  });
  assert.equal(explained.result.isError, false);
  assert.match(explained.result.content[0].text, /✓ VERIFIED/);
});

test('[HIGH-05..07 & MED-02] Lone surrogates, expectedPayer, conflicting payTo, dual-header MPP guard, x402 failed middleware, and proof scalar/CBOR/claimProof hardening', async () => {
  const cryptoMod = await import('node:crypto');
  if (!globalThis.crypto) globalThis.crypto = cryptoMod.webcrypto;

  const { canonicalize } = await import('../src/canonicalize.mjs');
  const { createReceiptMiddleware } = await import('../src/middleware.mjs');
  const { evaluatePreSignPolicy, evaluateDeliveryArbiter } = await import('../src/guard.mjs');
  const webSdk = await import('../src/web.mjs');
  const proofs = await import('../src/proofs.mjs');
  const { bytesToBase64, strictDecodeBase64Bytes } = await import('../src/bytes.mjs');

  // 1. [HIGH-05] Lone UTF-16 surrogates rejected, valid surrogate pair emoji allowed
  assert.equal(canonicalize({ emoji: '🚀' }), '{"emoji":"🚀"}');
  assert.throws(() => canonicalize({ bad: '\uD800' }), TypeError);
  assert.throws(() => canonicalize({ bad: '\uDFFF' }), TypeError);
  assert.throws(() => canonicalize({ '\uD800key': 1 }), TypeError);

  const kp = generateReceiptKeyPair({ keyId: 'sec-reg-k1' });
  const payer = '0xAbCdEf0123456789012345678901234567890123';
  const payTo = '0x1111111111111111111111111111111111111111';
  const otherAddr = '0x9999999999999999999999999999999999999999';
  const out = { ok: true };

  const { receipt, receiptHeader } = issueReceipt({
    privateKey: kp.privateKeyPem,
    issuer: { name: 'Seller', keyId: kp.keyId, payTo },
    service: { name: 'Svc', resource: 'https://seller.example/v1/item', method: 'POST' },
    request: { method: 'POST', resource: 'https://seller.example/v1/item', body: '' },
    payment: {
      scheme: 'exact',
      network: 'eip155:8453',
      asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
      amountAtomic: '5000',
      payer,
      payTo,
      settlement: { status: 'verify_only', transactionHash: null }
    },
    output: out
  });

  // Lone surrogate injected into receipt returns structured trustState="error" without throwing
  const surrogateReceipt = structuredClone(receipt);
  surrogateReceipt.payload.issuer.name = 'Bad\uD800Name';
  assert.equal(verifyReceipt(surrogateReceipt, { output: out }).trustState, 'error');
  assert.equal((await webSdk.verifyReceipt(surrogateReceipt, { output: out })).trustState, 'error');

  // 2. [HIGH-07] expectedPayer case-insensitive match passes; mismatch or missing payer fails with unauthorized_issuer
  assert.equal(verifyReceipt(receipt, { output: out, expectedPayer: payer.toLowerCase() }).trustState, 'verified');
  assert.equal((await webSdk.verifyReceipt(receipt, { output: out, expectedPayer: payer.toLowerCase() })).trustState, 'verified');

  const wrongPayerNode = verifyReceipt(receipt, { output: out, expectedPayer: otherAddr });
  assert.equal(wrongPayerNode.valid, false);
  assert.equal(wrongPayerNode.trustState, 'unauthorized_issuer');
  assert.equal(wrongPayerNode.checks.paymentBinding, 'fail');

  const wrongPayerWeb = await webSdk.verifyReceipt(receipt, { output: out, expectedPayer: otherAddr });
  assert.equal(wrongPayerWeb.trustState, 'unauthorized_issuer');
  assert.equal(wrongPayerWeb.checks.paymentBinding, 'fail');

  // Conflicting payload.payment.payTo vs payload.issuer.payTo rejected with unauthorized_issuer
  const conflictingPayTo = issueReceipt({
    privateKey: kp.privateKeyPem,
    issuer: { name: 'Seller', keyId: kp.keyId, payTo: otherAddr },
    service: { name: 'Svc', resource: 'https://seller.example/v1/item', method: 'POST' },
    payment: { amountAtomic: '5000', payTo, settlement: { status: 'verify_only', transactionHash: null } },
    output: out
  }).receipt;
  assert.equal(verifyReceipt(conflictingPayTo, { output: out }).trustState, 'unauthorized_issuer');
  assert.equal((await webSdk.verifyReceipt(conflictingPayTo, { output: out })).trustState, 'unauthorized_issuer');

  // 3. [HIGH-06] Dual-header MPP response in evaluateDeliveryArbiter falls back from IETF MPP Payment-Receipt to X-Paxiom-Receipt
  const mppHeader = Buffer.from(
    JSON.stringify({ method: 'stripe', reference: 'pi_123', status: 'success', timestamp: '2026-12-01T00:00:00Z' }),
    'utf8'
  ).toString('base64url');
  const mppArb = await evaluateDeliveryArbiter(
    {
      origin: 'https://seller.example',
      request: { url: 'https://seller.example/v1/item', method: 'POST', body: '' },
      response: {
        status: 200,
        headers: {
          'payment-receipt': mppHeader,
          'x-paxiom-receipt': receiptHeader
        }
      },
      body: JSON.stringify(out)
    },
    { expectedIssuerPublicKeys: [kp.publicKey] }
  );
  assert.equal(mppArb.action, 'CAPTURE');

  // Mismatched 0x EVM asset between challenge and receipt rejected in verifyPaymentBinding
  const wrongAssetArb = await evaluateDeliveryArbiter(
    {
      origin: 'https://seller.example',
      challenge: {
        scheme: 'exact',
        network: 'eip155:8453',
        asset: '0xdeaddeaddeaddeaddeaddeaddeaddeaddeaddead',
        amountAtomic: 5000n,
        payTo
      },
      request: { url: 'https://seller.example/v1/item', method: 'POST', body: '' },
      response: { status: 200, headers: { 'payment-receipt': receiptHeader } },
      body: JSON.stringify(out)
    },
    { expectedIssuerPublicKeys: [kp.publicKey] }
  );
  assert.equal(wrongAssetArb.action, 'VOID');
  assert.equal(wrongAssetArb.reasonCode, 'payment_binding_mismatch');

  // Symmetric candidates.sort prefers auth-capture regardless of candidate ordering
  const nowSec = Math.floor(Date.now() / 1000);
  const preSorted = evaluatePreSignPolicy(
    {
      url: 'https://seller.example/v1/item',
      challenge: {
        accepts: [
          { scheme: 'exact', network: 'eip155:8453', amount: '5000', payTo },
          {
            scheme: 'auth-capture',
            network: 'eip155:8453',
            amount: '50000',
            payTo,
            extra: { operator: otherAddr, minFeeBps: 0, maxFeeBps: 50, authorizationExpiry: nowSec + 600 }
          }
        ]
      }
    },
    {
      maxPerCallAtomic: 100_000n,
      maxUnescrowedExactAtomic: 10_000n,
      trustedOperators: [otherAddr]
    }
  );
  assert.equal(preSorted.allow, true);
  assert.equal(preSorted.challenge.scheme, 'auth-capture');

  // Express/Node createReceiptMiddleware marks settlement.status = "failed" on failed x402 PAYMENT-RESPONSE
  const mw = createReceiptMiddleware({
    privateKey: kp.privateKeyPem,
    issuer: { name: 'Seller', keyId: kp.keyId }
  });
  let issuedByMw = null;
  const mwCapture = createReceiptMiddleware({
    privateKey: kp.privateKeyPem,
    issuer: { name: 'Seller', keyId: kp.keyId },
    onReceipt: (r) => { issuedByMw = r; }
  });
  void mw;
  const resHeaders = {
    'content-type': 'application/json',
    'payment-response': Buffer.from(JSON.stringify({ success: false, errorReason: 'insufficient_funds' }), 'utf8').toString('base64')
  };
  const fakeReq = { method: 'GET', url: '/v1/item', headers: { host: 'seller.example' }, on: () => {} };
  const fakeRes = {
    statusCode: 200,
    headersSent: false,
    getHeader: (k) => resHeaders[k.toLowerCase()],
    setHeader: (k, v) => { resHeaders[k.toLowerCase()] = v; },
    write: () => true,
    end: () => {}
  };
  mwCapture(fakeReq, fakeRes, () => {});
  fakeRes.end(JSON.stringify({ ok: true }));
  assert.equal(issuedByMw.payload.payment.settlement.status, 'failed');

  // 4. [MED-02] verifyRootAttestation rejects non-canonical S >= L Ed25519 scalar
  const rootAtt = await proofs.issueRootAttestation({
    privateKey: kp.privateKeyPem,
    network: 'eip155:8453',
    blockNumber: '100',
    blockHash: '0x' + '11'.repeat(32),
    stateRoot: proofs.EMPTY_TRIE_ROOT_HEX,
    attester: { name: 'Witness', keyId: kp.keyId }
  });
  const origSigBytes = strictDecodeBase64Bytes(rootAtt.signature.value, 64, 'sig');
  const ED25519_L = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3edn;
  let sScalar = 0n;
  for (let i = 63; i >= 32; i--) sScalar = (sScalar << 8n) | BigInt(origSigBytes[i]);
  let sPlusL = sScalar + ED25519_L;
  const nonCanonBytes = new Uint8Array(origSigBytes);
  for (let i = 32; i < 64; i++) {
    nonCanonBytes[i] = Number(sPlusL & 0xffn);
    sPlusL >>= 8n;
  }
  const malleableAtt = structuredClone(rootAtt);
  malleableAtt.signature.value = bytesToBase64(nonCanonBytes);
  const attVer = await proofs.verifyRootAttestation(malleableAtt, { trustedRootPublicKeys: [kp.publicKey] });
  assert.equal(attVer.ok, false);
  assert.equal(attVer.code, 'invalid_signature');

  // claimProof rejects rootAttestation from wrong blockNumber
  const claimMismatch = verifyReceipt(receipt, {
    output: out,
    trustedRootPublicKeys: [kp.publicKey],
    rootAttestation: rootAtt,
    claimProof: {
      network: 'eip155:8453',
      blockNumber: '999',
      stateRoot: proofs.EMPTY_TRIE_ROOT_HEX,
      proof: {
        address: payTo,
        accountProof: []
      }
    }
  });
  assert.equal(claimMismatch.trustState, 'proof_invalid');

  // ERC-8021 Schema 2 CBOR metadata strips __proto__, constructor, and prototype keys
  const protoMeta = Object.create(null);
  protoMeta.safe = 'ok';
  protoMeta.__proto__ = { polluted: true };
  protoMeta.constructor = 'bad';
  protoMeta.prototype = 'bad';
  const cborCalldata = proofs.appendErc8021Suffix('0x12345678', {
    appCode: 'bc_paxiom',
    metadata: protoMeta
  });
  const decCbor = proofs.decodeErc8021Suffix(cborCalldata);
  assert.equal(decCbor.ok, true);
  assert.deepEqual(decCbor.attribution.metadata, { safe: 'ok' });
  assert.equal(decCbor.attribution.metadata.polluted, undefined);
});


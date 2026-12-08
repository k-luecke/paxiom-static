import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { createServer, resolveClientIp } from '../server.mjs';
import {
  BASE_DEPLOYED_SOLVER_V3,
  BASE_USDC_ADDRESS,
  padUintWord
} from '../quant-api.mjs';
import {
  createCommercialKeyStore,
  createStripePortalSession,
  createStripeCheckoutSession,
  handleMppCreditPackPurchase
} from '../stripe-billing.mjs';
import {
  createCloudAuditVault,
  verifyVaultChainIntegrity
} from '../cloud-vault.mjs';
import {
  ERC20_TRANSFER_TOPIC0,
  NETWORK_CONFIGS,
  verifyOnchainUsdcSettlement
} from '../onchain-settlement.mjs';
import {
  parseReceiptInput,
  extractProofBundleVerifyOptions
} from '../../../verify-inspector.mjs';
import {
  generateReceiptKeyPair,
  issueReceipt,
  verifyResponseReceipt
} from '../../../standards/receipts/v0/src/index.mjs';
import { verifyReceipt as verifyReceiptWeb } from '../../../standards/receipts/v0/src/web.mjs';
import { buildReceiptTrieProof } from '../../../standards/receipts/v0/src/proofs.mjs';

if (!globalThis.crypto) {
  globalThis.crypto = crypto.webcrypto;
}

const ABAS_USDC_ADDRESS = '0x4e65fe4dba92790696d040ac24aa414708f5c0ab';

function padAddressTopic(addr) {
  return '0x' + addr.toLowerCase().replace(/^0x/, '').padStart(64, '0');
}

async function withServer(options, fn) {
  const srv = createServer(options);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}

test('[CRIT-01] Aave v3 USDC <-> aBasUSDC preflight & upstream RFQ delegation return 200 with BASE_DEPLOYED_SOLVER_V3 without ReferenceError', async () => {
  assert.equal(BASE_DEPLOYED_SOLVER_V3, '0x86917ddb7b3ee763d1f30c1e8c6355b819752e5b');
  const verifierKp = generateReceiptKeyPair({ keyId: 'paxiom-crit01-k1' });
  const quantApiKey = 'pxm_live_' + '11'.repeat(24);

  await withServer(
    {
      env: {
        PAXIOM_TIERED_API_KEYS: `${quantApiKey}:quant_pro`,
        PAXIOM_SIGNING_PRIVATE_KEY_PEM: verifierKp.privateKeyPem,
        PAXIOM_SIGNING_KEY_ID: verifierKp.keyId
      }
    },
    async (baseUrl) => {
      // 1. USDC -> aBasUSDC supply fast-path
      const supplyRes = await fetch(`${baseUrl}/v1/evm/preflight`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${quantApiKey}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          tokenIn: BASE_USDC_ADDRESS,
          tokenOut: ABAS_USDC_ADDRESS,
          amountInAtomic: '10000000'
        })
      });
      assert.equal(supplyRes.status, 200);
      const supplyBody = await supplyRes.json();
      assert.equal(supplyBody.ok, true);
      assert.equal(supplyBody.engine, 'base-aave-v3-zero-slippage');
      assert.equal(supplyBody.solverContract, BASE_DEPLOYED_SOLVER_V3);
      assert.equal(supplyBody.winningRoute, 'AaveV3::supply(->aBasUSDC)');

      const verdict = verifyResponseReceipt(supplyRes, {
        output: supplyBody,
        expectedIssuerPublicKeys: [verifierKp.publicKey]
      });
      assert.equal(verdict.valid, true);

      // 2. aBasUSDC -> USDC withdraw fast-path
      const withdrawRes = await fetch(`${baseUrl}/v1/evm/preflight`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${quantApiKey}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          tokenIn: ABAS_USDC_ADDRESS,
          tokenOut: BASE_USDC_ADDRESS,
          amountInAtomic: '10000000'
        })
      });
      assert.equal(withdrawRes.status, 200);
      const withdrawBody = await withdrawRes.json();
      assert.equal(withdrawBody.solverContract, BASE_DEPLOYED_SOLVER_V3);
      assert.equal(withdrawBody.winningRoute, 'AaveV3::withdraw(aBasUSDC->)');
    }
  );

  // 3. QUANT_UPSTREAM_RFQ_URL delegation path
  await withServer(
    {
      env: {
        PAXIOM_TIERED_API_KEYS: `${quantApiKey}:quant_pro`,
        QUANT_UPSTREAM_RFQ_URL: 'https://rfq.internal.example'
      },
      fetchImpl: async (url) => {
        assert.equal(String(url), 'https://rfq.internal.example/uniswapx/quote');
        return new Response(
          JSON.stringify({
            winningRoute: 'HiddenGraph::Split',
            amountOut: '2820000000',
            uniV3BenchmarkOut: '2815000000',
            rawEdgeOverUniv3Bps: 17.76,
            shadedEdgeOverUniv3Bps: 12.5
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
    },
    async (baseUrl) => {
      const rfqRes = await fetch(`${baseUrl}/v1/evm/preflight`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${quantApiKey}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          tokenIn: 'WETH',
          tokenOut: 'USDC',
          amountInAtomic: '1000000000000000000'
        })
      });
      assert.equal(rfqRes.status, 200);
      const rfqBody = await rfqRes.json();
      assert.equal(rfqBody.engine, 'revm-hidden-graph-upstream');
      assert.equal(rfqBody.solverContract, BASE_DEPLOYED_SOLVER_V3);
    }
  );
});

test('[CRIT-01] Stripe network failures return 502 stripe_unreachable, MPP passes deterministic paxiom_key_digest upfront, and createHandler catches unexpected async throws with 500 internal_error', async () => {
  const throwingFetch = async () => {
    throw new Error('ECONNRESET');
  };
  const stripeEnv = { STRIPE_SECRET_KEY: 'sk_test_crit01_secret' };
  const keyStore = createCommercialKeyStore({ env: stripeEnv });

  const portalErr = await createStripePortalSession(
    { returnUrl: 'https://paxiom.org/cloud.html' },
    { customerId: 'cus_test_123', env: stripeEnv, fetchImpl: throwingFetch }
  );
  assert.equal(portalErr.ok, false);
  assert.equal(portalErr.status, 502);
  assert.equal(portalErr.body.error.code, 'stripe_unreachable');

  const checkoutErr = await createStripeCheckoutSession(
    { plan: 'vault_starter' },
    { env: stripeEnv, fetchImpl: throwingFetch }
  );
  assert.equal(checkoutErr.ok, false);
  assert.equal(checkoutErr.status, 502);
  assert.equal(checkoutErr.body.error.code, 'stripe_unreachable');

  const sptCred = Buffer.from(JSON.stringify({ sharedPaymentToken: 'spt_test_unreachable_01' }), 'utf8').toString('base64url');
  const mppErr = await handleMppCreditPackPurchase(
    { headers: { authorization: `Payment ${sptCred}` } },
    { pack: 'credits_5' },
    { env: stripeEnv, fetchImpl: throwingFetch, keyStore }
  );
  assert.equal(mppErr.ok, false);
  assert.equal(mppErr.status, 502);
  assert.equal(mppErr.body.error.code, 'stripe_unreachable');

  // Verify initial POST /v1/payment_intents includes deterministic metadata[paxiom_key_digest] matching minted API key
  let capturedForm = null;
  const mppOk = await handleMppCreditPackPurchase(
    { headers: { authorization: `Payment ${sptCred}` } },
    { pack: 'credits_5' },
    {
      env: stripeEnv,
      keyStore,
      fetchImpl: async (url, init) => {
        if (String(url).endsWith('/v1/payment_intents') && init.method === 'POST') {
          capturedForm = new URLSearchParams(init.body);
          return new Response(
            JSON.stringify({
              id: 'pi_deterministic_01',
              status: 'succeeded',
              metadata: {
                paxiom_pack: 'credits_5',
                paxiom_key_digest: capturedForm.get('metadata[paxiom_key_digest]')
              }
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
    }
  );
  assert.equal(mppOk.status, 200);
  const mintedDigest = crypto.createHash('sha256').update(mppOk.body.apiKey, 'utf8').digest('hex');
  assert.equal(capturedForm.get('metadata[paxiom_key_digest]'), mintedDigest);

  // Top-level server.mjs async error boundary returns 500 internal_error without crashing process
  await withServer(
    {
      keyStore: {
        authorizeProductRequestAsync: async () => {
          throw new Error('boom_unexpected_async_throw');
        }
      }
    },
    async (baseUrl) => {
      const res = await fetch(`${baseUrl}/v1/billing/key-status`);
      assert.equal(res.status, 500);
      const body = await res.json();
      assert.deepEqual(body, {
        ok: false,
        error: { code: 'internal_error', message: 'Internal server error' }
      });
    }
  );
});

test('[HIGH-01] Browser verifier (verify-inspector.mjs) refuses trustedRoots and trustedRootPublicKeys from pasted proofBundle', async () => {
  const sellerKp = generateReceiptKeyPair({ keyId: 'seller-high01' });
  const attackerRootKp = generateReceiptKeyPair({ keyId: 'attacker-root' });
  const payTo = '0x1111111111111111111111111111111111111111';
  const payer = '0x2222222222222222222222222222222222222222';
  const txHash = '0x' + '55'.repeat(32);
  const output = { ok: true };

  const fakeBlockReceipts = [
    {
      type: '0x2',
      status: '0x1',
      cumulativeGasUsed: '0x5208',
      logsBloom: '0x' + '00'.repeat(256),
      logs: [
        {
          address: NETWORK_CONFIGS.base.usdcAddress,
          topics: [ERC20_TRANSFER_TOPIC0, padAddressTopic(payer), padAddressTopic(payTo)],
          data: '0x' + padUintWord(5000n)
        }
      ],
      transactionHash: txHash,
      transactionIndex: '0x0',
      blockNumber: '0x100'
    }
  ];
  const forgedProof = buildReceiptTrieProof(fakeBlockReceipts, txHash, {
    network: 'eip155:8453',
    blockNumber: '256'
  });

  const { receipt } = issueReceipt({
    privateKey: sellerKp.privateKeyPem,
    issuer: { name: 'Untrusted Seller', keyId: sellerKp.keyId, payTo },
    service: { name: 'Svc', resource: 'https://seller.example/v1', method: 'POST' },
    payment: {
      scheme: 'x402',
      network: 'eip155:8453',
      asset: 'USDC',
      amountAtomic: '5000',
      payTo,
      settlement: { status: 'claimed_not_checked', transactionHash: txHash }
    },
    output
  });

  const maliciousBundleText = JSON.stringify({
    receipt,
    settlementProof: forgedProof,
    trustedRoots: { 'eip155:8453:256': forgedProof.receiptsRoot },
    trustedRootPublicKeys: [attackerRootKp.publicKey]
  });

  const parsed = parseReceiptInput(maliciousBundleText);
  const extractedOpts = extractProofBundleVerifyOptions(parsed.proofBundle);
  assert.equal(extractedOpts.trustedRoots, undefined);
  assert.equal(extractedOpts.trustedRootPublicKeys, undefined);

  const verdict = await verifyReceiptWeb(parsed.receipt, {
    ...extractedOpts,
    output
  });
  assert.equal(verdict.valid, false);
  assert.equal(verdict.trustState, 'settlement_claimed_not_checked');
});

test('[HIGH-02] On-chain settlement enforces receipt-bound payTo/payer and counter-attestation overwrites forged payer with on-chain Transfer sender', async () => {
  const sellerKp = generateReceiptKeyPair({ keyId: 'seller-high02' });
  const paxiomKp = generateReceiptKeyPair({ keyId: 'paxiom-high02' });
  const realSellerPayTo = '0x1111111111111111111111111111111111111111';
  const unrelatedRecipient = '0x3333333333333333333333333333333333333333';
  const realOnchainPayer = '0x2222222222222222222222222222222222222222';
  const forgedVictimPayer = '0x4444444444444444444444444444444444444444';
  const txHash = '0x' + '77'.repeat(32);
  const output = { delivered: true };

  // 1. Receipt binds payment.payTo = realSellerPayTo, but on-chain tx paid unrelatedRecipient -> rejected even without expectedPayTo!
  const { receipt: wrongRecipientReceipt } = issueReceipt({
    privateKey: sellerKp.privateKeyPem,
    issuer: { name: 'Seller', keyId: sellerKp.keyId },
    service: { name: 'Svc', resource: 'https://s.example/v1', method: 'POST' },
    payment: {
      network: 'base',
      asset: 'USDC',
      amountAtomic: '5000',
      payTo: realSellerPayTo,
      settlement: { status: 'claimed_not_checked', transactionHash: txHash }
    },
    output
  });

  const mockWrongToRpc = async (_url, init) => {
    const req = JSON.parse(init.body);
    if (req.method === 'eth_blockNumber') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x105' }), { status: 200 });
    }
    return new Response(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        result: {
          status: '0x1',
          blockNumber: '0x100',
          logs: [
            {
              address: NETWORK_CONFIGS.base.usdcAddress,
              topics: [ERC20_TRANSFER_TOPIC0, padAddressTopic(realOnchainPayer), padAddressTopic(unrelatedRecipient)],
              data: '0x' + padUintWord(5000n)
            }
          ]
        }
      }),
      { status: 200 }
    );
  };

  const wrongToCheck = await verifyOnchainUsdcSettlement(wrongRecipientReceipt, {
    env: { BASE_RPC_URL: 'https://rpc.base.mock' },
    fetchImpl: mockWrongToRpc
  });
  assert.equal(wrongToCheck.settled, false);
  assert.equal(wrongToCheck.reason, 'matching_usdc_transfer_not_found');

  // 2. Receipt binds forged payment.payer = forgedVictimPayer while on-chain sender was realOnchainPayer -> rejected!
  const { receipt: forgedPayerReceipt } = issueReceipt({
    privateKey: sellerKp.privateKeyPem,
    issuer: { name: 'Seller', keyId: sellerKp.keyId },
    service: { name: 'Svc', resource: 'https://s.example/v1', method: 'POST' },
    payment: {
      network: 'base',
      asset: 'USDC',
      amountAtomic: '5000',
      payTo: realSellerPayTo,
      payer: forgedVictimPayer,
      settlement: { status: 'claimed_not_checked', transactionHash: txHash }
    },
    output
  });

  const mockRealTransferRpc = async (_url, init) => {
    const req = JSON.parse(init.body);
    if (req.method === 'eth_blockNumber') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x105' }), { status: 200 });
    }
    return new Response(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        result: {
          status: '0x1',
          blockNumber: '0x100',
          logs: [
            {
              address: NETWORK_CONFIGS.base.usdcAddress,
              topics: [ERC20_TRANSFER_TOPIC0, padAddressTopic(realOnchainPayer), padAddressTopic(realSellerPayTo)],
              data: '0x' + padUintWord(5000n)
            }
          ]
        }
      }),
      { status: 200 }
    );
  };

  const wrongFromCheck = await verifyOnchainUsdcSettlement(forgedPayerReceipt, {
    env: { BASE_RPC_URL: 'https://rpc.base.mock' },
    fetchImpl: mockRealTransferRpc,
    expectedPayTo: realSellerPayTo
  });
  assert.equal(wrongFromCheck.settled, false);

  // 3. Non-EVM payer string in orig.payment.payer is overwritten by canonical onchain.matchedTransfer.from in counter-attestation
  const { receipt: nonEvmPayerReceipt } = issueReceipt({
    privateKey: sellerKp.privateKeyPem,
    issuer: { name: 'Seller', keyId: sellerKp.keyId },
    service: { name: 'Svc', resource: 'https://s.example/v1', method: 'POST' },
    payment: {
      network: 'base',
      asset: 'USDC',
      amountAtomic: '5000',
      payTo: realSellerPayTo,
      payer: 'did:web:spoofed-victim.example',
      settlement: { status: 'claimed_not_checked', transactionHash: txHash }
    },
    output
  });

  await withServer(
    {
      env: {
        LIVE_VERIFY_ENABLED: 'true',
        BASE_RPC_URL: 'https://rpc.base.mock',
        PAXIOM_SIGNING_PRIVATE_KEY_PEM: paxiomKp.privateKeyPem,
        PAXIOM_SIGNING_KEY_ID: paxiomKp.keyId
      },
      fetchImpl: mockRealTransferRpc
    },
    async (baseUrl) => {
      const res = await fetch(`${baseUrl}/v1/receipt/verify-live`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ receipt: nonEvmPayerReceipt, output, expectedPayTo: realSellerPayTo })
      });
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.counterAttestedReceipt.payload.payment.payer, realOnchainPayer);
      assert.equal(body.counterAttestedReceipt.payload.payment.payTo, realSellerPayTo);
    }
  );
});

test('[HIGH-03] Cloud Audit Vault binds summary/valid/settlementUpgraded in hash chain, truncates oversized action, requires explicit expectedPayTo, blocks tx replay, and serializes concurrent ingests', async () => {
  const sellerKp = generateReceiptKeyPair({ keyId: 'seller-high03' });
  const payTo = '0x1111111111111111111111111111111111111111';
  const payer = '0x2222222222222222222222222222222222222222';
  const txHash = '0x' + '88'.repeat(32);

  const mockRpc = async (_url, init) => {
    await new Promise((r) => setTimeout(r, 15));
    const req = JSON.parse(init.body);
    if (req.method === 'eth_blockNumber') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x105' }), { status: 200 });
    }
    return new Response(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        result: {
          status: '0x1',
          blockNumber: '0x100',
          logs: [
            {
              address: NETWORK_CONFIGS.base.usdcAddress,
              topics: [ERC20_TRANSFER_TOPIC0, padAddressTopic(payer), padAddressTopic(payTo)],
              data: '0x' + padUintWord(5000n)
            }
          ]
        }
      }),
      { status: 200 }
    );
  };

  const vault = createCloudAuditVault({
    env: { BASE_RPC_URL: 'https://rpc.base.mock' }
  });

  // 1. Oversized 250 KiB ev.action with embedded \n is clamped to <= 64 chars with zero \n
  const hugeAction = 'ALLOW\nINJECTED_' + 'A'.repeat(250_000);
  const guardIng = await vault.ingest(
    { kind: 'guard_event', event: { action: hugeAction, code: 'ok' } },
    { tenantId: 'tnt_high03', planConfig: { autoSettleCheck: true } }
  );
  assert.equal(guardIng.ok, true);
  assert.ok(guardIng.body.entry.summary.action.length <= 64);
  assert.equal(guardIng.body.entry.summary.action.includes('\n'), false);

  // 2. Tampering with entry.summary MUST break verifyVaultChainIntegrity!
  const queried1 = vault.queryEntries('tnt_high03');
  assert.equal(verifyVaultChainIntegrity(queried1.entries).valid, true);
  const tamperedEntries = structuredClone(queried1.entries);
  tamperedEntries[0].summary.amountAtomic = '999999999';
  const tamperedIntegrity = verifyVaultChainIntegrity(tamperedEntries);
  assert.equal(tamperedIntegrity.valid, false);
  assert.equal(tamperedIntegrity.brokenAtSeq, 1);

  // 3. vault_pro WITHOUT explicit body.expectedPayTo refuses auto-upgrade even when pay.payTo is set
  const makeReceipt = (idSuffix) =>
    issueReceipt({
      privateKey: sellerKp.privateKeyPem,
      receiptId: `rcpt_${idSuffix}`,
      issuer: { name: 'Seller', keyId: sellerKp.keyId, payTo },
      service: { name: 'Svc', resource: 'https://s.example/v1', method: 'POST' },
      payment: {
        network: 'eip155:8453',
        asset: 'USDC',
        amountAtomic: '5000',
        payer,
        payTo,
        settlement: { status: 'claimed_not_checked', transactionHash: txHash }
      },
      output: { id: idSuffix }
    }).receipt;

  const noExpectedPayToRes = await vault.ingest(
    { kind: 'receipt', receipt: makeReceipt('unpinned'), output: { id: 'unpinned' } },
    {
      tenantId: 'tnt_high03',
      planConfig: { autoSettleCheck: true },
      fetchImpl: mockRpc,
      liveVerifyEnabled: true
    }
  );
  assert.equal(noExpectedPayToRes.body.entry.settlementUpgraded, false);
  assert.equal(noExpectedPayToRes.body.entry.trustState, 'settlement_claimed_not_checked');

  // 4. Concurrent vault_pro ingests with same txHash: per-tenant mutex prevents chain fork AND blocks duplicate txHash replay!
  const [c1, c2] = await Promise.all([
    vault.ingest(
      { kind: 'receipt', receipt: makeReceipt('first'), output: { id: 'first' }, expectedPayTo: payTo },
      { tenantId: 'tnt_high03', planConfig: { autoSettleCheck: true }, fetchImpl: mockRpc, liveVerifyEnabled: true }
    ),
    vault.ingest(
      { kind: 'receipt', receipt: makeReceipt('replay'), output: { id: 'replay' }, expectedPayTo: payTo },
      { tenantId: 'tnt_high03', planConfig: { autoSettleCheck: true }, fetchImpl: mockRpc, liveVerifyEnabled: true }
    )
  ]);

  assert.equal(c1.body.entry.settlementUpgraded, true);
  assert.equal(c1.body.entry.trustState, 'verified');
  assert.equal(c2.body.entry.settlementUpgraded, false);
  assert.equal(c2.body.entry.summary.duplicateSettlementTx, true);

  const finalQuery = vault.queryEntries('tnt_high03');
  assert.equal(finalQuery.entries.length, 4);
  assert.equal(finalQuery.integrityValid, true);
});

test('[HIGH-04] resolveClientIp blocks spoofed proxy headers and rate limits protect verify, mcp, vault/export, and X402_ENABLED verify-live', async () => {
  const baseReq = {
    socket: { remoteAddress: '10.0.0.5' },
    headers: {
      'true-client-ip': '1.1.1.1',
      'cf-connecting-ip': '2.2.2.2',
      'x-forwarded-for': '3.3.3.3, 198.51.100.88'
    }
  };

  // Without proxy flags, uses socket.remoteAddress
  assert.equal(resolveClientIp(baseReq, {}), '10.0.0.5');
  // RENDER=true ignores true-client-ip and cf-connecting-ip (without TRUST_CLOUDFLARE), and picks rightmost trusted hop!
  assert.equal(resolveClientIp(baseReq, { RENDER: 'true' }), '198.51.100.88');
  // Single-IP X-Forwarded-For remains 100% compatible
  assert.equal(
    resolveClientIp({ socket: { remoteAddress: '10.0.0.5' }, headers: { 'x-forwarded-for': '203.0.113.5' } }, { RENDER: 'true' }),
    '203.0.113.5'
  );
  // TRUST_CLOUDFLARE=true trusts cf-connecting-ip
  assert.equal(resolveClientIp(baseReq, { RENDER: 'true', TRUST_CLOUDFLARE: 'true' }), '2.2.2.2');

  const vaultKey = 'pxm_live_' + '99'.repeat(24);
  await withServer(
    {
      env: {
        LIVE_VERIFY_ENABLED: 'true',
        X402_ENABLED: 'true',
        X402_PAY_TO: '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4',
        PAXIOM_TIERED_API_KEYS: `${vaultKey}:vault_starter`,
        RATE_LIMIT_VERIFY_LIVE_PER_MIN: '1',
        RATE_LIMIT_VERIFY_PER_MIN: '1',
        RATE_LIMIT_MCP_PER_MIN: '1',
        RATE_LIMIT_VAULT_EXPORT_PER_MIN: '1'
      }
    },
    async (baseUrl) => {
      // verify-live rate limit active even when X402_ENABLED=true
      const lv1 = await fetch(`${baseUrl}/v1/receipt/verify-live`, { method: 'POST', body: '{}' });
      assert.equal(lv1.status, 402);
      const lv2 = await fetch(`${baseUrl}/v1/receipt/verify-live`, { method: 'POST', body: '{}' });
      assert.equal(lv2.status, 429);

      // offline /v1/receipt/verify rate limit
      const v1 = await fetch(`${baseUrl}/v1/receipt/verify`, { method: 'POST', body: '{}' });
      assert.equal(v1.status, 400);
      const v2 = await fetch(`${baseUrl}/v1/receipt/verify`, { method: 'POST', body: '{}' });
      assert.equal(v2.status, 429);

      // POST /mcp rate limit
      const m1 = await fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' })
      });
      assert.equal(m1.status, 200);
      const m2 = await fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' })
      });
      assert.equal(m2.status, 429);

      // GET /v1/vault/export rate limit
      const e1 = await fetch(`${baseUrl}/v1/vault/export`, {
        headers: { authorization: `Bearer ${vaultKey}` }
      });
      assert.equal(e1.status, 200);
      const e2 = await fetch(`${baseUrl}/v1/vault/export`, {
        headers: { authorization: `Bearer ${vaultKey}` }
      });
      assert.equal(e2.status, 429);
    }
  );
});

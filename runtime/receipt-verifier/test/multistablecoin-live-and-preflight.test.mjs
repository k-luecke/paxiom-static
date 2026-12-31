import test from 'node:test';
import assert from 'node:assert/strict';

import { createServer } from '../server.mjs';
import {
  generateReceiptKeyPair,
  issueReceipt,
  verifyReceipt,
  findCanonicalEvmToken,
  ERC20_TRANSFER_TOPIC0
} from '../../../standards/receipts/v0/src/index.mjs';

const PAYER = '0x5f9c874edd2182aae20a718738661a7ae05c4353';
const PAY_TO = '0xc2afb91833f4de19542a025872c6085cc29185eb';
const ROUTER = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const FEE_VAULT = '0x9999999999999999999999999999999999999999';
const TX_USDT_ROUTED = '0x' + '11'.repeat(32);
const TX_DAI_18DEC = '0x' + '22'.repeat(32);
const TX_CUSTOM_PINNED = '0x' + '33'.repeat(32);

function padTopicAddr(addr) {
  return '0x' + '0'.repeat(24) + addr.toLowerCase().replace(/^0x/, '');
}

function padUint256(amountBigInt) {
  return '0x' + BigInt(amountBigInt).toString(16).padStart(64, '0');
}

function mkTransferLog({ token, from, to, amount, logIndex = 0 }) {
  return {
    logIndex: '0x' + logIndex.toString(16),
    address: token,
    topics: [ERC20_TRANSFER_TOPIC0, padTopicAddr(from), padTopicAddr(to)],
    data: padUint256(amount)
  };
}

async function withServer(opts, fn) {
  const srv = createServer(opts);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address();
  const base = `http://127.0.0.1:${addr.port}`;
  try {
    await fn(base);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}

test('POST /v1/receipt/verify-live & GET /version support canonical Ethereum USDT (Permit2/router), 18-decimal DAI, CAIP-19, and caller-pinned trustedToken while holding unpinned unknown ERC-20s at settlement_claimed_not_checked', async () => {
  const paxiomKey = generateReceiptKeyPair({ keyId: 'paxiom-live-k1' });
  const sellerKey = generateReceiptKeyPair({ keyId: 'eth-seller-k1' });
  const usdtAddr = findCanonicalEvmToken('eip155:1', 'USDT').address;
  const daiAddr = findCanonicalEvmToken('eip155:1', 'DAI').address;
  const customToken = '0xabcdefabcdefabcdefabcdefabcdefabcdefabcd';
  const output = { report: 'verified-multi-stablecoin' };

  const rpcMock = async (url, init) => {
    const req = JSON.parse(init.body);
    if (req.method === 'eth_blockNumber') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: req.id, result: '0x14a0010' }), { status: 200 });
    }
    if (req.method === 'eth_getTransactionReceipt') {
      const txHash = req.params[0].toLowerCase();
      if (txHash === TX_USDT_ROUTED) {
        return new Response(JSON.stringify({
          jsonrpc: '2.0',
          id: req.id,
          result: {
            transactionHash: TX_USDT_ROUTED,
            status: '0x1',
            blockNumber: '0x14a0000',
            logs: [
              mkTransferLog({ token: usdtAddr, from: PAYER, to: ROUTER, amount: 2_050_000n, logIndex: 0 }),
              mkTransferLog({ token: usdtAddr, from: ROUTER, to: FEE_VAULT, amount: 50_000n, logIndex: 1 }),
              mkTransferLog({ token: usdtAddr, from: ROUTER, to: PAY_TO, amount: 2_000_000n, logIndex: 2 })
            ]
          }
        }), { status: 200 });
      }
      if (txHash === TX_DAI_18DEC) {
        return new Response(JSON.stringify({
          jsonrpc: '2.0',
          id: req.id,
          result: {
            transactionHash: TX_DAI_18DEC,
            status: '0x1',
            blockNumber: '0x14a0000',
            logs: [
              mkTransferLog({ token: daiAddr, from: PAYER, to: PAY_TO, amount: 5n * (10n ** 18n), logIndex: 0 })
            ]
          }
        }), { status: 200 });
      }
      if (txHash === TX_CUSTOM_PINNED) {
        return new Response(JSON.stringify({
          jsonrpc: '2.0',
          id: req.id,
          result: {
            transactionHash: TX_CUSTOM_PINNED,
            status: '0x1',
            blockNumber: '0x14a0000',
            logs: [
              mkTransferLog({ token: customToken, from: PAYER, to: PAY_TO, amount: 750_000n, logIndex: 0 })
            ]
          }
        }), { status: 200 });
      }
    }
    throw new Error(`Unexpected RPC call: ${url} ${req.method}`);
  };

  const env = {
    RENDER: 'true',
    LIVE_VERIFY_ENABLED: 'true',
    ETHEREUM_RPC_URL: 'https://eth-mock.rpc.example',
    PAXIOM_SIGNING_PRIVATE_KEY_PEM: paxiomKey.privateKeyPem,
    PAXIOM_KEY_ID: paxiomKey.keyId
  };

  await withServer({ env, fetchImpl: rpcMock }, async (base) => {
    // 1. GET /version exposes multiStablecoinSettlement & supportedSettlementAssets
    const verBody = await (await fetch(`${base}/version`)).json();
    assert.equal(verBody.capabilities.multiStablecoinSettlement, true);
    assert.equal(verBody.capabilities.routedPermit2Settlement, true);
    assert.deepEqual(
      verBody.supportedSettlementAssets['eip155:1'],
      ['USDC', 'USDT', 'EURC', 'PYUSD', 'DAI', 'USDS', 'RLUSD', 'USDe', 'GHO']
    );

    // 2. Ethereum USDT routed settlement upgrades to verified + mints offline-verifiable counterAttestedReceipt!
    const { receipt: usdtRcpt } = issueReceipt({
      privateKey: sellerKey.privateKeyPem,
      issuer: { name: 'ETH USDT Seller', keyId: sellerKey.keyId, payTo: PAY_TO },
      service: { name: 'eth-usdt', resource: 'https://api.seller.example/v1/usdt', method: 'POST' },
      payment: {
        scheme: 'exact',
        network: 'eip155:1',
        asset: 'USDT',
        amountAtomic: '2000000',
        amountDisplay: '2.00 USDT',
        payer: PAYER,
        payTo: PAY_TO,
        settlement: { status: 'claimed_not_checked', transactionHash: TX_USDT_ROUTED }
      },
      output
    });

    const usdtRes = await fetch(`${base}/v1/receipt/verify-live`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ receipt: usdtRcpt, output, expectedPayTo: PAY_TO, expectedPayer: PAYER })
    });
    assert.equal(usdtRes.status, 200);
    const usdtJson = await usdtRes.json();
    assert.equal(usdtJson.valid, true, usdtJson.summary);
    assert.equal(usdtJson.trustState, 'verified');
    assert.equal(usdtJson.onchainSettlement.tokenSymbol, 'USDT');
    assert.equal(usdtJson.onchainSettlement.settlementTopology, 'routed_settlement');
    assert.ok(usdtJson.counterAttestedReceipt);

    const offlineCounter = verifyReceipt(usdtJson.counterAttestedReceipt, {
      output,
      trustedVerifierPublicKeys: [paxiomKey.publicKey]
    });
    assert.equal(offlineCounter.valid, true);
    assert.equal(offlineCounter.trustState, 'verified');

    // 3. Ethereum 18-decimal DAI with CAIP-19 asset upgrades to verified!
    const { receipt: daiRcpt } = issueReceipt({
      privateKey: sellerKey.privateKeyPem,
      issuer: { name: 'ETH DAI Seller', keyId: sellerKey.keyId, payTo: PAY_TO },
      service: { name: 'eth-dai', resource: 'https://api.seller.example/v1/dai', method: 'POST' },
      payment: {
        scheme: 'exact',
        network: 'eip155:1',
        asset: `eip155:1/erc20:${daiAddr}`,
        amountAtomic: (5n * (10n ** 18n)).toString(),
        amountDisplay: '5 DAI',
        payer: PAYER,
        payTo: PAY_TO,
        settlement: { status: 'claimed_not_checked', transactionHash: TX_DAI_18DEC }
      },
      output
    });
    const daiJson = await (await fetch(`${base}/v1/receipt/verify-live`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ receipt: daiRcpt, output, expectedPayTo: PAY_TO })
    })).json();
    assert.equal(daiJson.valid, true, daiJson.summary);
    assert.equal(daiJson.trustState, 'verified');
    assert.equal(daiJson.onchainSettlement.tokenSymbol, 'DAI');
    assert.equal(daiJson.onchainSettlement.tokenDecimals, 18);

    // 4. Unpinned unknown ERC-20 stays at settlement_claimed_not_checked, then upgrades when caller pins trustedToken!
    const { receipt: customRcpt } = issueReceipt({
      privateKey: sellerKey.privateKeyPem,
      issuer: { name: 'Custom Token Seller', keyId: sellerKey.keyId, payTo: PAY_TO },
      service: { name: 'eth-custom', resource: 'https://api.seller.example/v1/custom', method: 'POST' },
      payment: {
        scheme: 'exact',
        network: 'eip155:1',
        asset: customToken,
        amountAtomic: '750000',
        amountDisplay: '0.75',
        payer: PAYER,
        payTo: PAY_TO,
        settlement: { status: 'claimed_not_checked', transactionHash: TX_CUSTOM_PINNED }
      },
      output
    });

    const unpinnedJson = await (await fetch(`${base}/v1/receipt/verify-live`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ receipt: customRcpt, output, expectedPayTo: PAY_TO })
    })).json();
    assert.equal(unpinnedJson.valid, false);
    assert.equal(unpinnedJson.trustState, 'settlement_claimed_not_checked');
    assert.equal(unpinnedJson.onchainSettlement.reason, 'unpinned_erc20_asset');

    const pinnedJson = await (await fetch(`${base}/v1/receipt/verify-live`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        receipt: customRcpt,
        output,
        expectedPayTo: PAY_TO,
        trustedToken: { address: customToken, symbol: 'LCXUSD', decimals: 6 }
      })
    })).json();
    assert.equal(pinnedJson.valid, true, pinnedJson.summary);
    assert.equal(pinnedJson.trustState, 'verified');
    assert.equal(pinnedJson.onchainSettlement.tokenSymbol, 'LCXUSD');
  });
});

test('POST /v1/x402/preflight approves canonical Ethereum USDT (6-dec) and DAI (18-dec) without false decimal_scale_bomb or non_canonical_usdc_asset blocks', async () => {
  const paxiomKey = generateReceiptKeyPair({ keyId: 'paxiom-pf-k1' });
  const sellerKey = generateReceiptKeyPair({ keyId: 'seller-pf-k1' });
  const usdtAddr = findCanonicalEvmToken('eip155:1', 'USDT').address;
  const daiAddr = findCanonicalEvmToken('eip155:1', 'DAI').address;
  const publicDns = async () => [{ address: '93.184.216.34', family: 4 }];

  const mockFetch = async (url) => {
    if (url.endsWith('/.well-known/x402-keys.json')) {
      return new Response(JSON.stringify({
        version: 'x402-keys.v1',
        keys: [{ keyId: sellerKey.keyId, algorithm: 'ed25519', publicKey: sellerKey.publicKey }]
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (url.endsWith('/.well-known/x402.json') || url.endsWith('/.well-known/paxiom-keys.json')) {
      return new Response('not found', { status: 404 });
    }
    if (url === 'https://eth-usdt.seller.example/v1/query') {
      return new Response(JSON.stringify({
        x402Version: 2,
        accepts: [{
          scheme: 'exact',
          network: 'eip155:1',
          asset: usdtAddr,
          payTo: PAY_TO,
          amount: '50000' // $0.05 USDT (no EIP-3009 extra needed!)
        }],
        extensions: { 'delivery-receipt': { info: { receiptVersion: 'paxiom.receipt.v0' } } }
      }), {
        status: 402,
        headers: {
          'content-type': 'application/json',
          'access-control-expose-headers': 'PAYMENT-REQUIRED, Payment-Receipt'
        }
      });
    }
    if (url === 'https://eth-dai.seller.example/v1/query') {
      return new Response(JSON.stringify({
        x402Version: 2,
        accepts: [{
          scheme: 'exact',
          network: 'eip155:1',
          asset: daiAddr,
          payTo: PAY_TO,
          amount: '50000000000000000' // $0.05 DAI (5 * 10^16 atomic, 18-dec)
        }],
        extensions: { 'delivery-receipt': { info: { receiptVersion: 'paxiom.receipt.v0' } } }
      }), {
        status: 402,
        headers: {
          'content-type': 'application/json',
          'access-control-expose-headers': 'PAYMENT-REQUIRED, Payment-Receipt'
        }
      });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const env = {
    RENDER: 'true',
    LIVE_VERIFY_ENABLED: 'true',
    PAXIOM_SIGNING_PRIVATE_KEY_PEM: paxiomKey.privateKeyPem,
    PAXIOM_KEY_ID: paxiomKey.keyId
  };

  await withServer({ env, fetchImpl: mockFetch, lookupImpl: publicDns }, async (base) => {
    const usdtPf = await (await fetch(`${base}/v1/x402/preflight`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'https://eth-usdt.seller.example/v1/query', expectedNetwork: 'eip155:1' })
    })).json();
    assert.equal(usdtPf.verdict, 'proceed', JSON.stringify(usdtPf.findings));
    assert.equal(usdtPf.riskLevel, 'low');
    assert.equal(usdtPf.selectedQuote.canonicalUsdc, false);
    assert.equal(usdtPf.selectedQuote.canonicalStablecoin, true);
    assert.equal(usdtPf.selectedQuote.assetSymbol, 'USDT');
    assert.equal(usdtPf.checks.canonicalStablecoinAsset, 'pass');
    assert.equal(usdtPf.checks.eip712Domain, 'not_required_non_eip3009');

    const daiPf = await (await fetch(`${base}/v1/x402/preflight`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'https://eth-dai.seller.example/v1/query', expectedNetwork: 'eip155:1' })
    })).json();
    assert.equal(daiPf.verdict, 'proceed', JSON.stringify(daiPf.findings));
    assert.equal(daiPf.riskLevel, 'low');
    assert.equal(daiPf.selectedQuote.canonicalStablecoin, true);
    assert.equal(daiPf.selectedQuote.assetSymbol, 'DAI');
    assert.equal(daiPf.selectedQuote.assetDecimals, 18);
  });
});

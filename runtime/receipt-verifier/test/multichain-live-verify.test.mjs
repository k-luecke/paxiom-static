import assert from 'node:assert/strict';
import test from 'node:test';

import {
  generateReceiptKeyPair,
  issueReceipt,
  verifyReceipt,
  CANONICAL_USDC_BY_NETWORK,
  ERC20_TRANSFER_TOPIC0
} from '../../../standards/receipts/v0/src/index.mjs';
import { createServer } from '../server.mjs';
import { SUPPORTED_SETTLEMENT_CAIP2_NETWORKS } from '../onchain-settlement.mjs';

const PAYER = '0x5f9C874edd2182AAE20A718738661a7aE05C4353';
const PAY_TO = '0xc2afB91833f4dE19542A025872C6085cC29185eB';
const TX_HASH = '0xa26bf3188c653e669f64affdc982e63b2357d9d52f8a574f2b8e8e9c068cae57';

function topicAddr(addr) {
  return '0x' + '0'.repeat(24) + addr.slice(2).toLowerCase();
}

function hexU256(n) {
  return '0x' + BigInt(n).toString(16).padStart(64, '0');
}

test('POST /v1/receipt/verify-live & POST /v1/receipt/verify support Ethereum Mainnet (eip155:1), Sepolia (eip155:11155111), Arbitrum, Optimism, and Polygon', async () => {
  const verifierKey = generateReceiptKeyPair({ keyId: 'paxiom-verifier-k1' });
  const sellerKey = generateReceiptKeyPair({ keyId: 'seller-k1' });

  const rpcToCaip2 = {
    'https://eth.mock': 'eip155:1',
    'https://eth-sep.mock': 'eip155:11155111',
    'https://arb.mock': 'eip155:42161',
    'https://arb-sep.mock': 'eip155:421614',
    'https://op.mock': 'eip155:10',
    'https://poly.mock': 'eip155:137',
    'https://base.mock': 'eip155:8453',
    'https://base-sep.mock': 'eip155:84532'
  };

  const mockFetch = async (url, init) => {
    const caip2 = rpcToCaip2[String(url)];
    assert.ok(caip2, `Unexpected RPC URL: ${url}`);
    const req = JSON.parse(init.body);
    if (req.method === 'eth_blockNumber') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: req.id, result: '0x1499705' }), { status: 200 });
    }
    if (req.method === 'eth_getTransactionReceipt') {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: req.id,
          result: {
            transactionHash: TX_HASH,
            status: '0x1',
            blockNumber: '0x1499700',
            logs: [
              {
                address: CANONICAL_USDC_BY_NETWORK[caip2],
                topics: [ERC20_TRANSFER_TOPIC0, topicAddr(PAYER), topicAddr(PAY_TO)],
                data: hexU256(25000n)
              }
            ]
          }
        }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: req.id, result: null }), { status: 200 });
  };

  const server = createServer({
    env: {
      LIVE_VERIFY_ENABLED: 'true',
      PAXIOM_SIGNING_PRIVATE_KEY_PEM: verifierKey.privateKeyPem,
      PAXIOM_SIGNING_KEY_ID: verifierKey.keyId,
      ETHEREUM_RPC_URL: 'https://eth.mock',
      ETHEREUM_SEPOLIA_RPC_URL: 'https://eth-sep.mock',
      ARBITRUM_RPC_URL: 'https://arb.mock',
      ARBITRUM_SEPOLIA_RPC_URL: 'https://arb-sep.mock',
      OPTIMISM_RPC_URL: 'https://op.mock',
      POLYGON_RPC_URL: 'https://poly.mock',
      BASE_RPC_URL: 'https://base.mock',
      BASE_SEPOLIA_RPC_URL: 'https://base-sep.mock'
    },
    fetchImpl: mockFetch
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const verJson = await fetch(`${base}/version`).then((r) => r.json());
    assert.equal(verJson.capabilities.firstPartyWalletTxVerification, true);
    assert.deepEqual(verJson.supportedSettlementNetworks, [...SUPPORTED_SETTLEMENT_CAIP2_NETWORKS]);

    for (const [netAlias, expectedCaip2] of [
      ['ethereum', 'eip155:1'],
      ['eip155:1', 'eip155:1'],
      ['sepolia', 'eip155:11155111'],
      ['eip155:11155111', 'eip155:11155111'],
      ['arbitrum', 'eip155:42161'],
      ['optimism', 'eip155:10'],
      ['polygon', 'eip155:137']
    ]) {
      const output = { chain: netAlias, ok: true };
      const { receipt } = issueReceipt({
        privateKey: sellerKey.privateKeyPem,
        issuer: { name: 'MultiChain Seller', keyId: sellerKey.keyId, payTo: PAY_TO },
        service: { name: 'mc-svc', resource: 'https://api.seller.example/v1/data', method: 'POST' },
        payment: {
          scheme: 'exact',
          network: netAlias,
          asset: 'USDC',
          amountAtomic: '25000',
          amountDisplay: '0.025 USDC',
          payer: PAYER,
          payTo: PAY_TO,
          settlement: { status: 'claimed_not_checked', transactionHash: TX_HASH }
        },
        output
      });

      const liveRes = await fetch(`${base}/v1/receipt/verify-live`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          receipt,
          output,
          expectedPayTo: PAY_TO,
          expectedPayer: PAYER
        })
      });
      assert.equal(liveRes.status, 200);
      const liveBody = await liveRes.json();
      assert.equal(liveBody.valid, true, liveBody.summary);
      assert.equal(liveBody.trustState, 'verified');
      assert.equal(liveBody.onchainSettlement.network, expectedCaip2);
      assert.ok(liveBody.counterAttestedReceipt, 'Expected counter-attested receipt');

      // Counter-attested receipt verifies offline with trustedVerifierPublicKeys
      const counterOffline = verifyReceipt(liveBody.counterAttestedReceipt, {
        output,
        trustedVerifierPublicKeys: [verifierKey.publicKey]
      });
      assert.equal(counterOffline.valid, true);
      assert.equal(counterOffline.trustState, 'verified');
    }

    // Offline HTTP /v1/receipt/verify also accepts trustedTxReceipt for Ethereum eip155:1
    const output = { offlineWallet: true };
    const { receipt: ethRcpt } = issueReceipt({
      privateKey: sellerKey.privateKeyPem,
      issuer: { name: 'Eth Seller', keyId: sellerKey.keyId, payTo: PAY_TO },
      service: { name: 'eth-svc', resource: 'https://api.seller.example/v1/data', method: 'GET' },
      payment: {
        scheme: 'exact',
        network: 'eip155:1',
        asset: 'USDC',
        amountAtomic: '25000',
        amountDisplay: '0.025 USDC',
        payer: PAYER,
        payTo: PAY_TO,
        settlement: { status: 'claimed_not_checked', transactionHash: TX_HASH }
      },
      output
    });
    const offRes = await fetch(`${base}/v1/receipt/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        receipt: ethRcpt,
        output,
        expectedPayTo: PAY_TO,
        expectedPayer: PAYER,
        trustedTxReceipt: {
          transactionHash: TX_HASH,
          status: '0x1',
          blockNumber: '0x1499700',
          logs: [
            {
              address: CANONICAL_USDC_BY_NETWORK['eip155:1'],
              topics: [ERC20_TRANSFER_TOPIC0, topicAddr(PAYER), topicAddr(PAY_TO)],
              data: hexU256(25000n)
            }
          ]
        }
      })
    }).then((r) => r.json());
    assert.equal(offRes.valid, true);
    assert.equal(offRes.trustState, 'verified');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

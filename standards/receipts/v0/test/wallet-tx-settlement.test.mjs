import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';

import {
  generateReceiptKeyPair,
  issueReceipt,
  verifyReceipt,
  verifyWalletTxReceiptSync,
  verifyReceiptLive,
  ERC20_TRANSFER_TOPIC0,
  CANONICAL_USDC_BY_NETWORK
} from '../src/index.mjs';
import {
  verifyReceipt as verifyReceiptWeb,
  verifyReceiptLive as verifyReceiptLiveWeb
} from '../src/web.mjs';

if (!globalThis.crypto) {
  globalThis.crypto = crypto.webcrypto;
}

const require = createRequire(import.meta.url);
const cjsReceipts = require('../cjs/index.cjs');

const PAYER = '0x5f9C874edd2182AAE20A718738661a7aE05C4353';
const PAY_TO = '0xc2afB91833f4dE19542A025872C6085cC29185eB';
const TX_HASH = '0xa26bf3188c653e669f64affdc982e63b2357d9d52f8a574f2b8e8e9c068cae57';

function padTopicAddress(addr) {
  return '0x' + '0'.repeat(24) + addr.slice(2).toLowerCase();
}

function padHexUint256(n) {
  return '0x' + BigInt(n).toString(16).padStart(64, '0');
}

function buildMockTxReceipt({
  txHash = TX_HASH,
  status = '0x1',
  tokenAddress = CANONICAL_USDC_BY_NETWORK['eip155:1'],
  from = PAYER,
  to = PAY_TO,
  amountAtomic = 50000n,
  blockNumber = '0x1499700',
  removed = false
} = {}) {
  return {
    transactionHash: txHash,
    status,
    blockNumber,
    blockHash: '0x' + 'b'.repeat(64),
    logs: [
      {
        address: tokenAddress,
        topics: [ERC20_TRANSFER_TOPIC0, padTopicAddress(from), padTopicAddress(to)],
        data: padHexUint256(amountAtomic),
        removed
      }
    ]
  };
}

test('First-party paying wallet trustedTxReceipt upgrades Ethereum (eip155:1) & Sepolia (eip155:11155111) receipts across ESM, WebCrypto, and CommonJS', async () => {
  const sellerKeys = generateReceiptKeyPair({ keyId: 'seller-eth-k1' });
  const output = { answer: 42, status: 'delivered' };

  for (const [networkInput, expectedCaip2] of [
    ['eip155:1', 'eip155:1'],
    ['ethereum', 'eip155:1'],
    ['eip155:11155111', 'eip155:11155111'],
    ['eip155:42161', 'eip155:42161'],
    ['eip155:10', 'eip155:10'],
    ['eip155:137', 'eip155:137']
  ]) {
    const { receipt } = issueReceipt({
      privateKey: sellerKeys.privateKeyPem,
      issuer: { name: 'Ethereum x402 API', keyId: sellerKeys.keyId, payTo: PAY_TO },
      service: { name: 'eth-intel', resource: 'https://api.seller.example/v1/query', method: 'POST' },
      payment: {
        scheme: 'exact',
        network: networkInput,
        asset: 'USDC',
        amountAtomic: '50000',
        amountDisplay: '0.05 USDC',
        payer: PAYER,
        payTo: PAY_TO,
        settlement: { status: 'claimed_not_checked', transactionHash: TX_HASH }
      },
      output
    });

    // Without trustedTxReceipt -> stays at settlement_claimed_not_checked
    const unchecked = verifyReceipt(receipt, {
      output,
      expectedIssuerPublicKeys: [sellerKeys.publicKey],
      expectedPayTo: PAY_TO,
      expectedPayer: PAYER
    });
    assert.equal(unchecked.valid, false);
    assert.equal(unchecked.trustState, 'settlement_claimed_not_checked');

    const txReceipt = buildMockTxReceipt({
      tokenAddress: CANONICAL_USDC_BY_NETWORK[expectedCaip2]
    });

    // 1. ESM verifyReceipt
    const esmRes = verifyReceipt(receipt, {
      output,
      expectedIssuerPublicKeys: [sellerKeys.publicKey],
      expectedPayTo: PAY_TO,
      expectedPayer: PAYER,
      trustedTxReceipt: txReceipt
    });
    assert.equal(esmRes.valid, true, esmRes.summary);
    assert.equal(esmRes.trustState, 'verified');
    assert.equal(esmRes.checks.settlement, 'verified_settled');
    assert.match(esmRes.summary, /caller txReceipt/);

    // 2. Pure WebCrypto (@paxiom/receipts/web — browser extension path)
    const webRes = await verifyReceiptWeb(receipt, {
      output,
      expectedIssuerPublicKeys: [sellerKeys.publicKey],
      expectedPayTo: PAY_TO,
      expectedPayer: PAYER,
      trustedTxReceipt: txReceipt
    });
    assert.equal(webRes.valid, true, webRes.summary);
    assert.equal(webRes.trustState, 'verified');
    assert.equal(webRes.checks.settlement, 'verified_settled');

    // 3. CommonJS require('@paxiom/receipts')
    const cjsRes = cjsReceipts.verifyReceipt(receipt, {
      output,
      expectedIssuerPublicKeys: [sellerKeys.publicKey],
      expectedPayTo: PAY_TO,
      expectedPayer: PAYER,
      trustedTxReceipt: txReceipt
    });
    assert.equal(cjsRes.valid, true);
    assert.equal(cjsRes.trustState, 'verified');
  }
});

test('verifyWalletTxReceiptSync rejects reverted txs, txHash mismatch, spoofed token, underpayment, wrong recipient/payer, removed logs, and insufficient confirmations', async () => {
  const sellerKeys = generateReceiptKeyPair({ keyId: 'seller-neg-k1' });
  const output = { ok: true };
  const { receipt } = issueReceipt({
    privateKey: sellerKeys.privateKeyPem,
    issuer: { name: 'Ethereum x402 API', keyId: sellerKeys.keyId, payTo: PAY_TO },
    service: { name: 'eth-intel', resource: 'https://api.seller.example/v1/query', method: 'POST' },
    payment: {
      scheme: 'exact',
      network: 'eip155:1',
      asset: 'USDC',
      amountAtomic: '50000',
      amountDisplay: '0.05 USDC',
      payer: PAYER,
      payTo: PAY_TO,
      settlement: { status: 'claimed_not_checked', transactionHash: TX_HASH }
    },
    output
  });

  // 1. Reverted status 0x0 -> settlement_failed
  const rev = verifyReceipt(receipt, {
    output,
    trustedTxReceipt: buildMockTxReceipt({ status: '0x0' })
  });
  assert.equal(rev.valid, false);
  assert.equal(rev.trustState, 'settlement_failed');
  assert.equal(rev.checks.settlement, 'failed_onchain_check');

  // 2. Wrong transactionHash -> settlement_failed
  const wrongTx = verifyReceipt(receipt, {
    output,
    trustedTxReceipt: buildMockTxReceipt({ txHash: '0x' + '1'.repeat(64) })
  });
  assert.equal(wrongTx.trustState, 'settlement_failed');

  // 3. Spoofed ERC-20 token contract -> settlement_failed
  const spoofTok = verifyReceipt(receipt, {
    output,
    trustedTxReceipt: buildMockTxReceipt({ tokenAddress: '0x1111111111111111111111111111111111111111' })
  });
  assert.equal(spoofTok.trustState, 'settlement_failed');

  // 4. Underpaid Transfer (< 50000) -> settlement_failed
  const underpaid = verifyReceipt(receipt, {
    output,
    trustedTxReceipt: buildMockTxReceipt({ amountAtomic: 49999n })
  });
  assert.equal(underpaid.trustState, 'settlement_failed');

  // 5. Wrong recipient (payTo) -> settlement_failed
  const wrongTo = verifyReceipt(receipt, {
    output,
    trustedTxReceipt: buildMockTxReceipt({ to: '0x2222222222222222222222222222222222222222' })
  });
  assert.equal(wrongTo.trustState, 'settlement_failed');

  // 6. Wrong payer -> settlement_failed
  const wrongFrom = verifyReceipt(receipt, {
    output,
    expectedPayer: PAYER,
    trustedTxReceipt: buildMockTxReceipt({ from: '0x3333333333333333333333333333333333333333' })
  });
  assert.equal(wrongFrom.trustState, 'settlement_failed');

  // 7. Reorged/removed log -> settlement_failed
  const removedLog = verifyReceipt(receipt, {
    output,
    trustedTxReceipt: buildMockTxReceipt({ removed: true })
  });
  assert.equal(removedLog.trustState, 'settlement_failed');

  // 8. Confirmation depth check
  const shallow = verifyReceipt(receipt, {
    output,
    minConfirmations: 3,
    latestBlockNumber: '0x1499701', // only 2 confirmations (0x1499701 - 0x1499700 + 1 = 2)
    trustedTxReceipt: buildMockTxReceipt({ blockNumber: '0x1499700' })
  });
  assert.equal(shallow.valid, false);
  assert.equal(shallow.trustState, 'settlement_claimed_not_checked');

  const deep = verifyReceipt(receipt, {
    output,
    minConfirmations: 3,
    latestBlockNumber: '0x1499702', // 3 confirmations
    trustedTxReceipt: buildMockTxReceipt({ blockNumber: '0x1499700' })
  });
  assert.equal(deep.valid, true);
  assert.equal(deep.trustState, 'verified');

  // 9. Custom EVM chain via trustedTokenAddress
  const customToken = '0x4444444444444444444444444444444444444444';
  const { receipt: customNetReceipt } = issueReceipt({
    privateKey: sellerKeys.privateKeyPem,
    issuer: { name: 'Custom Chain Seller', keyId: sellerKeys.keyId, payTo: PAY_TO },
    service: { name: 'custom-intel', resource: 'https://api.seller.example/v1/query', method: 'POST' },
    payment: {
      scheme: 'exact',
      network: 'eip155:59144', // Linea
      asset: customToken,
      amountAtomic: '10000',
      amountDisplay: '0.01 USDC',
      payer: PAYER,
      payTo: PAY_TO,
      settlement: { status: 'claimed_not_checked', transactionHash: TX_HASH }
    },
    output
  });
  const directEval = verifyWalletTxReceiptSync(
    customNetReceipt,
    buildMockTxReceipt({ tokenAddress: customToken, amountAtomic: 10000n }),
    { trustedTokenAddress: customToken, expectedPayTo: PAY_TO, expectedPayer: PAYER }
  );
  assert.equal(directEval.verified, true);
  assert.equal(directEval.matchedTransfer.tokenAddress, customToken);
});

test('verifyReceiptLive forwards expectedPayer and includeSettlementProof in both Node client and WebCrypto client', async () => {
  const sellerKeys = generateReceiptKeyPair({ keyId: 'seller-live-k1' });
  const { receipt } = issueReceipt({
    privateKey: sellerKeys.privateKeyPem,
    issuer: { name: 'Seller', keyId: sellerKeys.keyId, payTo: PAY_TO },
    service: { name: 'svc', resource: 'https://api.seller.example/v1/q', method: 'GET' },
    payment: {
      scheme: 'exact',
      network: 'eip155:1',
      asset: 'USDC',
      amountAtomic: '1000',
      amountDisplay: '0.001 USDC',
      payer: PAYER,
      payTo: PAY_TO,
      settlement: { status: 'claimed_not_checked', transactionHash: TX_HASH }
    },
    output: { ok: true }
  });

  for (const fn of [verifyReceiptLive, verifyReceiptLiveWeb]) {
    let capturedBody = null;
    const mockFetch = async (_url, init) => {
      capturedBody = JSON.parse(init.body);
      return new Response(
        JSON.stringify({ valid: true, trustState: 'verified', checks: { settlement: 'verified_settled' } }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    };
    const res = await fn(receipt, {
      baseUrl: 'https://api.paxiom.org',
      expectedPayTo: PAY_TO,
      expectedPayer: PAYER,
      includeSettlementProof: true,
      fetchImpl: mockFetch
    });
    assert.equal(res.ok, true);
    assert.equal(capturedBody.expectedPayTo, PAY_TO);
    assert.equal(capturedBody.expectedPayer, PAYER);
    assert.equal(capturedBody.includeSettlementProof, true);
  }
});

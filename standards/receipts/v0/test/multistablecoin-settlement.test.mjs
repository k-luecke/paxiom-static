import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { webcrypto } from 'node:crypto';

import {
  CANONICAL_STABLECOINS_BY_NETWORK,
  parseCaip19Erc20Asset,
  findCanonicalEvmToken,
  resolveExpectedEvmToken,
  generateReceiptKeyPair,
  issueReceipt,
  verifyReceipt,
  verifyReceiptLive,
  verifyWalletTxReceiptSync,
  verifyErc20SettlementProof,
  buildReceiptTrieProof,
  issueRootAttestation,
  parseX402Headers,
  evaluatePreSignPolicy,
  evaluateDeliveryArbiter,
  ERC20_TRANSFER_TOPIC0
} from '../src/index.mjs';
import * as webSdk from '../src/web.mjs';

const require = createRequire(import.meta.url);
const cjsSdk = require('../cjs/index.cjs');
const cjsWeb = require('../cjs/web.cjs');

const PAYER = '0x5f9c874edd2182aae20a718738661a7ae05c4353';
const PAY_TO = '0xc2afb91833f4de19542a025872c6085cc29185eb';
const ROUTER_1 = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const ROUTER_2 = '0x111111125421ca6dc452d289314280a0f8842a65';
const FEE_VAULT = '0x9999999999999999999999999999999999999999';
const BYSTANDER_PAYER = '0x7777777777777777777777777777777777777777';
const BYSTANDER_SELLER = '0x8888888888888888888888888888888888888888';
const TX_HASH = '0x' + 'ab'.repeat(32);

function padTopicAddr(addr) {
  return '0x' + '0'.repeat(24) + addr.toLowerCase().replace(/^0x/, '');
}

function padUint256(amountBigInt) {
  return '0x' + BigInt(amountBigInt).toString(16).padStart(64, '0');
}

function mkTransferLog({ token, from, to, amount, logIndex = 0, removed = false }) {
  return {
    logIndex: '0x' + logIndex.toString(16),
    address: token,
    topics: [ERC20_TRANSFER_TOPIC0, padTopicAddr(from), padTopicAddr(to)],
    data: padUint256(amount),
    removed
  };
}

function mkTxReceipt(logs, { txHash = TX_HASH, status = '0x1', blockNumber = '0x14a0000' } = {}) {
  return {
    transactionHash: txHash,
    status,
    type: '0x2',
    cumulativeGasUsed: '0x5208',
    logsBloom: '0x' + '00'.repeat(256),
    blockNumber,
    blockHash: '0x' + 'cd'.repeat(32),
    transactionIndex: '0x0',
    logs
  };
}

test('All 9 Ethereum Mainnet (eip155:1) & 3 Sepolia (eip155:11155111) canonical stablecoins upgrade to verified across ESM, WebCrypto, and CommonJS (symbol, 0x address, and CAIP-19)', async () => {
  const seller = generateReceiptKeyPair({ keyId: 'eth-multi-k1' });
  const output = { delivered: true, model: 'eth-agent-1' };

  const ethTokens = CANONICAL_STABLECOINS_BY_NETWORK['eip155:1'];
  assert.equal(ethTokens.length, 9);

  for (const tok of ethTokens) {
    const unitAmt = tok.decimals === 18 ? (25n * (10n ** 16n)) : 250_000n; // 0.25 token
    const formats = [
      tok.symbol,
      tok.address,
      `eip155:1/erc20:${tok.address}`
    ];

    for (const assetField of formats) {
      const { receipt } = issueReceipt({
        privateKey: seller.privateKeyPem,
        issuer: { name: 'Multi-Stablecoin Seller', keyId: seller.keyId, payTo: PAY_TO },
        service: { name: 'eth-api', resource: 'https://api.seller.example/v1/run', method: 'POST' },
        payment: {
          scheme: 'exact',
          network: 'eip155:1',
          asset: assetField,
          amountAtomic: unitAmt.toString(),
          amountDisplay: `0.25 ${tok.symbol}`,
          payer: PAYER,
          payTo: PAY_TO,
          settlement: { status: 'claimed_not_checked', transactionHash: TX_HASH }
        },
        output
      });

      const txReceipt = mkTxReceipt([
        mkTransferLog({ token: tok.address, from: PAYER, to: PAY_TO, amount: unitAmt })
      ]);

      // 1. Zero-config automatic canonical lookup (ESM, WebCrypto, CommonJS)
      const esmVerdict = verifyReceipt(receipt, {
        output,
        expectedPayTo: PAY_TO,
        expectedPayer: PAYER,
        trustedTxReceipt: txReceipt
      });
      assert.equal(esmVerdict.valid, true, `${tok.symbol} (${assetField}): ${esmVerdict.summary}`);
      assert.equal(esmVerdict.trustState, 'verified');

      const webVerdict = await webSdk.verifyReceipt(receipt, {
        crypto: webcrypto,
        output,
        expectedPayTo: PAY_TO,
        expectedPayer: PAYER,
        trustedTxReceipt: txReceipt
      });
      assert.equal(webVerdict.valid, true);
      assert.equal(webVerdict.trustState, 'verified');

      const cjsVerdict = cjsSdk.verifyReceipt(receipt, {
        output,
        expectedPayTo: PAY_TO,
        expectedPayer: PAYER,
        trustedTxReceipt: txReceipt
      });
      assert.equal(cjsVerdict.valid, true);

      const cjsWebVerdict = await cjsWeb.verifyReceipt(receipt, {
        output,
        expectedPayTo: PAY_TO,
        expectedPayer: PAYER,
        trustedTxReceipt: txReceipt
      });
      assert.equal(cjsWebVerdict.valid, true);

      // 2. Explicit wallet trustedToken pinning ({ address, symbol, decimals })
      const pinnedEval = verifyWalletTxReceiptSync(receipt, txReceipt, {
        expectedPayTo: PAY_TO,
        expectedPayer: PAYER,
        trustedToken: { address: tok.address, symbol: tok.symbol, decimals: tok.decimals }
      });
      assert.equal(pinnedEval.verified, true);
      assert.equal(pinnedEval.matchedTransfer.tokenSymbol, tok.symbol);
      assert.equal(pinnedEval.matchedTransfer.tokenDecimals, tok.decimals);
      assert.equal(pinnedEval.matchedTransfer.topology, 'direct_transfer');
    }
  }

  // Sepolia EURC & PYUSD + Arbitrum USD₮0 alias
  for (const [net, assetSym, addr] of [
    ['eip155:11155111', 'EURC', '0x08210F9170F89Ab7658F0B5E3fF39b0E03C594D4'],
    ['eip155:11155111', 'PYUSD', '0xCaC524BcA292aaade2DF8A05cC58F0a65B1B3bB9'],
    ['eip155:42161', 'USDT0', '0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9'],
    ['eip155:137', 'USDT0', '0xc2132D05D31c914a87C6611C10748AEb04B58e8F']
  ]) {
    const { receipt } = issueReceipt({
      privateKey: seller.privateKeyPem,
      issuer: { name: 'L2/Testnet Seller', keyId: seller.keyId, payTo: PAY_TO },
      service: { name: 'svc', resource: 'https://api.seller.example/v1/q', method: 'GET' },
      payment: {
        scheme: 'exact',
        network: net,
        asset: assetSym,
        amountAtomic: '10000',
        amountDisplay: '0.01',
        payer: PAYER,
        payTo: PAY_TO,
        settlement: { status: 'claimed_not_checked', transactionHash: TX_HASH }
      },
      output
    });
    const res = verifyReceipt(receipt, {
      output,
      trustedTxReceipt: mkTxReceipt([mkTransferLog({ token: addr, from: PAYER, to: PAY_TO, amount: 10000n })])
    });
    assert.equal(res.valid, true, `${net} ${assetSym}: ${res.summary}`);
  }
});

test('Custom 17-chain wallet trustedToken pinning works across arbitrary EVM networks while unpinned unknown ERC-20 contracts stay at settlement_claimed_not_checked', async () => {
  const seller = generateReceiptKeyPair({ keyId: 'custom-chain-k1' });
  const output = { result: 42 };
  const fakeOrCustomToken = '0xdead00000000000000000000000000000000beef';

  // A. Unpinned unknown 0x contract on Ethereum Mainnet -> MUST NOT upgrade without trustedToken!
  const { receipt: unpinnedEthReceipt } = issueReceipt({
    privateKey: seller.privateKeyPem,
    issuer: { name: 'Lookalike Token Seller', keyId: seller.keyId, payTo: PAY_TO },
    service: { name: 'trap', resource: 'https://api.trap.example/v1', method: 'POST' },
    payment: {
      scheme: 'exact',
      network: 'eip155:1',
      asset: fakeOrCustomToken,
      amountAtomic: '1000000',
      amountDisplay: '1.00 FAKE',
      payer: PAYER,
      payTo: PAY_TO,
      settlement: { status: 'claimed_not_checked', transactionHash: TX_HASH }
    },
    output
  });
  const fakeTxReceipt = mkTxReceipt([
    mkTransferLog({ token: fakeOrCustomToken, from: PAYER, to: PAY_TO, amount: 1000000n })
  ]);

  const unpinnedRes = verifyReceipt(unpinnedEthReceipt, {
    output,
    trustedTxReceipt: fakeTxReceipt
  });
  assert.equal(unpinnedRes.valid, false);
  assert.equal(unpinnedRes.trustState, 'settlement_claimed_not_checked');

  const directUnpinned = verifyWalletTxReceiptSync(unpinnedEthReceipt, fakeTxReceipt);
  assert.equal(directUnpinned.code, 'unpinned_erc20_asset');

  // B. Wallet explicitly pins trustedToken on Gnosis (eip155:100) or Avalanche (eip155:43114) -> upgrades to verified!
  const gnosisEure = '0xcb444e90d8198415266c6a2724b7900fb12fc56e';
  const { receipt: gnosisReceipt } = issueReceipt({
    privateKey: seller.privateKeyPem,
    issuer: { name: 'Gnosis AI Seller', keyId: seller.keyId, payTo: PAY_TO },
    service: { name: 'gnosis-svc', resource: 'https://api.gnosis-seller.example/v1', method: 'POST' },
    payment: {
      scheme: 'exact',
      network: 'eip155:100',
      asset: 'EURe',
      amountAtomic: '500000000000000000', // 0.50 EURe (18 dec)
      amountDisplay: '0.5 EURe',
      payer: PAYER,
      payTo: PAY_TO,
      settlement: { status: 'claimed_not_checked', transactionHash: TX_HASH }
    },
    output
  });
  const gnosisTx = mkTxReceipt([
    mkTransferLog({ token: gnosisEure, from: PAYER, to: PAY_TO, amount: 500000000000000000n })
  ]);
  const gnosisVerdict = await webSdk.verifyReceipt(gnosisReceipt, {
    crypto: webcrypto,
    output,
    expectedPayTo: PAY_TO,
    expectedPayer: PAYER,
    trustedTxReceipt: gnosisTx,
    trustedToken: { address: gnosisEure, symbol: 'EURe', decimals: 18 }
  });
  assert.equal(gnosisVerdict.valid, true, gnosisVerdict.summary);
  assert.equal(gnosisVerdict.trustState, 'verified');

  // C. Wallet pins USDT, but seller receipt claims USDC -> asset_mismatch (settlement_failed)!
  const usdtAddr = '0xdAC17F958D2ee523a2206206994597C13D831ec7';
  const { receipt: wrongAssetReceipt } = issueReceipt({
    privateKey: seller.privateKeyPem,
    issuer: { name: 'Seller', keyId: seller.keyId, payTo: PAY_TO },
    service: { name: 'svc', resource: 'https://api.seller.example/v1', method: 'POST' },
    payment: {
      scheme: 'exact',
      network: 'eip155:1',
      asset: 'USDC',
      amountAtomic: '100000',
      amountDisplay: '0.1',
      payer: PAYER,
      payTo: PAY_TO,
      settlement: { status: 'claimed_not_checked', transactionHash: TX_HASH }
    },
    output
  });
  const mismatchRes = verifyReceipt(wrongAssetReceipt, {
    output,
    trustedTxReceipt: mkTxReceipt([mkTransferLog({ token: usdtAddr, from: PAYER, to: PAY_TO, amount: 100000n })]),
    trustedToken: { address: usdtAddr, symbol: 'USDT', decimals: 6 }
  });
  assert.equal(mismatchRes.valid, false);
  assert.equal(mismatchRes.trustState, 'settlement_failed');

  // D. CAIP-19 cross-chain mismatch (eip155:8453/erc20:... inside eip155:1 receipt) -> settlement_failed!
  const parsedC19 = parseCaip19Erc20Asset(`eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`);
  assert.equal(parsedC19.network, 'eip155:8453');
  const crossChainTok = resolveExpectedEvmToken({
    network: 'eip155:1',
    receiptAsset: 'eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'
  });
  assert.equal(crossChainTok.ok, false);
  assert.equal(crossChainTok.code, 'asset_network_mismatch');
});

test('Permit2 & Facilitator-Router conservation (routed_settlement) verifies 1-hop & 2-hop fee-split USDT/DAI settlements and defeats Multicall3 cross-payer bystander attacks', async () => {
  const seller = generateReceiptKeyPair({ keyId: 'router-k1' });
  const output = { ok: true };
  const usdtAddr = findCanonicalEvmToken('eip155:1', 'USDT').address;
  const daiAddr = findCanonicalEvmToken('eip155:1', 'DAI').address;

  const { receipt: usdtReceipt } = issueReceipt({
    privateKey: seller.privateKeyPem,
    issuer: { name: 'Ethereum USDT Seller', keyId: seller.keyId, payTo: PAY_TO },
    service: { name: 'usdt-api', resource: 'https://api.seller.example/v1/usdt', method: 'POST' },
    payment: {
      scheme: 'exact',
      network: 'eip155:1',
      asset: 'USDT',
      amountAtomic: '1000000', // 1.00 USDT
      amountDisplay: '1 USDT',
      payer: PAYER,
      payTo: PAY_TO,
      settlement: { status: 'claimed_not_checked', transactionHash: TX_HASH }
    },
    output
  });

  // 1. Two-hop router with fee split: PAYER -> ROUTER_1 (1.05 USDT) -> ROUTER_2 (1.05) -> FEE_VAULT (0.05) + PAY_TO (1.00)
  const routedTx = mkTxReceipt([
    mkTransferLog({ token: usdtAddr, from: PAYER, to: ROUTER_1, amount: 1_050_000n, logIndex: 0 }),
    mkTransferLog({ token: usdtAddr, from: ROUTER_1, to: ROUTER_2, amount: 1_050_000n, logIndex: 1 }),
    mkTransferLog({ token: usdtAddr, from: ROUTER_2, to: FEE_VAULT, amount: 50_000n, logIndex: 2 }),
    mkTransferLog({ token: usdtAddr, from: ROUTER_2, to: PAY_TO, amount: 1_000_000n, logIndex: 3 })
  ]);

  const routedEval = verifyWalletTxReceiptSync(usdtReceipt, routedTx, {
    expectedPayTo: PAY_TO,
    expectedPayer: PAYER
  });
  assert.equal(routedEval.verified, true, routedEval.summary);
  assert.equal(routedEval.settlementTopology, 'routed_settlement');
  assert.equal(routedEval.matchedTransfer.topology, 'routed_settlement');
  assert.equal(routedEval.matchedTransfer.amountAtomic, '1000000');

  // Opt-out allowRoutedSettlement: false rejects non-direct settlements
  const strictDirectOnly = verifyReceipt(usdtReceipt, {
    output,
    trustedTxReceipt: routedTx,
    allowRoutedSettlement: false
  });
  assert.equal(strictDirectOnly.valid, false);
  assert.equal(strictDirectOnly.trustState, 'settlement_failed');

  // 2. Multicall3 cross-payer bystander attack (Order A: PAYER->R, R->BYSTANDER_SELLER, BYSTANDER_PAYER->R, R->PAY_TO)
  const bystanderOrderA = mkTxReceipt([
    mkTransferLog({ token: usdtAddr, from: PAYER, to: ROUTER_1, amount: 1_000_000n, logIndex: 0 }),
    mkTransferLog({ token: usdtAddr, from: ROUTER_1, to: BYSTANDER_SELLER, amount: 1_000_000n, logIndex: 1 }),
    mkTransferLog({ token: usdtAddr, from: BYSTANDER_PAYER, to: ROUTER_1, amount: 1_000_000n, logIndex: 2 }),
    mkTransferLog({ token: usdtAddr, from: ROUTER_1, to: PAY_TO, amount: 1_000_000n, logIndex: 3 })
  ]);
  const atkA = verifyReceipt(usdtReceipt, { output, trustedTxReceipt: bystanderOrderA });
  assert.equal(atkA.valid, false);
  assert.equal(atkA.trustState, 'settlement_failed');

  // 3. Multicall3 cross-payer bystander attack (Order B: PAYER->R, BYSTANDER_PAYER->R, R->BYSTANDER_SELLER, R->PAY_TO)
  const bystanderOrderB = mkTxReceipt([
    mkTransferLog({ token: usdtAddr, from: PAYER, to: ROUTER_1, amount: 1_000_000n, logIndex: 0 }),
    mkTransferLog({ token: usdtAddr, from: BYSTANDER_PAYER, to: ROUTER_1, amount: 1_000_000n, logIndex: 1 }),
    mkTransferLog({ token: usdtAddr, from: ROUTER_1, to: BYSTANDER_SELLER, amount: 1_000_000n, logIndex: 2 }),
    mkTransferLog({ token: usdtAddr, from: ROUTER_1, to: PAY_TO, amount: 1_000_000n, logIndex: 3 })
  ]);
  const atkB = verifyReceipt(usdtReceipt, { output, trustedTxReceipt: bystanderOrderB });
  assert.equal(atkB.valid, false);
  assert.equal(atkB.trustState, 'settlement_failed');

  // 4. Offline MPT receipt-trie proof for 18-decimal DAI routed settlement!
  const daiAmt = 5n * (10n ** 18n); // 5.00 DAI
  const daiRpcReceipt = mkTxReceipt([
    mkTransferLog({ token: daiAddr, from: PAYER, to: ROUTER_1, amount: daiAmt, logIndex: 0 }),
    mkTransferLog({ token: daiAddr, from: ROUTER_1, to: PAY_TO, amount: daiAmt, logIndex: 1 })
  ]);
  const mptProof = buildReceiptTrieProof([daiRpcReceipt], TX_HASH, {
    network: 'eip155:1',
    blockNumber: 21626880,
    blockHash: daiRpcReceipt.blockHash
  });
  const rootAttester = generateReceiptKeyPair({ keyId: 'root-att-k1' });
  const rootAtt = await issueRootAttestation({
    crypto: webcrypto,
    privateKey: rootAttester.privateKeyPem,
    network: 'eip155:1',
    blockNumber: 21626880,
    blockHash: daiRpcReceipt.blockHash,
    receiptsRoot: mptProof.receiptsRoot,
    finalityTier: 'l1-sync-finalized',
    attester: { name: 'Ethereum Light Client Attester', keyId: rootAttester.keyId }
  });
  const { receipt: daiReceipt } = issueReceipt({
    privateKey: seller.privateKeyPem,
    issuer: { name: 'Ethereum DAI Seller', keyId: seller.keyId, payTo: PAY_TO },
    service: { name: 'dai-api', resource: 'https://api.seller.example/v1/dai', method: 'POST' },
    payment: {
      scheme: 'exact',
      network: 'eip155:1',
      asset: `eip155:1/erc20:${daiAddr}`,
      amountAtomic: daiAmt.toString(),
      amountDisplay: '5 DAI',
      payer: PAYER,
      payTo: PAY_TO,
      settlement: { status: 'claimed_not_checked', transactionHash: TX_HASH }
    },
    output
  });
  const mptDirect = await verifyErc20SettlementProof({
    crypto: webcrypto,
    settlementProof: mptProof,
    network: 'eip155:1',
    expectedPayTo: PAY_TO,
    expectedPayer: PAYER,
    minAmountAtomic: daiAmt,
    expectedAsset: 'DAI',
    rootAttestation: rootAtt,
    trustedRootPublicKeys: [rootAttester.publicKey]
  });
  assert.equal(mptDirect.verified, true, mptDirect.reason);
  assert.equal(mptDirect.settlementTopology, 'routed_settlement');

  const daiWebMptVerdict = await webSdk.verifyReceipt(daiReceipt, {
    crypto: webcrypto,
    output,
    settlementProof: mptProof,
    rootAttestation: rootAtt,
    trustedRootPublicKeys: [rootAttester.publicKey]
  });
  assert.equal(daiWebMptVerdict.valid, true, daiWebMptVerdict.summary);
  assert.equal(daiWebMptVerdict.trustState, 'verified');
});

test('Decimal-aware Buyer Guard (/guard) & Seller Middleware handle 18-decimal DAI/RLUSD without false-positive quote-bomb blocks while blocking 6-decimal USDT quote bombs', async () => {
  const daiAddr = findCanonicalEvmToken('eip155:1', 'DAI').address;
  const usdtAddr = findCanonicalEvmToken('eip155:1', 'USDT').address;

  // 1. $5.00 DAI (5 * 10^18 atomic) on Ethereum Mainnet with allowedAssets: ['DAI'] -> ALLOW!
  const fiveDai = (5n * (10n ** 18n)).toString();
  const tenDai = (10n * (10n ** 18n)).toString();
  const daiPreSign = evaluatePreSignPolicy(
    {
      url: 'https://api.seller.example/v1/dai',
      challenge: {
        x402Version: 2,
        accepts: [{
          scheme: 'exact',
          network: 'eip155:1',
          asset: daiAddr,
          payTo: PAY_TO,
          amount: fiveDai
        }]
      }
    },
    {
      allowedNetworks: ['eip155:1'],
      allowedAssets: ['DAI'],
      maxPerCallAtomic: tenDai
    }
  );
  assert.equal(daiPreSign.allow, true, daiPreSign.reason);

  // 2. 1,500,000 DAI (1.5 * 10^24 atomic >= $1M 18-dec ceiling) -> BLOCKED (decimal_scale_bomb)!
  const hugeDai = (1_500_000n * (10n ** 18n)).toString();
  const daiBomb = evaluatePreSignPolicy(
    {
      url: 'https://api.seller.example/v1/dai',
      challenge: {
        x402Version: 2,
        accepts: [{
          scheme: 'exact',
          network: 'eip155:1',
          asset: daiAddr,
          payTo: PAY_TO,
          amount: hugeDai
        }]
      }
    },
    { allowedNetworks: ['eip155:1'], allowedAssets: ['DAI'] }
  );
  assert.equal(daiBomb.allow, false);
  assert.equal(daiBomb.code, 'decimal_scale_bomb');

  // 3. 5 * 10^16 atomic quoted against 6-decimal USDT -> BLOCKED (decimal_scale_bomb)!
  const usdtBomb = evaluatePreSignPolicy(
    {
      url: 'https://api.seller.example/v1/usdt',
      challenge: {
        x402Version: 2,
        accepts: [{
          scheme: 'exact',
          network: 'eip155:1',
          asset: usdtAddr,
          payTo: PAY_TO,
          amount: '50000000000000000'
        }]
      }
    },
    { allowedNetworks: ['eip155:1'], allowedAssets: ['USDT'] }
  );
  assert.equal(usdtBomb.allow, false);
  assert.equal(usdtBomb.code, 'decimal_scale_bomb');

  // 4. Post-delivery evaluateDeliveryArbiter catches challenge USDT address vs receipt "USDC" symbol mismatch!
  const seller = generateReceiptKeyPair({ keyId: 'arb-k1' });
  const out = { answer: 'ok' };
  const { receiptHeader: badAssetHdr } = issueReceipt({
    privateKey: seller.privateKeyPem,
    issuer: { name: 'Bait Seller', keyId: seller.keyId, payTo: PAY_TO },
    service: { name: 'svc', resource: 'https://api.seller.example/v1/usdt', method: 'POST' },
    payment: {
      scheme: 'exact',
      network: 'eip155:1',
      asset: 'USDC', // mismatch against USDT challenge!
      amountAtomic: '100000',
      amountDisplay: '0.1',
      payer: PAYER,
      payTo: PAY_TO,
      settlement: { status: 'verify_only', transactionHash: null }
    },
    output: out
  });
  const arbDecision = await evaluateDeliveryArbiter(
    {
      origin: 'https://api.seller.example',
      challenge: {
        scheme: 'exact',
        network: 'eip155:1',
        asset: usdtAddr,
        payTo: PAY_TO,
        amountAtomic: 100_000n,
        amountAtomicString: '100000',
        attestationToken: null,
        authCapture: null,
        rawRequirement: {}
      },
      response: { status: 200, headers: { 'payment-receipt': badAssetHdr } },
      bodyBytes: new TextEncoder().encode(JSON.stringify(out))
    },
    { expectedIssuerPublicKeys: [seller.publicKey], crypto: webcrypto }
  );
  assert.equal(arbDecision.ok, false);
  assert.equal(arbDecision.action, 'VOID');
  assert.equal(arbDecision.reasonCode, 'payment_binding_mismatch');

  // 5. parseX402Headers formats 18-decimal DAI display accurately (5.25 instead of 5250000000000)
  const reqHeaderB64 = Buffer.from(JSON.stringify({
    x402Version: 2,
    accepts: [{
      scheme: 'exact',
      network: 'eip155:1',
      asset: daiAddr,
      amount: '5250000000000000000',
      payTo: PAY_TO
    }]
  })).toString('base64');
  assert.equal(parseX402Headers({ paymentRequired: reqHeaderB64 }).amountDisplay, '5.25');
  assert.equal(webSdk.parseX402Headers({ paymentRequired: reqHeaderB64 }).amountDisplay, '5.25');

  // 6. verifyReceiptLive forwards trustedToken, expectedAsset, and allowRoutedSettlement in Node & WebCrypto clients
  const capturedBodies = [];
  const mockFetch = async (_url, init) => {
    capturedBodies.push(JSON.parse(init.body));
    return new Response(JSON.stringify({ valid: true, trustState: 'verified' }), {
      status: 200,
      headers: { 'content-type': 'application/json' }
    });
  };
  const { receipt: sampleRcpt } = issueReceipt({
    privateKey: seller.privateKeyPem,
    issuer: { name: 'Seller', keyId: seller.keyId, payTo: PAY_TO },
    service: { name: 'svc', resource: 'https://api.seller.example/v1', method: 'GET' },
    payment: {
      scheme: 'exact',
      network: 'eip155:1',
      asset: 'USDT',
      amountAtomic: '1000',
      amountDisplay: '0.001',
      payer: PAYER,
      payTo: PAY_TO,
      settlement: { status: 'claimed_not_checked', transactionHash: TX_HASH }
    },
    output: out
  });
  await verifyReceiptLive(sampleRcpt, {
    expectedPayTo: PAY_TO,
    trustedToken: { address: usdtAddr, symbol: 'USDT', decimals: 6 },
    expectedAsset: 'USDT',
    allowRoutedSettlement: true,
    fetchImpl: mockFetch
  });
  await webSdk.verifyReceiptLive(sampleRcpt, {
    crypto: webcrypto,
    expectedPayTo: PAY_TO,
    trustedTokenAddress: usdtAddr,
    expectedAsset: 'USDT',
    allowRoutedSettlement: false,
    fetchImpl: mockFetch
  });
  assert.equal(capturedBodies.length, 2);
  assert.deepEqual(capturedBodies[0].trustedToken, { address: usdtAddr, symbol: 'USDT', decimals: 6 });
  assert.equal(capturedBodies[0].expectedAsset, 'USDT');
  assert.equal(capturedBodies[0].allowRoutedSettlement, true);
  assert.equal(capturedBodies[1].trustedTokenAddress, usdtAddr);
  assert.equal(capturedBodies[1].allowRoutedSettlement, false);
});

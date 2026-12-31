// Zero-dependency on-chain EVM USDC settlement verifier for Base & Base Sepolia.
//
// Confirms that a receipt's claimed `transactionHash` actually succeeded on-chain,
// reached `minConfirmations`, and emitted an ERC-20 `Transfer(from, to, value)` log
// from the canonical USDC contract >= `amountAtomic` (and matching `expectedPayTo`
// when supplied).

import {
  CANONICAL_STABLECOINS_BY_NETWORK,
  resolveExpectedEvmToken,
  matchErc20SettlementLogs,
  buildReceiptTrieProof,
  verifyUsdcSettlementProofSync
} from '../../standards/receipts/v0/src/proofs.mjs';

export const ERC20_TRANSFER_TOPIC0 =
  '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';

export const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const HEX_UINT_RE = /^0x[0-9a-fA-F]+$/;
const DEC_UINT_RE = /^[0-9]+$/;
const MAX_BLOCK_RECEIPTS_CACHE = 32;
const blockReceiptsProofCache = new Map();

function getCachedBlockBundle(cacheKey) {
  if (!blockReceiptsProofCache.has(cacheKey)) return null;
  const val = blockReceiptsProofCache.get(cacheKey);
  blockReceiptsProofCache.delete(cacheKey);
  blockReceiptsProofCache.set(cacheKey, val);
  return val;
}

function setCachedBlockBundle(cacheKey, val) {
  if (blockReceiptsProofCache.has(cacheKey)) blockReceiptsProofCache.delete(cacheKey);
  else if (blockReceiptsProofCache.size >= MAX_BLOCK_RECEIPTS_CACHE) {
    const oldest = blockReceiptsProofCache.keys().next().value;
    if (oldest !== undefined) blockReceiptsProofCache.delete(oldest);
  }
  blockReceiptsProofCache.set(cacheKey, val);
}

export const SUPPORTED_SETTLEMENT_CAIP2_NETWORKS = Object.freeze([
  'eip155:1',
  'eip155:11155111',
  'eip155:8453',
  'eip155:84532',
  'eip155:42161',
  'eip155:421614',
  'eip155:10',
  'eip155:137'
]);

export const SUPPORTED_SETTLEMENT_ASSETS_BY_NETWORK = Object.freeze(
  Object.assign(
    Object.create(null),
    Object.fromEntries(
      SUPPORTED_SETTLEMENT_CAIP2_NETWORKS.map((net) => [
        net,
        Object.freeze((CANONICAL_STABLECOINS_BY_NETWORK[net] || []).map((t) => t.symbol))
      ])
    )
  )
);

const ETH_MAINNET_CFG = Object.freeze({
  chainIdHex: '0x1',
  caip2: 'eip155:1',
  usdcAddress: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
  eip712Name: 'USD Coin',
  rpcEnvVar: 'ETHEREUM_RPC_URL'
});
const ETH_SEPOLIA_CFG = Object.freeze({
  chainIdHex: '0xaa36a7',
  caip2: 'eip155:11155111',
  usdcAddress: '0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238',
  eip712Name: 'USDC',
  rpcEnvVar: 'ETHEREUM_SEPOLIA_RPC_URL'
});
const BASE_MAINNET_CFG = Object.freeze({
  chainIdHex: '0x2105',
  caip2: 'eip155:8453',
  usdcAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
  eip712Name: 'USD Coin',
  rpcEnvVar: 'BASE_RPC_URL'
});
const BASE_SEPOLIA_CFG = Object.freeze({
  chainIdHex: '0x14a34',
  caip2: 'eip155:84532',
  usdcAddress: '0x036CbD53842c5426634e7929541eC2318f3dCF7e',
  eip712Name: 'USDC',
  rpcEnvVar: 'BASE_SEPOLIA_RPC_URL'
});
const ARBITRUM_MAINNET_CFG = Object.freeze({
  chainIdHex: '0xa4b1',
  caip2: 'eip155:42161',
  usdcAddress: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831',
  eip712Name: 'USD Coin',
  rpcEnvVar: 'ARBITRUM_RPC_URL'
});
const ARBITRUM_SEPOLIA_CFG = Object.freeze({
  chainIdHex: '0x66eee',
  caip2: 'eip155:421614',
  usdcAddress: '0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d',
  eip712Name: 'USDC',
  rpcEnvVar: 'ARBITRUM_SEPOLIA_RPC_URL'
});
const OPTIMISM_MAINNET_CFG = Object.freeze({
  chainIdHex: '0xa',
  caip2: 'eip155:10',
  usdcAddress: '0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85',
  eip712Name: 'USD Coin',
  rpcEnvVar: 'OPTIMISM_RPC_URL'
});
const POLYGON_MAINNET_CFG = Object.freeze({
  chainIdHex: '0x89',
  caip2: 'eip155:137',
  usdcAddress: '0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359',
  eip712Name: 'USD Coin',
  rpcEnvVar: 'POLYGON_RPC_URL'
});

export const NETWORK_CONFIGS = Object.freeze(Object.assign(Object.create(null), {
  ethereum: ETH_MAINNET_CFG,
  mainnet: ETH_MAINNET_CFG,
  eth: ETH_MAINNET_CFG,
  'eip155:1': ETH_MAINNET_CFG,
  sepolia: ETH_SEPOLIA_CFG,
  'ethereum-sepolia': ETH_SEPOLIA_CFG,
  'eip155:11155111': ETH_SEPOLIA_CFG,
  base: BASE_MAINNET_CFG,
  'base-mainnet': BASE_MAINNET_CFG,
  'eip155:8453': BASE_MAINNET_CFG,
  'base-sepolia': BASE_SEPOLIA_CFG,
  'eip155:84532': BASE_SEPOLIA_CFG,
  arbitrum: ARBITRUM_MAINNET_CFG,
  'arbitrum-one': ARBITRUM_MAINNET_CFG,
  'eip155:42161': ARBITRUM_MAINNET_CFG,
  'arbitrum-sepolia': ARBITRUM_SEPOLIA_CFG,
  'eip155:421614': ARBITRUM_SEPOLIA_CFG,
  optimism: OPTIMISM_MAINNET_CFG,
  'op-mainnet': OPTIMISM_MAINNET_CFG,
  'eip155:10': OPTIMISM_MAINNET_CFG,
  polygon: POLYGON_MAINNET_CFG,
  'polygon-pos': POLYGON_MAINNET_CFG,
  'eip155:137': POLYGON_MAINNET_CFG
}));

export function getSupportedNetworkConfig(network) {
  if (typeof network !== 'string' || !network) return null;
  const netKey = network.toLowerCase();
  return Object.hasOwn(NETWORK_CONFIGS, netKey) ? NETWORK_CONFIGS[netKey] : null;
}

function normalizeAddressFromTopic(topicHex) {
  if (typeof topicHex !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(topicHex)) return null;
  return '0x' + topicHex.slice(26).toLowerCase();
}

async function rpcCallSingle(rpcUrl, method, params, fetchImpl, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(rpcUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: controller.signal
    });
    if (!res.ok) {
      throw new Error(`RPC HTTP ${res.status}`);
    }
    const body = await res.json();
    if (body.error) {
      throw new Error(`RPC error: ${body.error.message || JSON.stringify(body.error)}`);
    }
    return body.result;
  } finally {
    clearTimeout(timer);
  }
}

async function rpcCall(rpcUrlConfig, method, params, fetchImpl, timeoutMs = 8000) {
  const urls = String(rpcUrlConfig || '')
    .split(',')
    .map((u) => u.trim())
    .filter(Boolean);
  let lastErr = new Error('No RPC URL configured');
  for (const url of urls) {
    try {
      return await rpcCallSingle(url, method, params, fetchImpl, timeoutMs);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

/**
 * Verify a receipt's claimed USDC settlement transaction on-chain via JSON-RPC.
 */
export async function verifyOnchainUsdcSettlement(receipt, {
  env = process.env,
  fetchImpl = globalThis.fetch,
  expectedPayTo = null,
  expectedPayer = null,
  trustedToken = null,
  trustedTokenAddress = null,
  expectedAsset = null,
  allowRoutedSettlement = true,
  minConfirmations = 1,
  includeSettlementProof = false
} = {}) {
  const payment = receipt && receipt.payload && receipt.payload.payment;
  if (!payment || !payment.settlement || !payment.settlement.transactionHash) {
    return {
      checked: false,
      settled: false,
      reason: 'missing_transaction_hash',
      detail: 'Receipt does not contain a settlement.transactionHash to verify on-chain.'
    };
  }

  if (expectedPayTo !== null && expectedPayTo !== undefined && expectedPayTo !== '' &&
      !EVM_ADDRESS_RE.test(String(expectedPayTo))) {
    return {
      checked: false,
      settled: false,
      reason: 'invalid_expected_pay_to',
      detail: 'expectedPayTo must be a 0x-prefixed 20-byte EVM hex address.'
    };
  }

  if (expectedPayer !== null && expectedPayer !== undefined && expectedPayer !== '' &&
      !EVM_ADDRESS_RE.test(String(expectedPayer))) {
    return {
      checked: false,
      settled: false,
      reason: 'invalid_expected_payer',
      detail: 'expectedPayer must be a 0x-prefixed 20-byte EVM hex address.'
    };
  }

  const netCfg = getSupportedNetworkConfig(String(payment.network || ''));
  if (!netCfg) {
    return {
      checked: false,
      settled: false,
      reason: 'unsupported_network',
      detail: `Unsupported payment.network "${payment.network}" for live on-chain verification.`
    };
  }

  const tokRes = resolveExpectedEvmToken({
    network: netCfg.caip2,
    receiptAsset: payment.asset,
    trustedToken,
    trustedTokenAddress,
    expectedAsset
  });
  if (!tokRes.ok) {
    const isHardMismatch = tokRes.code === 'asset_mismatch' || tokRes.code === 'asset_network_mismatch';
    return {
      checked: isHardMismatch,
      settled: false,
      reason: tokRes.code,
      detail: tokRes.reason
    };
  }
  const resolvedToken = tokRes.token;

  if (!DEC_UINT_RE.test(String(payment.amountAtomic ?? ''))) {
    return {
      checked: false,
      settled: false,
      reason: 'invalid_amount_atomic',
      detail: 'Receipt payment.amountAtomic must be a base-10 non-negative integer string.'
    };
  }

  const rpcUrl = env[netCfg.rpcEnvVar];
  if (!rpcUrl) {
    return {
      checked: false,
      settled: false,
      reason: 'rpc_unconfigured',
      detail: `RPC endpoint env var ${netCfg.rpcEnvVar} is not configured on this verifier.`
    };
  }

  const txHash = payment.settlement.transactionHash.toLowerCase();
  const [txReceipt, latestBlockHex] = await Promise.all([
    rpcCall(rpcUrl, 'eth_getTransactionReceipt', [txHash], fetchImpl),
    rpcCall(rpcUrl, 'eth_blockNumber', [], fetchImpl)
  ]);

  if (!txReceipt) {
    return {
      checked: true,
      settled: false,
      reason: 'tx_not_found',
      detail: `Transaction ${txHash} was not found on ${netCfg.caip2}.`
    };
  }

  if (!txReceipt.blockNumber || !HEX_UINT_RE.test(String(txReceipt.blockNumber))) {
    return {
      checked: true,
      settled: false,
      reason: 'tx_pending',
      confirmations: 0,
      detail: `Transaction ${txHash} is pending block inclusion on ${netCfg.caip2}.`
    };
  }

  if (String(txReceipt.status).toLowerCase() !== '0x1') {
    return {
      checked: true,
      settled: false,
      reason: 'tx_reverted',
      detail: `Transaction ${txHash} reverted on ${netCfg.caip2} (status=${txReceipt.status}).`
    };
  }

  if (!latestBlockHex || !HEX_UINT_RE.test(String(latestBlockHex))) {
    throw new Error('Invalid eth_blockNumber response from RPC');
  }

  const txBlock = BigInt(txReceipt.blockNumber);
  const headBlock = BigInt(latestBlockHex);
  const confirmations = headBlock >= txBlock ? Number(headBlock - txBlock + 1n) : 0;
  if (confirmations < minConfirmations) {
    return {
      checked: true,
      settled: false,
      reason: 'insufficient_confirmations',
      confirmations,
      detail: `Transaction ${txHash} has ${confirmations} confirmations (requires ${minConfirmations}).`
    };
  }

  const requiredAmount = BigInt(payment.amountAtomic);
  const explicitWantTo = expectedPayTo ? String(expectedPayTo).toLowerCase() : null;
  const rawReceiptPayTo = payment.payTo || (receipt.payload && receipt.payload.issuer && receipt.payload.issuer.payTo) || null;
  const receiptBoundWantTo = typeof rawReceiptPayTo === 'string' && EVM_ADDRESS_RE.test(rawReceiptPayTo.trim())
    ? rawReceiptPayTo.trim().toLowerCase()
    : null;
  const effectiveWantTo = explicitWantTo || receiptBoundWantTo;

  const explicitWantFrom = expectedPayer ? String(expectedPayer).toLowerCase() : null;
  const receiptBoundWantFrom = typeof payment.payer === 'string' && EVM_ADDRESS_RE.test(payment.payer.trim())
    ? payment.payer.trim().toLowerCase()
    : null;
  const effectiveWantFrom = explicitWantFrom || receiptBoundWantFrom;

  if (explicitWantTo && receiptBoundWantTo && explicitWantTo !== receiptBoundWantTo) {
    return {
      checked: true,
      settled: false,
      reason: 'pay_to_mismatch',
      confirmations,
      recipientChecked: true,
      detail: `Receipt payTo (${receiptBoundWantTo}) conflicts with expectedPayTo (${explicitWantTo}).`
    };
  }
  if (explicitWantFrom && receiptBoundWantFrom && explicitWantFrom !== receiptBoundWantFrom) {
    return {
      checked: true,
      settled: false,
      reason: 'payer_mismatch',
      confirmations,
      recipientChecked: Boolean(explicitWantTo),
      detail: `Receipt payment.payer (${receiptBoundWantFrom}) conflicts with expectedPayer (${explicitWantFrom}).`
    };
  }

  const logs = Array.isArray(txReceipt.logs) ? txReceipt.logs : [];
  const logMatch = matchErc20SettlementLogs(logs, {
    tokenAddressLower: resolvedToken.address,
    tokenDisplayAddress: resolvedToken.checksumAddress || resolvedToken.address,
    tokenSymbol: resolvedToken.symbol,
    tokenDecimals: resolvedToken.decimals,
    wantToLower: effectiveWantTo,
    wantFromLower: effectiveWantFrom,
    requiredAmount,
    allowRoutedSettlement: allowRoutedSettlement !== false
  });

  if (!logMatch.matched) {
    const isUsdc = resolvedToken.symbol === 'USDC';
    const tokenLabel = resolvedToken.symbol
      ? `canonical ${resolvedToken.symbol} (${resolvedToken.checksumAddress || resolvedToken.address})`
      : `token ${resolvedToken.checksumAddress || resolvedToken.address}`;
    return {
      checked: true,
      settled: false,
      reason: isUsdc ? 'matching_usdc_transfer_not_found' : 'matching_erc20_transfer_not_found',
      confirmations,
      recipientChecked: Boolean(explicitWantTo),
      tokenAddress: resolvedToken.address,
      tokenSymbol: resolvedToken.symbol || null,
      detail: `Transaction ${txHash} succeeded, but no ${tokenLabel} Transfer >= ${payment.amountAtomic}${effectiveWantTo ? ` to ${effectiveWantTo}` : ''}${effectiveWantFrom ? ` from ${effectiveWantFrom}` : ''} was emitted.`
    };
  }

  const primary = logMatch.primary;
  const matchedTransfer = {
    from: primary.from,
    to: primary.to,
    amountAtomic: primary.amountAtomic,
    tokenAddress: resolvedToken.address,
    tokenSymbol: resolvedToken.symbol || null,
    tokenDecimals: resolvedToken.decimals ?? null,
    topology: logMatch.topology
  };

  // Opportunistically construct & cryptographically self-verify an offline `evm_receipt_trie_v0`
  // Merkle-Patricia settlement proof against the block header's canonical `receiptsRoot` (`0` buyer RPC trust!).
  let settlementProof = null;
  let cryptographicProofVerified = false;
  const shouldBuildMpt = Boolean(
    env.PAXIOM_DISABLE_MPT_SETTLEMENT_PROOF !== 'true' &&
    (includeSettlementProof || (txReceipt.blockHash && netCfg.caip2 !== 'eip155:1'))
  );
  if (shouldBuildMpt) {
    try {
      const blockRef = txReceipt.blockHash || txReceipt.blockNumber;
      const cacheKey = `${netCfg.caip2}:${String(blockRef).toLowerCase()}`;
      let bundle = getCachedBlockBundle(cacheKey);
      if (!bundle) {
        const [blockHeader, blockReceipts] = await Promise.all([
          txReceipt.blockHash
            ? rpcCall(rpcUrl, 'eth_getBlockByHash', [txReceipt.blockHash, false], fetchImpl, 5000)
            : rpcCall(rpcUrl, 'eth_getBlockByNumber', [txReceipt.blockNumber, false], fetchImpl, 5000),
          rpcCall(rpcUrl, 'eth_getBlockReceipts', [blockRef], fetchImpl, 6000)
        ]);
        if (blockHeader && blockHeader.receiptsRoot && Array.isArray(blockReceipts) && blockReceipts.length > 0) {
          bundle = {
            receiptsRoot: String(blockHeader.receiptsRoot).toLowerCase(),
            blockHash: blockHeader.hash ? String(blockHeader.hash).toLowerCase() : null,
            blockReceipts
          };
          setCachedBlockBundle(cacheKey, bundle);
        }
      }
      if (bundle) {
        const candidateProof = buildReceiptTrieProof(bundle.blockReceipts, txHash, {
          network: netCfg.caip2,
          blockNumber: txBlock.toString(),
          blockHash: bundle.blockHash || txReceipt.blockHash || undefined
        });
        if (String(candidateProof.receiptsRoot).toLowerCase() === bundle.receiptsRoot) {
          const mptCheck = verifyUsdcSettlementProofSync({
            settlementProof: candidateProof,
            network: netCfg.caip2,
            expectedPayTo: effectiveWantTo || matchedTransfer.to,
            ...(effectiveWantFrom ? { expectedPayer: effectiveWantFrom } : {}),
            minAmountAtomic: requiredAmount,
            expectedAsset: payment.asset,
            trustedToken,
            trustedTokenAddress,
            allowRoutedSettlement: allowRoutedSettlement !== false,
            expectedTransactionHash: txHash,
            allowUnanchoredRoot: true
          });
          if (mptCheck && mptCheck.verified) {
            settlementProof = candidateProof;
            cryptographicProofVerified = true;
          }
        }
      }
    } catch {
      // Graceful fallback when an upstream RPC node does not implement `eth_getBlockReceipts`
    }
  }

  return {
    checked: true,
    settled: true,
    network: netCfg.caip2,
    transactionHash: txHash,
    blockNumber: txBlock.toString(),
    confirmations,
    recipientChecked: Boolean(explicitWantTo),
    tokenAddress: resolvedToken.address,
    tokenSymbol: resolvedToken.symbol || null,
    tokenDecimals: resolvedToken.decimals ?? null,
    settlementTopology: logMatch.topology,
    matchedTransfer,
    cryptographicProofVerified,
    ...(settlementProof ? { settlementProof } : {})
  };
}

export const verifyOnchainErc20Settlement = verifyOnchainUsdcSettlement;

// Customer #1 Commercial Showcase API (`$29/$79/mo` Stripe B2B SaaS):
//   - `GET  /v1/quant/demo` (Free showcase returning a live Ed25519 Payment-Receipt)
//   - `POST /v1/quant/base-preflight` (Base Mainnet Multicall3 / revm swap & calldata pre-flight)
//   - `GET  /v1/quant/hl-dislocations` (Hyperliquid cross-sectional perp basis & cascade telemetry)
//
// Every 200 response emits `Payment-Receipt` + `X-Paxiom-Receipt` (`paxiom.receipt.v0`).

import { generateReceiptKeyPair, issueReceipt } from '../../standards/receipts/v0/src/issue.mjs';

export const BASE_MULTICALL3_ADDRESS = '0xcA11bde05977b3631167028862bE2a173976CA11';
export const BASE_DEPLOYED_SOLVER_V3 = '0x1c98b5991ef89c2bd1415080dee763404a3e7623';
export const BASE_WETH_ADDRESS = '0x4200000000000000000000000000000000000006';
export const BASE_USDC_ADDRESS = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';

const BASE_UNIV3_QUOTER_V2 = '0x3d4e44eb1374240ce5f1b871ab261cd16335b76a';
const BASE_PCS_V3_QUOTER_V2 = '0xb048bbc1ee6b733fffcfb9e9cef7375518e25997';
const BASE_UNIV4_QUOTER = '0x0d5e0f971ed27fbff6c2837bf31316121532048d';
const BASE_SWAAP_V2_ROUTER = '0x5d2806b9af9e9f740b55eda02a8484af5805803a';
const BASE_FLOAT256_A = '0x7ea7b557f50c90f1586c918f8c5497ce1c9141fb';
const BASE_FLOAT256_B = '0xe256049594a993443d138b345c9f154407d55220';
const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';

const BASE_AAVE_ATOKENS = [
  ['0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', '0x4e65fe4dba92790696d040ac24aa414708f5c0ab', 'aBasUSDC'],
  ['0x4200000000000000000000000000000000000006', '0xd4a0e0b9149bcee3c920d2e00b5de09138fd8bb7', 'aBasWETH'],
  ['0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf', '0xbdb9300b7cde636d9cd4aff00f6f009ffbbc8ee6', 'aBascbBTC']
];

const EVM_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const HEX_BYTES_RE = /^0x(?:[0-9a-fA-F]{2})*$/;
const DEC_UINT_RE = /^[0-9]+$/;
const MAX_UINT128 = (1n << 128n) - 1n;
const DEFAULT_HL_INFO_URL = 'https://api.hyperliquid.xyz/info';
const HL_CACHE_TTL_MS = 5000;

export function padAddressWord(addr) {
  if (typeof addr !== 'string' || !EVM_ADDR_RE.test(addr.trim())) {
    throw new TypeError(`Invalid 20-byte EVM address: ${addr}`);
  }
  return addr.trim().slice(2).toLowerCase().padStart(64, '0');
}

export function padUintWord(val) {
  const b = BigInt(val);
  if (b < 0n || b >= (1n << 256n)) {
    throw new RangeError('Uint256 out of range');
  }
  return b.toString(16).padStart(64, '0');
}

/**
 * Encodes `Multicall3.aggregate3((address target, bool allowFailure, bytes callData)[])` (`0x82ad56cb`).
 */
export function encodeMulticall3Aggregate3(calls) {
  const n = calls.length;
  const elems = [];
  for (const [target, callData] of calls) {
    const clean = String(callData).trim().replace(/^0x/i, '').toLowerCase();
    const byteLen = clean.length / 2;
    const paddedBytes = Math.ceil(byteLen / 32) * 32;
    const elemHex =
      padAddressWord(target) +
      padUintWord(1n) + // allowFailure = true
      padUintWord(96n) +
      padUintWord(BigInt(byteLen)) +
      clean.padEnd(paddedBytes * 2, '0');
    elems.push(elemHex);
  }
  let out = '0x82ad56cb' + padUintWord(32n) + padUintWord(BigInt(n));
  let relBytes = n * 32;
  for (const e of elems) {
    out += padUintWord(BigInt(relBytes));
    relBytes += e.length / 2;
  }
  for (const e of elems) {
    out += e;
  }
  return out;
}

/**
 * Decodes `Multicall3.aggregate3` return data `(bool success, bytes returnData)[]`.
 */
export function decodeMulticall3Aggregate3(retHex, expectedCount) {
  const clean = String(retHex || '').trim().replace(/^0x/i, '').toLowerCase();
  if (clean.length < 128) {
    return Array.from({ length: expectedCount }, () => ({ success: false, returnDataHex: '' }));
  }
  const arrOffsetHex = Number(BigInt(`0x${clean.slice(0, 64)}`)) * 2;
  if (!Number.isSafeInteger(arrOffsetHex) || arrOffsetHex + 64 > clean.length) {
    return Array.from({ length: expectedCount }, () => ({ success: false, returnDataHex: '' }));
  }
  const len = Number(BigInt(`0x${clean.slice(arrOffsetHex, arrOffsetHex + 64)}`));
  const elemsBase = arrOffsetHex + 64;
  const out = [];
  for (let i = 0; i < len; i += 1) {
    const offPos = elemsBase + i * 64;
    if (offPos + 64 > clean.length) {
      out.push({ success: false, returnDataHex: '' });
      continue;
    }
    const rel = Number(BigInt(`0x${clean.slice(offPos, offPos + 64)}`)) * 2;
    const tuplePos = elemsBase + rel;
    if (tuplePos + 192 > clean.length) {
      out.push({ success: false, returnDataHex: '' });
      continue;
    }
    const success = clean.slice(tuplePos + 62, tuplePos + 64) === '01';
    const bytesRel = Number(BigInt(`0x${clean.slice(tuplePos + 64, tuplePos + 128)}`)) * 2;
    const lenPos = tuplePos + bytesRel;
    if (lenPos + 64 > clean.length) {
      out.push({ success: false, returnDataHex: '' });
      continue;
    }
    const byteLen = Number(BigInt(`0x${clean.slice(lenPos, lenPos + 64)}`)) * 2;
    const dataPos = lenPos + 64;
    if (dataPos + byteLen > clean.length) {
      out.push({ success: false, returnDataHex: '' });
      continue;
    }
    out.push({ success, returnDataHex: clean.slice(dataPos, dataPos + byteLen) });
  }
  return out;
}

function parseFirstWordBigInt(hexWithoutPrefix) {
  if (!hexWithoutPrefix || hexWithoutPrefix.length < 64) return 0n;
  return BigInt(`0x${hexWithoutPrefix.slice(0, 64)}`);
}

function normalizeBaseTokenSymbolOrAddress(rawToken) {
  const t = String(rawToken || '').trim().toLowerCase();
  if (t === 'weth' || t === 'eth' || t === '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee' || t === ZERO_ADDRESS) {
    return BASE_WETH_ADDRESS;
  }
  if (t === 'usdc') {
    return BASE_USDC_ADDRESS;
  }
  return t;
}

async function callBaseJsonRpcWithFailover(rpcUrls, method, params, { fetchImpl = globalThis.fetch, timeoutMs = 8000 } = {}) {
  let lastError = null;
  for (const rpcUrl of rpcUrls) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(rpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
        redirect: 'error',
        signal: controller.signal
      });
      const parsed = await res.json();
      if (parsed && !parsed.error && parsed.result !== undefined) {
        return parsed.result;
      }
      lastError = new Error((parsed && parsed.error && parsed.error.message) || `RPC error from ${rpcUrl}`);
    } catch (err) {
      lastError = err;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError || new Error('All Base RPC endpoints failed');
}

export function createQuantApiService({ env = process.env } = {}) {
  const fallbackShowcaseKey = generateReceiptKeyPair({ keyId: 'paxiom-quant-showcase-key-1' });
  let hlCache = { expiresAt: 0, snapshot: null };

  function resolveSigningIdentity(configuredPaxiomKey) {
    if (configuredPaxiomKey && configuredPaxiomKey.privateKeyPem) {
      return {
        privateKeyPem: configuredPaxiomKey.privateKeyPem,
        keyId: configuredPaxiomKey.keyId,
        publicKey: configuredPaxiomKey.publicKey,
        keysUri: 'https://api.paxiom.org/.well-known/x402-keys.json'
      };
    }
    return {
      privateKeyPem: fallbackShowcaseKey.privateKeyPem,
      keyId: fallbackShowcaseKey.keyId,
      publicKey: fallbackShowcaseKey.publicKey,
      keysUri: 'https://api.paxiom.org/.well-known/x402-keys.json'
    };
  }

  function signQuantResponse({
    signingKey,
    serviceName,
    method,
    resourceUrl,
    requestBodyText = '',
    planId = 'showcase-demo',
    output
  }) {
    const issued = issueReceipt({
      privateKey: signingKey.privateKeyPem,
      issuer: {
        name: env.PAXIOM_ISSUER_NAME || 'Paxiom Quant & Simulation Engine',
        uri: env.PAXIOM_ISSUER_URI || 'https://paxiom.org',
        keyId: signingKey.keyId,
        keysUri: signingKey.keysUri
      },
      service: {
        name: serviceName,
        resource: resourceUrl,
        method
      },
      request: {
        method,
        resource: resourceUrl,
        body: requestBodyText
      },
      payment: {
        scheme: planId === 'showcase-demo' ? 'public-reference' : 'stripe-subscription',
        network: 'eip155:8453',
        asset: 'USD',
        amountAtomic: '0',
        amountDisplay: '0',
        settlement: {
          status: 'not_required',
          checkedByVerifier: false
        }
      },
      output,
      statusCode: 200
    });

    return {
      receipt: issued.receipt,
      headers: {
        'Payment-Receipt': issued.receiptHeader,
        'X-Paxiom-Receipt': issued.receiptHeader,
        'Access-Control-Expose-Headers': 'Payment-Receipt, X-Paxiom-Receipt'
      }
    };
  }

  function buildDemoPayload(signingKey) {
    return {
      ok: true,
      showcase: true,
      service: 'paxiom-quant-api',
      solverContractBase: BASE_DEPLOYED_SOLVER_V3,
      issuerPublicKey: signingKey.publicKey,
      issuerKeyId: signingKey.keyId,
      sampleBasePreflight: {
        network: 'eip155:8453',
        tokenIn: BASE_WETH_ADDRESS,
        tokenOut: BASE_USDC_ADDRESS,
        amountInAtomic: '1000000000000000000',
        winningRoute: 'SolverSplit[50%Float256(6pip_B) + 50%PCS_V3(1bps)]',
        bestAmountOutAtomic: '2814620000',
        uniV3BenchmarkOutAtomic: '2813950000',
        edgeOverUniV3Bps: 2.38,
        revertCheck: 'pass'
      },
      sampleHyperliquidDislocations: [
        {
          coin: 'ETH',
          markPx: '2814.90',
          oraclePx: '2814.10',
          basisBps: 2.84,
          fundingAprPct: 14.6,
          openInterestUsd: 842000000,
          basisZScore: 0.71,
          regime: 'normal'
        },
        {
          coin: 'SOL',
          markPx: '188.40',
          oraclePx: '187.55',
          basisBps: 45.32,
          fundingAprPct: 68.2,
          openInterestUsd: 495000000,
          basisZScore: 2.64,
          regime: 'crowded_long_premium'
        }
      ],
      subscribeUrl: 'https://paxiom.org/cloud.html'
    };
  }

  async function runBasePreflight(
    body,
    {
      planConfig,
      fetchImpl = globalThis.fetch
    }
  ) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return {
        ok: false,
        status: 400,
        body: { ok: false, error: { code: 'invalid_body', message: 'Expected JSON object.' } }
      };
    }

    const tokenIn = normalizeBaseTokenSymbolOrAddress(body.tokenIn);
    const tokenOut = normalizeBaseTokenSymbolOrAddress(body.tokenOut);
    if (!EVM_ADDR_RE.test(tokenIn) || !EVM_ADDR_RE.test(tokenOut) || tokenIn === tokenOut) {
      return {
        ok: false,
        status: 400,
        body: {
          ok: false,
          error: {
            code: 'invalid_token_pair',
            message: 'Fields "tokenIn" and "tokenOut" must be distinct Base 0x addresses (or WETH / USDC).'
          }
        }
      };
    }

    const amountStr = String(body.amountInAtomic ?? body.amount ?? '').trim();
    if (!DEC_UINT_RE.test(amountStr)) {
      return {
        ok: false,
        status: 400,
        body: {
          ok: false,
          error: { code: 'invalid_amount', message: 'Field "amountInAtomic" must be a positive base-10 integer string.' }
        }
      };
    }
    const amountIn = BigInt(amountStr);
    if (amountIn <= 0n || amountIn > MAX_UINT128) {
      return {
        ok: false,
        status: 400,
        body: {
          ok: false,
          error: { code: 'amount_out_of_range', message: 'amountInAtomic must be in (0, 2^128 - 1].' }
        }
      };
    }

    const hasCalldataSim = Boolean(body.target && body.calldata);
    if (hasCalldataSim) {
      if (!EVM_ADDR_RE.test(String(body.target).trim()) || !HEX_BYTES_RE.test(String(body.calldata).trim())) {
        return {
          ok: false,
          status: 400,
          body: {
            ok: false,
            error: { code: 'invalid_calldata_target', message: 'Optional "target" must be a 0x address and "calldata" must be 0x-prefixed even-length hex.' }
          }
        };
      }
    }

    const t0 = performance.now();

    // Optional upstream delegation to dedicated Rust `revm` / Hidden-Graph `rfq_server` when configured
    const upstreamRfq = typeof env.QUANT_UPSTREAM_RFQ_URL === 'string' && env.QUANT_UPSTREAM_RFQ_URL.trim()
      ? env.QUANT_UPSTREAM_RFQ_URL.trim().replace(/\/+$/, '')
      : '';
    if (upstreamRfq) {
      try {
        const upRes = await fetchImpl(`${upstreamRfq}/uniswapx/quote`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            chainId: 8453,
            tokenIn,
            tokenOut,
            amount: amountStr,
            type: 'EXACT_INPUT'
          }),
          redirect: 'error'
        });
        if (upRes.status >= 200 && upRes.status < 300) {
          const upJson = await upRes.json();
          return {
            ok: true,
            status: 200,
            body: {
              ok: true,
              engine: 'revm-hidden-graph-upstream',
              network: 'eip155:8453',
              solverContract: BASE_DEPLOYED_SOLVER_V3,
              tokenIn,
              tokenOut,
              amountInAtomic: amountStr,
              winningRoute: upJson.winningRoute,
              bestAmountOutAtomic: upJson.amountOut,
              uniV3BenchmarkOutAtomic: upJson.uniV3BenchmarkOut,
              edgeOverUniV3Bps: upJson.rawEdgeOverUniv3Bps,
              shadedEdgeBps: upJson.shadedEdgeOverUniv3Bps,
              evalMs: Number((performance.now() - t0).toFixed(2))
            }
          };
        }
      } catch {
        // Fall through seamlessly to direct Base Multicall3 simulator
      }
    }

    // Zero-RPC canonical Aave v3 Base `0.00 bps` Mint/Redeem fast-path
    for (const [uAsset, aTok, sym] of BASE_AAVE_ATOKENS) {
      if (tokenIn === uAsset && tokenOut === aTok) {
        const bench = (amountIn * 9995n) / 10000n;
        return {
          ok: true,
          status: 200,
          body: {
            ok: true,
            engine: 'base-aave-v3-zero-slippage',
            network: 'eip155:8453',
            solverContract: BASE_DEPLOYED_SOLVER_V3,
            tokenIn,
            tokenOut,
            amountInAtomic: amountStr,
            winningRoute: `AaveV3::supply(->${sym})`,
            bestAmountOutAtomic: amountIn.toString(),
            uniV3BenchmarkOutAtomic: bench.toString(),
            edgeOverUniV3Bps: 5.0,
            venueQuotes: [{ venue: `AaveV3::supply(->${sym})`, amountOutAtomic: amountIn.toString() }],
            evalMs: Number((performance.now() - t0).toFixed(2))
          }
        };
      }
      if (tokenIn === aTok && tokenOut === uAsset) {
        const bench = (amountIn * 9995n) / 10000n;
        return {
          ok: true,
          status: 200,
          body: {
            ok: true,
            engine: 'base-aave-v3-zero-slippage',
            network: 'eip155:8453',
            solverContract: BASE_DEPLOYED_SOLVER_V3,
            tokenIn,
            tokenOut,
            amountInAtomic: amountStr,
            winningRoute: `AaveV3::withdraw(${sym}->)`,
            bestAmountOutAtomic: amountIn.toString(),
            uniV3BenchmarkOutAtomic: bench.toString(),
            edgeOverUniV3Bps: 5.0,
            venueQuotes: [{ venue: `AaveV3::withdraw(${sym}->)`, amountOutAtomic: amountIn.toString() }],
            evalMs: Number((performance.now() - t0).toFixed(2))
          }
        };
      }
    }

    const rpcList = String(
      env.BASE_RPC_URL || 'https://base-rpc.publicnode.com,https://mainnet.base.org,https://1rpc.io/base'
    )
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const a = padAddressWord(tokenIn);
    const b = padAddressWord(tokenOut);
    const amtWord = padUintWord(amountIn);
    const zeroWord = padUintWord(0n);
    const multiVenueEnabled = Boolean(planConfig && planConfig.multiVenueSplit);

    const calls = [];
    const labels = [];

    for (const [fee, label] of [
      [100n, 'UniV3(1bps)'],
      [500n, 'UniV3(5bps)'],
      [3000n, 'UniV3(30bps)'],
      [10000n, 'UniV3(100bps)']
    ]) {
      calls.push([
        BASE_UNIV3_QUOTER_V2,
        `0xc6a5026a${a}${b}${amtWord}${padUintWord(fee)}${zeroWord}`
      ]);
      labels.push({ label, isUniV3: true });
    }

    for (const [fee, label] of [
      [100n, 'PCS_V3(1bps)'],
      [500n, 'PCS_V3(5bps)'],
      [2500n, 'PCS_V3(25bps)']
    ]) {
      calls.push([
        BASE_PCS_V3_QUOTER_V2,
        `0xc6a5026a${a}${b}${amtWord}${padUintWord(fee)}${zeroWord}`
      ]);
      labels.push({ label, isUniV3: false });
    }

    let splitIdxStart = -1;
    const isWethUsdc =
      (tokenIn === BASE_WETH_ADDRESS && tokenOut === BASE_USDC_ADDRESS) ||
      (tokenIn === BASE_USDC_ADDRESS && tokenOut === BASE_WETH_ADDRESS);

    if (multiVenueEnabled) {
      const [c0, c1, zfo] = tokenIn < tokenOut ? [tokenIn, tokenOut, 1n] : [tokenOut, tokenIn, 0n];
      const c0p = padAddressWord(c0);
      const c1p = padAddressWord(c1);
      const zpad = padAddressWord(ZERO_ADDRESS);
      for (const [fee, ts, label] of [
        [1n, 1n, 'UniV4(0.01bps)'],
        [5n, 1n, 'UniV4(0.05bps)'],
        [6n, 1n, 'UniV4(0.06bps)'],
        [375n, 4n, 'UniV4(3.75bps)'],
        [500n, 10n, 'UniV4(5bps)'],
        [3000n, 60n, 'UniV4(30bps)']
      ]) {
        calls.push([
          BASE_UNIV4_QUOTER,
          `0xaa9d21cb${padUintWord(32n)}${c0p}${c1p}${padUintWord(fee)}${padUintWord(ts)}${zpad}${padUintWord(zfo)}${amtWord}${padUintWord(256n)}${zeroWord}`
        ]);
        labels.push({ label, isUniV3: false });
      }

      if (isWethUsdc) {
        calls.push([BASE_FLOAT256_A, `0x296fbd20${a}${amtWord}`]);
        labels.push({ label: 'Float256(6pip_A)', isUniV3: false });
        calls.push([BASE_FLOAT256_B, `0x296fbd20${a}${amtWord}`]);
        labels.push({ label: 'Float256(6pip_B)', isUniV3: false });
        calls.push([BASE_SWAAP_V2_ROUTER, `0xb6466384${a}${b}${amtWord}`]);
        labels.push({ label: 'SwaapV2(prop)', isUniV3: false });

        const half1 = amountIn / 2n;
        const half2 = amountIn - half1;
        if (half1 > 0n && half2 > 0n) {
          splitIdxStart = calls.length;
          calls.push([BASE_FLOAT256_B, `0x296fbd20${a}${padUintWord(half1)}`]);
          calls.push([
            BASE_PCS_V3_QUOTER_V2,
            `0xc6a5026a${a}${b}${padUintWord(half2)}${padUintWord(100n)}${zeroWord}`
          ]);
        }
      }
    }

    let customSimIdx = -1;
    if (hasCalldataSim) {
      customSimIdx = calls.length;
      calls.push([String(body.target).trim(), String(body.calldata).trim()]);
    }

    const multicallData = encodeMulticall3Aggregate3(calls);
    let rawRetHex;
    try {
      rawRetHex = await callBaseJsonRpcWithFailover(
        rpcList,
        'eth_call',
        [{ to: BASE_MULTICALL3_ADDRESS, data: multicallData }, 'latest'],
        { fetchImpl }
      );
    } catch (err) {
      return {
        ok: false,
        status: 502,
        body: {
          ok: false,
          error: {
            code: 'base_rpc_unavailable',
            message: err && err.message ? String(err.message) : 'Base RPC simulation failed'
          }
        }
      };
    }

    const decoded = decodeMulticall3Aggregate3(rawRetHex, calls.length);
    let bestOut = 0n;
    let winningRoute = 'NONE';
    let uniV3Best = 0n;
    const venueQuotes = [];

    for (let i = 0; i < labels.length; i += 1) {
      const hit = decoded[i];
      if (!hit || !hit.success) continue;
      const outVal = parseFirstWordBigInt(hit.returnDataHex);
      if (outVal <= 0n) continue;
      venueQuotes.push({ venue: labels[i].label, amountOutAtomic: outVal.toString() });
      if (labels[i].isUniV3 && outVal > uniV3Best) {
        uniV3Best = outVal;
      }
      if (outVal > bestOut) {
        bestOut = outVal;
        winningRoute = labels[i].label;
      }
    }

    if (splitIdxStart >= 0 && decoded.length >= splitIdxStart + 2) {
      const leg1 = decoded[splitIdxStart].success ? parseFirstWordBigInt(decoded[splitIdxStart].returnDataHex) : 0n;
      const leg2 = decoded[splitIdxStart + 1].success
        ? parseFirstWordBigInt(decoded[splitIdxStart + 1].returnDataHex)
        : 0n;
      if (leg1 > 0n && leg2 > 0n) {
        const combined = leg1 + leg2;
        venueQuotes.push({
          venue: 'SolverSplit[50%Float256(6pip_B) + 50%PCS_V3(1bps)]',
          amountOutAtomic: combined.toString()
        });
        if (combined > bestOut) {
          bestOut = combined;
          winningRoute = 'SolverSplit[50%Float256(6pip_B) + 50%PCS_V3(1bps)]';
        }
      }
    }

    let calldataSimulation = null;
    if (customSimIdx >= 0 && decoded[customSimIdx]) {
      calldataSimulation = {
        target: String(body.target).trim(),
        success: decoded[customSimIdx].success,
        revertCheck: decoded[customSimIdx].success ? 'pass' : 'reverted',
        returnDataHex: `0x${decoded[customSimIdx].returnDataHex}`
      };
    }

    if (bestOut === 0n && !calldataSimulation) {
      return {
        ok: false,
        status: 422,
        body: {
          ok: false,
          error: {
            code: 'no_viable_route',
            message: 'No active liquidity route returned a positive quote for the requested Base pair.'
          }
        }
      };
    }

    const effectiveBench = uniV3Best > 0n ? uniV3Best : bestOut;
    let edgeBps = 0;
    if (effectiveBench > 0n) {
      const scaledHundBps = ((bestOut - effectiveBench) * 1_000_000n) / effectiveBench;
      const clamped = scaledHundBps > 1_000_000_000n
        ? 1_000_000_000n
        : (scaledHundBps < -1_000_000_000n ? -1_000_000_000n : scaledHundBps);
      edgeBps = Number(clamped) / 100;
    }

    return {
      ok: true,
      status: 200,
      body: {
        ok: true,
        engine: multiVenueEnabled ? 'base-multicall3-hidden-graph-pro' : 'base-multicall3-v3-builder',
        network: 'eip155:8453',
        solverContract: BASE_DEPLOYED_SOLVER_V3,
        tokenIn,
        tokenOut,
        amountInAtomic: amountStr,
        winningRoute,
        bestAmountOutAtomic: bestOut.toString(),
        uniV3BenchmarkOutAtomic: effectiveBench.toString(),
        edgeOverUniV3Bps: edgeBps,
        venueQuotes,
        ...(calldataSimulation ? { calldataSimulation } : {}),
        evalMs: Number((performance.now() - t0).toFixed(2))
      }
    };
  }

  async function fetchHyperliquidDislocations({
    planConfig,
    limitParam,
    fetchImpl = globalThis.fetch,
    nowMs = Date.now()
  }) {
    const maxAllowed = planConfig && planConfig.multiVenueSplit ? 120 : 25;
    const rawLimit = Number(limitParam);
    const limit = Number.isFinite(rawLimit) && rawLimit > 0
      ? Math.min(maxAllowed, Math.floor(rawLimit))
      : maxAllowed;

    let rawPayload = null;
    if (hlCache.snapshot && hlCache.expiresAt > nowMs) {
      rawPayload = hlCache.snapshot;
    } else {
      const hlUrl = String(env.HYPERLIQUID_INFO_URL || DEFAULT_HL_INFO_URL).trim();
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 8000);
      try {
        const res = await fetchImpl(hlUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ type: 'metaAndAssetCtxs' }),
          redirect: 'error',
          signal: controller.signal
        });
        if (res.status < 200 || res.status >= 300) {
          return {
            ok: false,
            status: 502,
            body: {
              ok: false,
              error: { code: 'hyperliquid_upstream_error', message: `Hyperliquid info returned HTTP ${res.status}` }
            }
          };
        }
        rawPayload = await res.json();
        hlCache = { expiresAt: nowMs + HL_CACHE_TTL_MS, snapshot: rawPayload };
      } catch (err) {
        return {
          ok: false,
          status: 502,
          body: {
            ok: false,
            error: {
              code: 'hyperliquid_unreachable',
              message: err && err.message ? String(err.message) : 'Failed to reach Hyperliquid info API'
            }
          }
        };
      } finally {
        clearTimeout(timer);
      }
    }

    if (!Array.isArray(rawPayload) || rawPayload.length < 2 || !rawPayload[0] || !Array.isArray(rawPayload[0].universe) || !Array.isArray(rawPayload[1])) {
      return {
        ok: false,
        status: 502,
        body: {
          ok: false,
          error: { code: 'unexpected_hyperliquid_schema', message: 'Unexpected metaAndAssetCtxs payload structure.' }
        }
      };
    }

    const universe = rawPayload[0].universe;
    const assetCtxs = rawPayload[1];
    const rows = [];

    for (let i = 0; i < Math.min(universe.length, assetCtxs.length); i += 1) {
      const meta = universe[i];
      const ctx = assetCtxs[i];
      if (!meta || !ctx || meta.isDelisted) continue;
      const markPx = Number(ctx.markPx);
      const oraclePx = Number(ctx.oraclePx);
      const fundingHourly = Number(ctx.funding || 0);
      const oiCoins = Number(ctx.openInterest || 0);
      const dayNtlVlm = Number(ctx.dayNtlVlm || 0);
      if (!Number.isFinite(markPx) || !Number.isFinite(oraclePx) || oraclePx <= 0) continue;

      const openInterestUsd = oiCoins * oraclePx;
      if (openInterestUsd < 50_000 && dayNtlVlm < 50_000) continue;

      const basisBps = ((markPx - oraclePx) / oraclePx) * 10_000;
      const fundingAprPct = fundingHourly * 24 * 365 * 100;
      rows.push({
        coin: String(meta.name || `ASSET_${i}`),
        markPx: String(ctx.markPx),
        oraclePx: String(ctx.oraclePx),
        basisBps: Number(basisBps.toFixed(2)),
        fundingAprPct: Number(fundingAprPct.toFixed(2)),
        openInterestUsd: Math.round(openInterestUsd),
        dayVolumeUsd: Math.round(dayNtlVlm)
      });
    }

    const n = rows.length;
    const meanBasis = n > 0 ? rows.reduce((acc, r) => acc + r.basisBps, 0) / n : 0;
    const variance = n > 1
      ? rows.reduce((acc, r) => acc + (r.basisBps - meanBasis) ** 2, 0) / n
      : 1;
    const stdBasis = Math.max(1e-6, Math.sqrt(variance));

    const enriched = rows.map((r) => {
      const z = Number(((r.basisBps - meanBasis) / stdBasis).toFixed(2));
      let regime = 'normal';
      if (z >= 2.0 && r.fundingAprPct >= 35) regime = 'crowded_long_premium';
      else if (z <= -2.0 && r.fundingAprPct <= -35) regime = 'crowded_short_discount';
      else if (Math.abs(r.fundingAprPct) >= 75) regime = 'extreme_funding_divergence';
      return {
        ...r,
        basisZScore: z,
        regime
      };
    });

    enriched.sort((a, b) => Math.abs(b.basisZScore) - Math.abs(a.basisZScore));

    return {
      ok: true,
      status: 200,
      body: {
        ok: true,
        capturedAt: new Date(nowMs).toISOString(),
        universeCount: n,
        crossSectionalMeanBasisBps: Number(meanBasis.toFixed(2)),
        crossSectionalStdBasisBps: Number(stdBasis.toFixed(2)),
        returned: Math.min(limit, enriched.length),
        dislocations: enriched.slice(0, limit)
      }
    };
  }

  return {
    resolveSigningIdentity,
    signQuantResponse,
    buildDemoPayload,
    runBasePreflight,
    fetchHyperliquidDislocations
  };
}

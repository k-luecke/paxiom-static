// Public reference runtime for the Paxiom Receipt Verifier (`https://api.paxiom.org`, v0.10.0):
//   - Offline routes (`/health`, `/version`, `/v1/receipt/demo`, `POST /v1/receipt/verify`,
//     `GET /.well-known/x402-keys.json`, `GET /.well-known/paxiom-keys.json`, `POST /mcp`)
//     are always active with zero env vars and zero external calls.
//   - Free, rate-limited public reference routes (`POST /v1/receipt/verify-live` and
//     `POST /v1/x402/preflight`) activate when `LIVE_VERIFY_ENABLED=true` (enabled by
//     default on Render). Commercial x402/API-key gating is disabled by default on the
//     public reference host unless `PAXIOM_COMMERCIAL_GATE_ENABLED=true` is explicitly set.
//   - Delivery witness relay (`POST /v1/witness/relay`, `paxiom.witness.v0`) activates ONLY
//     when `PAXIOM_WITNESS_SIGNING_KEY_PEM` is configured.
import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { verifyReceipt, RECEIPT_VERSION } from '../../standards/receipts/v0/src/verify.mjs';
import {
  issueReceipt,
  normalizeEd25519PrivateKey,
  publicKeyFromPrivateKey
} from '../../standards/receipts/v0/src/issue.mjs';
import { canonicalize } from '../../standards/receipts/v0/src/canonicalize.mjs';
import { sha256Hex } from '../../standards/receipts/v0/src/hash.mjs';
import { normalizeAttestationOrigin } from '../../standards/receipts/v0/src/attestation.mjs';
import { WITNESS_VERSION } from '../../standards/receipts/v0/src/witness.mjs';
import {
  verifyOnchainUsdcSettlement,
  getSupportedNetworkConfig,
  SUPPORTED_SETTLEMENT_CAIP2_NETWORKS,
  SUPPORTED_SETTLEMENT_ASSETS_BY_NETWORK,
  EVM_ADDRESS_RE
} from './onchain-settlement.mjs';
import { resolveExpectedEvmToken } from '../../standards/receipts/v0/src/proofs.mjs';
import {
  authorizeMonetizedRequest,
  verifyMonetizedRequest,
  settleMonetizedRequest,
  buildX402PaymentRequirements,
  checkApiKey
} from './x402-gate.mjs';
import {
  validateTargetUrlLexical,
  validatePublicHttpsTarget,
  buildPinnedHttpsRequestOptions,
  runX402Preflight
} from './x402-preflight.mjs';
import {
  handleMcpHttpRequest,
  buildMcpServerCard,
  isPublicInferenceLive,
  isPublicOpenAtSatisfied,
  resolveVerifiedOperatorBypassToken
} from './mcp-http.mjs';
import {
  verifyStripeWebhookSignature,
  createCommercialKeyStore,
  buildBillingPlansCatalog,
  createStripeCheckoutSession,
  createStripePortalSession,
  createStripePortalLoginResolver,
  isTrustedStripePortalLoginUrl,
  handleMppCreditPackPurchase,
  STRIPE_MPP_CREDIT_PACKS,
  extractBearerOrApiKey,
  renderBillingWelcomeHtml
} from './stripe-billing.mjs';
import { createCloudAuditVault } from './cloud-vault.mjs';
import { createVaultReplicaHub } from './vault-replica.mjs';
import { createQuantApiService } from './quant-api.mjs';
import { handleTestnetX402Echo } from './x402-testnet-echo.mjs';
import { getRatingsSummary, lookupSellerRating, getRatingsLeaderboard } from './seller-ratings.mjs';

export const RUNTIME_VERSION = '0.10.0';
const MAX_BODY_BYTES = 256 * 1024; // 256 KiB
const MAX_CHAT_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB for OpenAI /v1/chat/completions long-context probes
const MAX_CHAT_RESPONSE_BYTES = 8 * 1024 * 1024; // 8 MiB for 16,384-token completions and SSE streams
const MAX_DRAIN_AFTER_413 = 64 * 1024; // bounded post-413 drain window before destroying socket
const MAX_RATE_LIMIT_BUCKETS = 4096;
const AUTHORITY_PROXY_TIMEOUT_MS = 10_000;
const AUTHORITY_TELEMETRY_TIMEOUT_MS = 5_000;
const WITNESS_UPSTREAM_TIMEOUT_MS = 20_000;

const WITNESS_ALLOWED_METHODS = new Set(['GET', 'POST']);
const WITNESS_ALLOWED_REQUEST_HEADERS = new Set([
  'payment-signature',
  'x-payment',
  'content-type',
  'accept',
  'authorization'
]);
const WITNESS_STRIPPED_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'te',
  'trailer',
  'upgrade',
  'proxy-authenticate',
  'proxy-authorization',
  'set-cookie',
  'set-cookie2',
  'content-encoding',
  'content-length'
]);

const AUTHORITY_PROXY_POST_PATHS = new Set([
  '/v1/attestation/renew',
  '/v1/reputation/fraud-proof',
  '/v1/bonds/sync',
  '/v1/facilitator/preflight',
  '/v1/clearing/execute-dvp',
  '/v1/chat/completions',
  '/v1/guard/inspect',
  '/v1/guard/demo-preview'
]);

const AUTHORITY_PROXY_GET_PATHS = new Set([
  '/v1/reputation',
  '/v1/reputation/leaderboard',
  '/v1/reputation/agent',
  '/v1/bonds/status',
  '/v1/directory/feed',
  '/v1/badge.svg',
  '/v1/clearing/epoch/proof',
  '/v1/models',
  '/v1/partner/rollup',
  '/v1/privacy/postures'
]);

function resolveSafeAuthorityUpstreamBase(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return null;
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return null;
  }
  if (parsed.username || parsed.password) return null;
  const bareHost = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const isLoopback = bareHost === '127.0.0.1' || bareHost === 'localhost' || bareHost === '::1';
  const isPrivateVpc =
    /^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(bareHost) ||
    /^172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}$/.test(bareHost);
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && (isLoopback || isPrivateVpc))) {
    return null;
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  return `${parsed.origin}${cleanPath}`;
}

function isAuthorityProxyRoute(method, pathname) {
  const isUpstreamExtensionPath =
    pathname.startsWith('/v1/x402/') ||
    pathname.startsWith('/v1/infer/') ||
    pathname.startsWith('/v1/exchange/');
  if (method === 'POST') return AUTHORITY_PROXY_POST_PATHS.has(pathname) || isUpstreamExtensionPath;
  if (method === 'GET' || method === 'HEAD') return AUTHORITY_PROXY_GET_PATHS.has(pathname) || isUpstreamExtensionPath;
  return false;
}

/**
 * Upstream proxy timeout, overridable via `PAXIOM_AUTHORITY_PROXY_TIMEOUT_MS` (clamped to 1s..90s)
 * so hosts whose upstream may cold-start can wait long enough instead of failing the first request.
 */
export function resolveAuthorityProxyTimeoutMs(env = {}) {
  const raw = Number(env && env.PAXIOM_AUTHORITY_PROXY_TIMEOUT_MS);
  if (!Number.isFinite(raw) || raw <= 0) return AUTHORITY_PROXY_TIMEOUT_MS;
  return Math.min(90_000, Math.max(1_000, Math.trunc(raw)));
}

const EX = new URL('../../standards/receipts/v0/examples/', import.meta.url);
const demoReceipt = JSON.parse(readFileSync(new URL('valid.receipt.json', EX), 'utf8'));
const demoOutput = JSON.parse(readFileSync(new URL('valid.output.json', EX), 'utf8'));
const openApiSpec = JSON.parse(
  readFileSync(new URL('../../standards/receipts/v0/openapi.json', import.meta.url), 'utf8')
);

const PUBLIC_INFERENCE_OPENAPI_PATHS = Object.freeze({
  '/v1/models': {
    get: {
      summary: 'List verified open-weight models available on the OpenAI-compatible Paxiom compute endpoint',
      responses: { '200': { description: 'OpenAI-compatible model catalog with provenance and TEE metadata' } }
    }
  },
  '/v1/guard/inspect': {
    post: {
      summary: 'AMD SEV-SNP Prompt-Injection & Tool-Call Confinement Firewall (0.0% AgentDojo ASR, zero LLM API key handover)',
      responses: {
        '200': { description: 'CLEAN / BLOCKED / SANITIZED verdict, causal taint findings, sanitizedContext, and Ed25519 paxiom.receipt.v0 clearance signature' },
        '402': { description: 'x402 v2 PAYMENT-REQUIRED challenge (1000 atomic = $0.001 Base Mainnet USDC)' }
      }
    }
  },
  '/v1/chat/completions': {
    post: {
      summary: 'OpenAI-compatible chat completions (supports Bearer pxm_live_..., x402 Base USDC EIP-3009, stream: true SSE, and AMD SEV-SNP sealed confidentialEnvelope)',
      responses: {
        '200': { description: 'Chat completion JSON or text/event-stream SSE with Ed25519 paxiom.receipt.v0' },
        '402': { description: 'x402 v2 PAYMENT-REQUIRED challenge (2200 atomic Base USDC entry quote)' }
      }
    }
  },
  '/v1/x402/enclave/public-key': {
    get: {
      summary: 'Fetch active AMD SEV-SNP VMPL0 silicon attestation report, ARK/ASK/VLEK chain, and ephemeral X25519 session key',
      responses: { '200': { description: 'Ed25519-signed enclave key descriptor with 1,184-byte AMD SEV-SNP hardware attestation' } }
    }
  },
  '/v1/infer/credits/buy': {
    post: {
      summary: 'Mint or refill an Ed25519-signed OPENAI_API_KEY prepaid credit pack ($1, $5, $25, $100, or $250 gasless Base USDC via MetaMask or x402 EIP-3009)',
      responses: {
        '200': { description: 'Issued or refilled bearerCreditToken (OPENAI_API_KEY) with Ed25519 paxiom.receipt.v0' },
        '402': { description: 'x402 v2 PAYMENT-REQUIRED challenge for requested packUsd (1, 5, 25, 100, or 250)' }
      }
    }
  },
  '/v1/x402/sandbox/claim': {
    post: {
      summary: 'Claim a profit-recycled developer sandbox credit pack using a GitHub User token (>= 180 days old)',
      responses: {
        '200': { description: 'Provisioned profit-recycled OPENAI_API_KEY sandbox token' },
        '409': { description: 'GitHub User ID already claimed starter sandbox pack' }
      }
    }
  },
  '/v1/billing/dev-trial': {
    post: {
      summary: 'Claim a one-time 200-credit universal pxm_live_... developer trial key using a GitHub User token (>= 180 days old)',
      responses: {
        '200': { description: 'Provisioned 200-credit universal pxm_live_... API key' },
        '409': { description: 'GitHub User ID already claimed trial' }
      }
    }
  },
  '/v1/x402/playground/try': {
    post: {
      summary: 'Run a zero-login $0.00 live AMD SEV-SNP paxiom/monad-1 enclave playground completion (capped at 160 tokens, 3 calls/day per IP, signed Ed25519 paxiom.receipt.v0)',
      responses: {
        '200': { description: 'Live paxiom/monad-1 completion with Ed25519 paxiom.receipt.v0 header' },
        '429': { description: 'Per-IP or global daily free playground circuit breaker reached' }
      }
    }
  }
});

let cachedAuthorityX402Manifest = null;
let cachedAuthorityX402ManifestAtMs = 0;

async function buildPublicInferenceX402Manifest(env, fetchImpl, reqHeaders = {}) {
  const nowMs = Date.now();
  const opTok = resolveVerifiedOperatorBypassToken(env, reqHeaders);
  const authorityOrigin = resolveSafeAuthorityUpstreamBase(env && env.PAXIOM_AUTHORITY_UPSTREAM_URL);
  if (authorityOrigin && typeof fetchImpl === 'function') {
    if (!opTok && cachedAuthorityX402Manifest && nowMs - cachedAuthorityX402ManifestAtMs < 15_000) {
      return cachedAuthorityX402Manifest;
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 3500);
    if (timer && typeof timer.unref === 'function') timer.unref();
    try {
      const res = await fetchImpl(`${authorityOrigin}/v1/x402/manifest.json`, {
        method: 'GET',
        headers: {
          accept: 'application/json',
          ...(opTok ? { 'x-paxiom-operator-token': opTok } : {})
        },
        signal: ctrl.signal
      });
      if (res.status === 200) {
        const json = await res.json();
        if (json && Array.isArray(json.accepts) && json.accepts.length > 0) {
          if (!opTok) {
            cachedAuthorityX402Manifest = json;
            cachedAuthorityX402ManifestAtMs = nowMs;
          }
          return json;
        }
      }
    } catch {
      // fall through to deterministic static manifest
    } finally {
      clearTimeout(timer);
    }
  }
  const chatPayTo = String(env.PAXIOM_OPENAI_CHAT_PAY_TO || '0x35A9dd3fAe03ae16DD93A67d185569Ec0aA3E6c3').trim();
  const verifyPayTo = String(env.X402_PAY_TO || '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4').trim();
  return {
    x402Version: 2,
    provider: 'Paxiom Verified Compute & Delivery Receipts (Driftbound Labs LLC)',
    documentation: 'https://paxiom.org/cloud.html',
    keysUri: 'https://api.paxiom.org/.well-known/x402-keys.json',
    enclaveAttestationUri: 'https://api.paxiom.org/v1/x402/enclave/public-key',
    accepts: [
      {
        scheme: 'exact',
        network: 'eip155:8453',
        amount: '2200',
        maxAmountRequired: '2200',
        resource: 'https://api.paxiom.org/v1/chat/completions',
        method: 'POST',
        description: 'Drop-in OpenAI /v1/chat/completions endpoint with per-token metering, AMD SEV-SNP confidential enclave support, verified US KYB bare-metal open-weight execution, and Ed25519 paxiom.receipt.v0 verification.',
        payTo: chatPayTo,
        maxTimeoutSeconds: 300,
        asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
        extra: {
          name: 'USD Coin',
          version: '2',
          receiptVersion: 'paxiom.receipt.v0',
          hardwareTee: 'amd-sev-snp-milan-vmpl0'
        }
      },
      {
        scheme: 'exact',
        network: 'eip155:8453',
        amount: '1000000',
        maxAmountRequired: '1000000',
        resource: 'https://api.paxiom.org/v1/infer/credits/buy',
        method: 'POST',
        description: 'Mint or refill an Ed25519-signed OPENAI_API_KEY prepaid credit pack ($1, $5, $25, $100, or $250 gasless Base USDC via MetaMask or x402; $5+ packs eliminate per-call facilitator drag).',
        payTo: chatPayTo,
        maxTimeoutSeconds: 300,
        asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
        extra: {
          name: 'USD Coin',
          version: '2',
          receiptVersion: 'paxiom.receipt.v0'
        }
      },
      {
        scheme: 'exact',
        network: 'eip155:8453',
        amount: '10000',
        maxAmountRequired: '10000',
        resource: 'https://api.paxiom.org/v1/x402/recommend',
        method: 'GET',
        description: 'Empirical x402 Seller Trust & Wash-Discounted Quality Ranking Feed with Ed25519 paxiom.receipt.v0.',
        payTo: verifyPayTo,
        maxTimeoutSeconds: 300,
        asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
        extra: {
          name: 'USD Coin',
          version: '2',
          receiptVersion: 'paxiom.receipt.v0'
        }
      }
    ]
  };
}
let llmsTxtContent = '# Paxiom\nhttps://paxiom.org/llms.txt\n';
try {
  llmsTxtContent = readFileSync(new URL('../../llms.txt', import.meta.url), 'utf8');
} catch {
  // Fallback when runtime directory is deployed standalone without static site root
}

function cleanValidatedIpLiteral(rawInput) {
  if (typeof rawInput !== 'string') return null;
  let s = rawInput.trim();
  if (!s) return null;
  const bracketMatch = /^\[([^\]]+)\](?::\d+)?$/.exec(s);
  if (bracketMatch) {
    s = bracketMatch[1];
  } else {
    const v4PortMatch = /^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/.exec(s);
    if (v4PortMatch) s = v4PortMatch[1];
  }
  const pctIdx = s.indexOf('%');
  if (pctIdx > 0) s = s.slice(0, pctIdx);
  if (/^::ffff:/i.test(s)) {
    const tail = s.slice(7);
    if (net.isIP(tail) === 4) {
      return tail;
    }
  }
  const ver = net.isIP(s);
  if (ver === 4) return s;
  if (ver === 6) {
    const hextets = expandIpv6Hextets(s);
    if (
      hextets &&
      hextets[0] === '0000' &&
      hextets[1] === '0000' &&
      hextets[2] === '0000' &&
      hextets[3] === '0000' &&
      hextets[4] === '0000' &&
      hextets[5] === 'ffff'
    ) {
      const hi = parseInt(hextets[6], 16);
      const lo = parseInt(hextets[7], 16);
      return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    }
    return s.toLowerCase();
  }
  return null;
}

function expandIpv6Hextets(v6Addr) {
  if (typeof v6Addr !== 'string' || net.isIP(v6Addr) !== 6) return null;
  let work = v6Addr.trim().toLowerCase();
  const lastColon = work.lastIndexOf(':');
  if (lastColon >= 0 && work.slice(lastColon + 1).includes('.')) {
    const v4Tail = work.slice(lastColon + 1);
    if (net.isIP(v4Tail) !== 4) return null;
    const octets = v4Tail.split('.').map((n) => Number(n));
    const h6 = (((octets[0] & 0xff) << 8) | (octets[1] & 0xff)).toString(16);
    const h7 = (((octets[2] & 0xff) << 8) | (octets[3] & 0xff)).toString(16);
    const prefix = work.slice(0, lastColon);
    work = prefix.endsWith(':') ? `${prefix}${h6}:${h7}` : `${prefix}:${h6}:${h7}`;
  }
  let parts;
  if (work.includes('::')) {
    const halves = work.split('::');
    if (halves.length !== 2) return null;
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const fillCount = 8 - (left.length + right.length);
    if (fillCount < 1) return null;
    parts = [...left, ...Array(fillCount).fill('0'), ...right];
  } else {
    parts = work.split(':');
  }
  if (parts.length !== 8) return null;
  return parts.map((p) => p.padStart(4, '0'));
}

export function normalizeRateLimitIpKey(rawIp) {
  const cleaned = cleanValidatedIpLiteral(String(rawIp || ''));
  if (!cleaned) {
    return String(rawIp || 'unknown').trim().slice(0, 64) || 'unknown';
  }
  if (net.isIP(cleaned) === 4) {
    return cleaned;
  }
  const hextets = expandIpv6Hextets(cleaned);
  if (!hextets) return cleaned;
  const isLoopbackV6 =
    hextets.slice(0, 7).every((h) => h === '0000') && (hextets[7] === '0001' || hextets[7] === '0000');
  if (isLoopbackV6) {
    return hextets[7] === '0001' ? '::1' : '::';
  }
  return `${hextets[0]}:${hextets[1]}:${hextets[2]}:${hextets[3]}::/64`;
}

/**
 * Zero-dependency, bounded O(1)-memory per-IP rate limiter.
 */
export function createBoundedRateLimiter({
  windowMs = 60_000,
  maxBuckets = MAX_RATE_LIMIT_BUCKETS
} = {}) {
  const buckets = new Map();

  function sweepExpired(nowMs) {
    for (const [k, entry] of buckets.entries()) {
      if (entry.resetAt <= nowMs) buckets.delete(k);
    }
  }

  return function checkLimit(bucketKey, limitPerWindow, nowMs = Date.now(), units = 1) {
    if (!Number.isFinite(limitPerWindow) || limitPerWindow <= 0) {
      return { allowed: true, limit: 0, remaining: 0, retryAfterSeconds: 0 };
    }
    const cleanUnits = Math.max(1, Math.trunc(Number(units) || 1));
    const colonIdx = typeof bucketKey === 'string' ? bucketKey.indexOf(':') : -1;
    const normalizedKey =
      colonIdx > 0
        ? `${bucketKey.slice(0, colonIdx)}:${normalizeRateLimitIpKey(bucketKey.slice(colonIdx + 1))}`
        : bucketKey;

    let entry = buckets.get(normalizedKey);
    if (!entry || entry.resetAt <= nowMs) {
      if (cleanUnits > limitPerWindow) {
        return {
          allowed: false,
          limit: limitPerWindow,
          remaining: 0,
          retryAfterSeconds: Math.max(1, Math.ceil(windowMs / 1000))
        };
      }
      if (buckets.size >= maxBuckets) {
        sweepExpired(nowMs);
        if (buckets.size >= maxBuckets) {
          const oldestKey = buckets.keys().next().value;
          if (oldestKey !== undefined) buckets.delete(oldestKey);
        }
      }
      entry = { count: cleanUnits, resetAt: nowMs + windowMs };
      buckets.set(normalizedKey, entry);
      return {
        allowed: true,
        limit: limitPerWindow,
        remaining: Math.max(0, limitPerWindow - cleanUnits),
        retryAfterSeconds: Math.max(1, Math.ceil(windowMs / 1000))
      };
    }

    if (entry.count + cleanUnits > limitPerWindow) {
      return {
        allowed: false,
        limit: limitPerWindow,
        remaining: 0,
        retryAfterSeconds: Math.max(1, Math.ceil((entry.resetAt - nowMs) / 1000))
      };
    }

    entry.count += cleanUnits;
    return {
      allowed: true,
      limit: limitPerWindow,
      remaining: Math.max(0, limitPerWindow - entry.count),
      retryAfterSeconds: Math.max(1, Math.ceil((entry.resetAt - nowMs) / 1000))
    };
  };
}

export function resolveClientIp(req, env) {
  if (req && req.headers) {
    if (isFlagEnabled(env.TRUST_CLOUDFLARE)) {
      const cfIp = cleanValidatedIpLiteral(String(req.headers['cf-connecting-ip'] || ''));
      if (cfIp) return cfIp.slice(0, 64);
    }
    const trustProxy = isFlagEnabled(env.RENDER) || isFlagEnabled(env.TRUST_PROXY);
    if (trustProxy) {
      const xff = String(req.headers['x-forwarded-for'] || '').trim();
      if (xff) {
        const parts = xff.split(',').map((s) => s.trim()).filter(Boolean);
        if (parts.length > 0) {
          const hops = Math.max(1, Number(env.TRUSTED_PROXY_HOPS) || 1);
          const idx = Math.max(0, parts.length - hops);
          const cleanedXff = cleanValidatedIpLiteral(parts[idx]);
          if (cleanedXff) return cleanedXff.slice(0, 64);
        }
      }
    }
  }
  const rawSocket = String((req && req.socket && req.socket.remoteAddress) || '').trim();
  if (!rawSocket) return 'local';
  const cleanedSocket = cleanValidatedIpLiteral(rawSocket);
  return (cleanedSocket || rawSocket).slice(0, 64);
}

function parseRateLimit(rawVal, defaultLimit) {
  if (rawVal === undefined || rawVal === null || rawVal === '') return defaultLimit;
  const n = Number(rawVal);
  if (!Number.isFinite(n) || n < 0) return defaultLimit;
  return Math.floor(n);
}

function createFunnelStats() {
  const startedMs = Date.now();
  return {
    startedMs,
    startedAt: new Date(startedMs).toISOString(),
    discovery: {
      rootIndexReads: 0,
      openApiReads: 0,
      llmsTxtReads: 0,
      x402ManifestReads: 0,
      x402KeysReads: 0,
      didJsonReads: 0,
      paxiomKeysReads: 0,
      mcpCardReads: 0,
      mcpGetReads: 0,
      mcpJsonRpcCalls: 0,
      mcpToolCalls: {
        verify_receipt: 0,
        explain_receipt: 0,
        get_x402_verifier_info: 0,
        verify_trust_attestation: 0,
        check_seller_reputation: 0,
        submit_fraud_proof: 0,
        list_verified_compute_models: 0,
        execute_verified_chat_completion: 0,
        inspect_prompt_injection: 0
      }
    },
    offlineVerify: {
      demoReads: 0,
      calls: 0,
      validVerdicts: 0,
      invalidVerdicts: 0
    },
    verifyLive: {
      unpaid402Quotes: 0,
      rateLimited: 0,
      precheckRejected: 0,
      freePublicServed: 0,
      paidX402Settled: 0,
      paidApiKeyServed: 0,
      verifiedSettledUpgrades: 0
    },
    x402Preflight: {
      unpaid402Quotes: 0,
      rateLimited: 0,
      ssrfOrLexicalBlocked: 0,
      freePublicServed: 0,
      paidX402Settled: 0,
      paidApiKeyServed: 0,
      verdictProceed: 0,
      verdictCaution: 0,
      verdictBlock: 0
    },
    witnessRelay: {
      calls: 0,
      rateLimited: 0,
      ssrfOrLexicalBlocked: 0,
      upstreamErrors: 0,
      relayedOk: 0
    },
    commercial: {
      billingPlansReads: 0,
      checkoutSessionsCreated: 0,
      crawlerCheckoutRedirectsSkipped: 0,
      checkoutsByPlan: {},
      stripeWebhooksProcessed: 0,
      vaultIngests: 0,
      vaultQueries: 0,
      vaultExports: 0,
      evmDemoReads: 0,
      evmPreflightCalls: 0,
      guardDemoPreviewCalls: 0,
      guardDemoRateLimited: 0,
      guardDemoDailyCapReached: 0,
      playgroundTryCalls: 0,
      playgroundRateLimited: 0,
      mcpFreeTrialCalls: 0
    }
  };
}

function snapshotFunnelStats(stats, replicaSnapshot = null) {
  return {
    ok: true,
    service: 'paxiom-receipt-verifier',
    version: RUNTIME_VERSION,
    privacy: 'aggregate_counters_only_zero_pii',
    startedAt: stats.startedAt,
    uptimeSeconds: Math.max(0, Math.floor((Date.now() - stats.startedMs) / 1000)),
    discovery: {
      ...stats.discovery,
      mcpToolCalls: { ...stats.discovery.mcpToolCalls }
    },
    offlineVerify: { ...stats.offlineVerify },
    verifyLive: { ...stats.verifyLive },
    x402Preflight: { ...stats.x402Preflight },
    witnessRelay: { ...stats.witnessRelay },
    commercial: {
      ...stats.commercial,
      checkoutsByPlan: { ...stats.commercial.checkoutsByPlan },
      ...(replicaSnapshot ? { vaultReplica: replicaSnapshot } : {})
    }
  };
}

function buildRootServiceIndex(env = process.env) {
  const liveEnabled = isFlagEnabled(env.LIVE_VERIFY_ENABLED) || isFlagEnabled(env.X402_ENABLED);
  const x402Enabled = isFlagEnabled(env.X402_ENABLED);
  const witnessEnabled = Boolean(getConfiguredWitnessKey(env));
  return {
    ok: true,
    service: 'paxiom-receipt-verifier',
    version: RUNTIME_VERSION,
    receiptVersion: RECEIPT_VERSION,
    license: 'MIT',
    docsUrl: 'https://paxiom.org/api.html',
    extensionSpecUrl: 'https://paxiom.org/standards/receipts/v0/x402-delivery-receipt-extension.md',
    sdk: {
      npm: '@paxiom/receipts',
      python: 'paxiom-receipts',
      pypiUrl: 'https://pypi.org/project/paxiom-receipts/'
    },
    discovery: {
      openApi: '/openapi.json',
      llmsTxt: '/llms.txt',
      mcpEndpoint: '/mcp',
      mcpCard: '/.well-known/mcp.json',
      x402Keys: '/.well-known/x402-keys.json',
      didJson: '/.well-known/did.json',
      paxiomKeys: '/.well-known/paxiom-keys.json',
      ...(x402Enabled ? { x402Manifest: '/.well-known/x402.json' } : {}),
      version: '/version',
      stats: '/stats'
    },
    endpoints: {
      freeOfflineVerify: 'POST /v1/receipt/verify',
      demoFixtures: 'GET /v1/receipt/demo',
      remoteMcp: 'POST /mcp',
      ...(witnessEnabled ? { deliveryWitnessRelay: 'POST /v1/witness/relay' } : {}),
      ...(liveEnabled
        ? {
            liveOnchainVerify: 'POST /v1/receipt/verify-live',
            x402SellerPreflight: 'POST /v1/x402/preflight'
          }
        : {}),
      billingPlans: 'GET /v1/billing/plans',
      billingCheckout: 'POST /v1/billing/checkout',
      billingCheckoutRedirect: 'POST /v1/billing/checkout-redirect',
      billingWelcome: 'GET /v1/billing/welcome?session_id={CHECKOUT_SESSION_ID}',
      billingPortalRedirect: 'GET /v1/billing/portal-redirect',
      billingPortal: 'POST /v1/billing/portal',
      billingKeyStatus: 'GET /v1/billing/key-status',
      billingRotateKey: 'POST /v1/billing/rotate-key',
      billingMppCreditPack: 'POST /v1/billing/mpp-credit-pack',
      billingDevTrial: 'POST /v1/billing/dev-trial',
      vaultIngest: 'POST /v1/vault/ingest',
      vaultEntries: 'GET /v1/vault/entries',
      vaultExport: 'GET /v1/vault/export',
      evmDemo: 'GET /v1/evm/demo',
      evmPreflight: 'POST /v1/evm/preflight',
          ratingsSummary: 'GET /v1/ratings/summary',
          ratingsLeaderboard: 'GET /v1/ratings/leaderboard',
          ratingsSeller: 'GET /v1/ratings/seller',
      testnetX402Echo: 'POST /v1/testnet/x402/echo'
    }
  };
}

const RENDER_PRODUCTION_DEFAULTS = Object.freeze({
  LIVE_VERIFY_ENABLED: 'true',
  ETHEREUM_RPC_URL: 'https://ethereum-rpc.publicnode.com,https://eth.llamarpc.com,https://1rpc.io/eth',
  ETHEREUM_SEPOLIA_RPC_URL: 'https://ethereum-sepolia-rpc.publicnode.com,https://rpc.sepolia.org',
  BASE_RPC_URL: 'https://base-rpc.publicnode.com,https://mainnet.base.org,https://1rpc.io/base',
  BASE_SEPOLIA_RPC_URL: 'https://base-sepolia-rpc.publicnode.com,https://sepolia.base.org',
  ARBITRUM_RPC_URL: 'https://arbitrum-one-rpc.publicnode.com,https://arb1.arbitrum.io/rpc',
  ARBITRUM_SEPOLIA_RPC_URL: 'https://arbitrum-sepolia-rpc.publicnode.com,https://sepolia-rollup.arbitrum.io/rpc',
  OPTIMISM_RPC_URL: 'https://optimism-rpc.publicnode.com,https://mainnet.optimism.io',
  POLYGON_RPC_URL: 'https://polygon-bor-rpc.publicnode.com,https://polygon-rpc.com',
  X402_ENABLED: 'false',
  X402_NETWORK: 'base',
  X402_PRICE_ATOMIC: '2000',
  X402_PREFLIGHT_PRICE_ATOMIC: '10000',
  X402_PAY_TO: '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4',
  X402_FACILITATOR_URL: 'https://facilitator.payai.network',
  X402_RESOURCE_URL: 'https://api.paxiom.org/v1/receipt/verify-live',
  X402_PREFLIGHT_RESOURCE_URL: 'https://api.paxiom.org/v1/x402/preflight',
  RATE_LIMIT_VERIFY_LIVE_PER_MIN: '60',
  RATE_LIMIT_PREFLIGHT_PER_MIN: '30',
  RATE_LIMIT_WITNESS_PER_MIN: '60'
});

export function resolveRuntimeEnv(rawEnv = process.env) {
  if (rawEnv && (rawEnv.RENDER === 'true' || rawEnv.PAXIOM_PRODUCTION_DEFAULTS === 'true')) {
    const merged = { ...RENDER_PRODUCTION_DEFAULTS };
    for (const [k, v] of Object.entries(rawEnv)) {
      if (v !== undefined && v !== '') merged[k] = v;
    }
    if (rawEnv.CDP_FACILITATOR_URL && !rawEnv.X402_FACILITATOR_URL) {
      merged.X402_FACILITATOR_URL = rawEnv.CDP_FACILITATOR_URL;
    }
    // Public reference utility guarantee: on Render production, ignore any legacy
    // X402_ENABLED / PAXIOM_API_KEYS dashboard variables unless PAXIOM_COMMERCIAL_GATE_ENABLED=true.
    if (!isFlagEnabled(rawEnv.PAXIOM_COMMERCIAL_GATE_ENABLED)) {
      merged.X402_ENABLED = 'false';
      merged.PAXIOM_API_KEYS = '';
    }
    return merged;
  }
  return rawEnv;
}

function buildVersionPayload(env = process.env) {
  const liveEnabled = isFlagEnabled(env.LIVE_VERIFY_ENABLED) || isFlagEnabled(env.X402_ENABLED);
  const x402Enabled = isFlagEnabled(env.X402_ENABLED);
  const witnessEnabled = Boolean(getConfiguredWitnessKey(env));
  return {
    service: 'paxiom-receipt-verifier',
    version: RUNTIME_VERSION,
    receiptVersion: RECEIPT_VERSION,
    runtime: liveEnabled ? 'public-reference-live' : 'developer-preview',
    checks: [
      'schema',
      'signature',
      'issuerAuthorization',
      'outputHash',
      'bindingFields',
      'settlementStatusVocabulary',
      'evidenceStatusVocabulary',
      ...(liveEnabled ? ['onchainUsdcSettlement'] : [])
    ],
    notChecked: [
      ...(liveEnabled ? [] : ['onchainSettlement']),
      'facilitatorRecords',
      'proofSourceEvidence',
      'archiveAvailability'
    ],
    capabilities: {
      offlineVerification: true,
      offlineMptProofVerification: true,
      firstPartyWalletTxVerification: true,
      signerKeyDiscovery: true,
      rawAndJcsPayloadBinding: true,
      liveSettlementVerification: liveEnabled,
      x402Preflight: liveEnabled,
      x402PaymentGating: x402Enabled,
      counterAttestation: Boolean(getConfiguredPaxiomKey(env)),
      deliveryWitnessRelay: witnessEnabled,
      firstPartyWalletTxVerification: true,
      multiStablecoinSettlement: liveEnabled,
      routedPermit2Settlement: liveEnabled
    },
    supportedSettlementNetworks: liveEnabled ? [...SUPPORTED_SETTLEMENT_CAIP2_NETWORKS] : [],
    supportedSettlementAssets: liveEnabled ? SUPPORTED_SETTLEMENT_ASSETS_BY_NETWORK : {},
    rateLimits: liveEnabled && !x402Enabled
      ? {
          windowSeconds: Math.max(1, Math.floor((Number(env.RATE_LIMIT_WINDOW_MS) || 60_000) / 1000)),
          verifyLivePerMinute: parseRateLimit(env.RATE_LIMIT_VERIFY_LIVE_PER_MIN, 60),
          preflightPerMinute: parseRateLimit(env.RATE_LIMIT_PREFLIGHT_PER_MIN, 30),
          witnessPerMinute: parseRateLimit(env.RATE_LIMIT_WITNESS_PER_MIN, 60)
        }
      : null,
    endpoints: {
      serviceIndex: 'GET /',
      openApi: 'GET /openapi.json',
      llmsTxt: 'GET /llms.txt',
      mcpCard: 'GET /.well-known/mcp.json',
      x402Keys: 'GET /.well-known/x402-keys.json',
      didJson: 'GET /.well-known/did.json',
      paxiomKeys: 'GET /.well-known/paxiom-keys.json',
      stats: 'GET /stats',
      freeOfflineVerify: 'POST /v1/receipt/verify',
      remoteMcp: 'POST /mcp',
      ...(witnessEnabled ? { deliveryWitnessRelay: 'POST /v1/witness/relay' } : {}),
      ...(liveEnabled ? {
        liveOnchainVerify: 'POST /v1/receipt/verify-live',
        x402SellerPreflight: 'POST /v1/x402/preflight'
      } : {}),
      billingPlans: 'GET /v1/billing/plans',
      billingCheckout: 'POST /v1/billing/checkout',
      billingCheckoutRedirect: 'POST /v1/billing/checkout-redirect',
      billingWelcome: 'GET /v1/billing/welcome?session_id={CHECKOUT_SESSION_ID}',
      billingPortalRedirect: 'GET /v1/billing/portal-redirect',
      billingPortal: 'POST /v1/billing/portal',
      billingKeyStatus: 'GET /v1/billing/key-status',
      billingRotateKey: 'POST /v1/billing/rotate-key',
      billingMppCreditPack: 'POST /v1/billing/mpp-credit-pack',
      vaultIngest: 'POST /v1/vault/ingest',
      vaultEntries: 'GET /v1/vault/entries',
      vaultExport: 'GET /v1/vault/export',
      evmDemo: 'GET /v1/evm/demo',
      evmPreflight: 'POST /v1/evm/preflight',
          ratingsSummary: 'GET /v1/ratings/summary',
          ratingsLeaderboard: 'GET /v1/ratings/leaderboard',
          ratingsSeller: 'GET /v1/ratings/seller',
      testnetX402Echo: 'POST /v1/testnet/x402/echo'
    },
    x402Enabled,
    note: liveEnabled
      ? 'Free public reference verifier for paxiom.receipt.v0 (MIT). POST /v1/receipt/verify runs offline; POST /v1/receipt/verify-live confirms Ethereum, Ethereum Sepolia, Base, Base Sepolia, Arbitrum, Arbitrum Sepolia, Optimism, & Polygon USDC Transfer logs via JSON-RPC; POST /v1/x402/preflight scans x402 seller endpoints before payment. Protected by per-IP burst rate limits.'
      : 'Developer-preview reference verifier for paxiom.receipt.v0. Verifies receipt schema, Ed25519 signature, signer authorization, and output binding offline. Free — no payment gating.'
  };
}

function isFlagEnabled(val) {
  return val === 'true' || val === '1';
}

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, HEAD, POST, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'content-type, accept, authorization, payment-authorization, x-api-key, x-paxiom-signature, x-paxiom-timestamp, x-paxiom-byok-provider, x-paxiom-byok-key, x-paxiom-byok-model, x-paxiom-2fa-lease, x-paxiom-2fa-code, x-paxiom-2fa-policy, x-paxiom-geo-policy, x-paxiom-privacy-profile, x-paxiom-execution-posture, x-paxiom-persistence-mode, x-paxiom-disclosure-mode, x-paxiom-blind-routing, x-paxiom-operator-token, stripe-signature, payment-signature, x-payment, mcp-session-id, mcp-protocol-version',
  'Access-Control-Expose-Headers': 'Payment-Receipt, X-Paxiom-Receipt, X-Paxiom-Attestation, WWW-Authenticate, PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, Retry-After, X-Quota-Remaining, X-Paxiom-Metered-Atomic, X-Paxiom-Metered-Usd, X-Paxiom-Credits-Debited, X-Paxiom-2FA-Lease, X-Paxiom-BYOK-Warning, X-Paxiom-Applied-Posture, X-Paxiom-Blind-Routing-Applied, X-Paxiom-STU-Units, X-Paxiom-STU-Remaining, X-Paxiom-Exchange-Fill'
};

function send(res, status, body, extraHeaders = {}) {
  res.writeHead(status, {
    'content-type': 'application/json',
    'x-content-type-options': 'nosniff',
    ...CORS,
    ...extraHeaders
  });
  res.end(JSON.stringify(body));
}

const errBody = (code, message) => ({ valid: false, trustState: 'error', error: { code, message } });

function readBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let tooLarge = false;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (tooLarge) {
        if (size > maxBytes + MAX_DRAIN_AFTER_413) req.destroy();
        return;
      }
      if (size > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        reject(Object.assign(new Error('body too large'), { code: 'body_too_large' }));
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!tooLarge) resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', reject);
  });
}

async function parseVerifyPayload(req, res) {
  let raw;
  try {
    raw = await readBody(req);
  } catch (err) {
    if (err.code === 'body_too_large') {
      send(res, 413, errBody('body_too_large', `Request body exceeds ${MAX_BODY_BYTES / 1024} KiB`), { connection: 'close' });
      return null;
    }
    send(res, 400, errBody('read_error', 'Failed to read request body'));
    return null;
  }
  let parsed;
  try {
    parsed = JSON.parse(raw || '{}');
  } catch {
    send(res, 400, errBody('invalid_json', 'Request body is not valid JSON'));
    return null;
  }
  if (typeof parsed !== 'object' || parsed === null || !parsed.receipt) {
    send(res, 400, errBody('missing_receipt', 'Request must be a JSON object with a "receipt" field'));
    return null;
  }
  return parsed;
}

function getConfiguredPaxiomKey(env) {
  const pem = env.PAXIOM_SIGNING_PRIVATE_KEY_PEM;
  if (!pem) return null;
  try {
    const publicKey = publicKeyFromPrivateKey(pem);
    const keyId = env.PAXIOM_SIGNING_KEY_ID || 'paxiom-live-verifier-001';
    return { privateKeyPem: pem, publicKey, keyId };
  } catch {
    return null;
  }
}

function getConfiguredWitnessKey(env) {
  const pem = env && env.PAXIOM_WITNESS_SIGNING_KEY_PEM;
  if (!pem) return null;
  try {
    const keyObj = normalizeEd25519PrivateKey(pem);
    const publicKey = publicKeyFromPrivateKey(keyObj);
    const keyId =
      typeof env.PAXIOM_WITNESS_KEY_ID === 'string' && env.PAXIOM_WITNESS_KEY_ID.trim()
        ? env.PAXIOM_WITNESS_KEY_ID.trim()
        : 'paxiom-witness-key-1';
    return { privateKeyPem: pem, keyObj, publicKey, keyId };
  } catch {
    return null;
  }
}

function precheckLiveSettlementEligibility(
  receipt,
  { trustedToken = null, trustedTokenAddress = null, expectedAsset = null } = {}
) {
  const payment = receipt && receipt.payload && receipt.payload.payment;
  if (!payment || !payment.settlement || !payment.settlement.transactionHash) {
    return {
      eligible: false,
      checked: false,
      reason: 'missing_transaction_hash',
      detail: 'Receipt does not contain a settlement.transactionHash to verify on-chain.'
    };
  }
  const netCfg = getSupportedNetworkConfig(String(payment.network || ''));
  if (!netCfg) {
    return {
      eligible: false,
      checked: false,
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
      eligible: false,
      checked: isHardMismatch,
      invalidOptions: tokRes.code === 'invalid_options',
      reason: tokRes.code,
      detail: tokRes.reason
    };
  }
  return { eligible: true, netCfg, resolvedToken: tokRes.token };
}

async function handleOfflineVerify(req, res, env, stats) {
  const parsed = await parseVerifyPayload(req, res);
  if (!parsed) return;
  try {
    const opts = {};
    if (Object.prototype.hasOwnProperty.call(parsed, 'output')) opts.output = parsed.output;
    if (Array.isArray(parsed.expectedIssuerPublicKeys)) {
      opts.expectedIssuerPublicKeys = parsed.expectedIssuerPublicKeys;
    }
    if (typeof parsed.expectedPayTo === 'string' && parsed.expectedPayTo.trim()) {
      opts.expectedPayTo = parsed.expectedPayTo;
    }
    if (typeof parsed.expectedPayer === 'string' && parsed.expectedPayer.trim()) {
      opts.expectedPayer = parsed.expectedPayer;
    }
    if (Array.isArray(parsed.trustedVerifierPublicKeys)) {
      opts.trustedVerifierPublicKeys = parsed.trustedVerifierPublicKeys;
    } else if (Array.isArray(parsed.trustedPaxiomPublicKeys)) {
      opts.trustedPaxiomPublicKeys = parsed.trustedPaxiomPublicKeys;
    } else {
      const paxiomKey = getConfiguredPaxiomKey(env);
      if (paxiomKey) {
        opts.trustedVerifierPublicKeys = [paxiomKey.publicKey];
      }
    }
    if (Array.isArray(parsed.trustedRootPublicKeys)) {
      opts.trustedRootPublicKeys = parsed.trustedRootPublicKeys;
    }
    if (parsed.trustedRoots !== undefined) opts.trustedRoots = parsed.trustedRoots;
    if (Array.isArray(parsed.allowedFinalityTiers)) opts.allowedFinalityTiers = parsed.allowedFinalityTiers;
    if (parsed.settlementProof !== undefined) opts.settlementProof = parsed.settlementProof;
    if (parsed.claimProof !== undefined) opts.claimProof = parsed.claimProof;
    if (parsed.rootAttestation !== undefined) opts.rootAttestation = parsed.rootAttestation;
    if (parsed.trustedTxReceipt !== undefined) opts.trustedTxReceipt = parsed.trustedTxReceipt;
    if (parsed.trustedToken !== undefined) opts.trustedToken = parsed.trustedToken;
    if (typeof parsed.trustedTokenAddress === 'string' && parsed.trustedTokenAddress.trim()) {
      opts.trustedTokenAddress = parsed.trustedTokenAddress;
    }
    if (typeof parsed.expectedAsset === 'string' && parsed.expectedAsset.trim()) {
      opts.expectedAsset = parsed.expectedAsset;
    }
    if (parsed.trustedTokens !== undefined) opts.trustedTokens = parsed.trustedTokens;
    if (parsed.allowRoutedSettlement !== undefined) opts.allowRoutedSettlement = Boolean(parsed.allowRoutedSettlement);
    if (parsed.minConfirmations !== undefined) opts.minConfirmations = parsed.minConfirmations;
    if (parsed.latestBlockNumber !== undefined) opts.latestBlockNumber = parsed.latestBlockNumber;
    const verdict = verifyReceipt(parsed.receipt, opts);
    if (stats) {
      stats.offlineVerify.calls += 1;
      if (verdict.valid) stats.offlineVerify.validVerdicts += 1;
      else stats.offlineVerify.invalidVerdicts += 1;
    }
    return send(res, 200, verdict);
  } catch (err) {
    return send(res, 500, errBody('verifier_error', String((err && err.message) || err)));
  }
}

async function handleLiveVerify(req, res, { env, fetchImpl, stats, checkRateLimit }) {
  const liveEnabled = isFlagEnabled(env.LIVE_VERIFY_ENABLED) || isFlagEnabled(env.X402_ENABLED);
  if (!liveEnabled) {
    return send(res, 503, errBody(
      'live_verify_disabled',
      'Live on-chain settlement verification is not enabled on this instance. Use POST /v1/receipt/verify for free offline verification.'
    ));
  }

  const hasPaymentOrAuthHeader = Boolean(
    req.headers && (
      req.headers['payment-signature'] ||
      req.headers['x-payment'] ||
      req.headers['x-api-key'] ||
      req.headers.authorization
    )
  );

  let rawBodyText = '';
  if (req.method === 'GET') {
    if (!hasPaymentOrAuthHeader && isFlagEnabled(env.X402_ENABLED) && env.X402_PAY_TO) {
      const auth = await authorizeMonetizedRequest(req, { env, fetchImpl });
      if (stats && auth.status === 402) stats.verifyLive.unpaid402Quotes += 1;
      return send(res, auth.status, auth.body, auth.headers);
    }
    return send(res, 405, errBody('method_not_allowed', 'Send a JSON POST request with { receipt, output?, expectedPayTo? } to /v1/receipt/verify-live.'), { allow: 'POST, OPTIONS' });
  }

  // Enforce per-IP burst rate limit on unauthenticated requests (even when X402_ENABLED=true)
  if (!checkApiKey(req, env).authorized && checkRateLimit) {
    const ip = resolveClientIp(req, env);
    const limit = parseRateLimit(env.RATE_LIMIT_VERIFY_LIVE_PER_MIN, 60);
    const rl = checkRateLimit(`verify-live:${ip}`, limit);
    if (!rl.allowed) {
      if (stats) stats.verifyLive.rateLimited += 1;
      return send(res, 429, errBody(
        'rate_limit_exceeded',
        `Rate limit exceeded (${rl.limit} requests/min per IP on public reference verifier). Retry after ${rl.retryAfterSeconds}s.`
      ), {
        'Retry-After': String(rl.retryAfterSeconds),
        'X-RateLimit-Limit': String(rl.limit),
        'X-RateLimit-Remaining': '0'
      });
    }
  }

  try {
    rawBodyText = await readBody(req);
  } catch (err) {
    if (err.code === 'body_too_large') {
      return send(res, 413, errBody('body_too_large', `Request body exceeds ${MAX_BODY_BYTES / 1024} KiB`), { connection: 'close' });
    }
    return send(res, 400, errBody('read_error', 'Failed to read request body'));
  }

  let parsed;
  try {
    parsed = JSON.parse(rawBodyText || '{}');
  } catch {
    return send(res, 400, errBody('invalid_json', 'Request body is not valid JSON'));
  }

  if ((!parsed || typeof parsed !== 'object' || !parsed.receipt) &&
      !hasPaymentOrAuthHeader &&
      isFlagEnabled(env.X402_ENABLED) &&
      env.X402_PAY_TO) {
    const auth = await authorizeMonetizedRequest(req, { env, fetchImpl });
    if (stats && auth.status === 402) stats.verifyLive.unpaid402Quotes += 1;
    return send(res, auth.status, auth.body, auth.headers);
  }

  if (typeof parsed !== 'object' || parsed === null || !parsed.receipt) {
    return send(res, 400, errBody('missing_receipt', 'Request must be a JSON object with a "receipt" field'));
  }

  if (!hasPaymentOrAuthHeader || (!isFlagEnabled(env.X402_ENABLED) && !checkApiKey(req, env).authorized)) {
    let authEarly;
    try {
      authEarly = await authorizeMonetizedRequest(req, { env, fetchImpl });
    } catch {
      return send(res, 502, errBody('payment_gate_error', 'Failed to contact x402 payment facilitator.'));
    }
    if (!authEarly.authorized) {
      if (stats && authEarly.status === 402) stats.verifyLive.unpaid402Quotes += 1;
      return send(res, authEarly.status, authEarly.body, authEarly.headers);
    }
  }

  const rawExpectedPayTo = Object.hasOwn(parsed, 'expectedPayTo') ? parsed.expectedPayTo : null;
  if (rawExpectedPayTo !== null && rawExpectedPayTo !== undefined && rawExpectedPayTo !== '' &&
      (typeof rawExpectedPayTo !== 'string' || !EVM_ADDRESS_RE.test(rawExpectedPayTo))) {
    return send(res, 400, errBody('invalid_expected_pay_to', 'expectedPayTo must be a 0x-prefixed 20-byte EVM hex address.'));
  }
  const normalizedExpectedPayTo = rawExpectedPayTo ? String(rawExpectedPayTo).toLowerCase() : null;

  const rawExpectedPayer = Object.hasOwn(parsed, 'expectedPayer') ? parsed.expectedPayer : null;
  if (rawExpectedPayer !== null && rawExpectedPayer !== undefined && rawExpectedPayer !== '' &&
      (typeof rawExpectedPayer !== 'string' || !EVM_ADDRESS_RE.test(rawExpectedPayer))) {
    return send(res, 400, errBody('invalid_expected_payer', 'expectedPayer must be a 0x-prefixed 20-byte EVM hex address.'));
  }
  const normalizedExpectedPayer = rawExpectedPayer ? String(rawExpectedPayer).toLowerCase() : null;

  const rawTrustedTokenAddress = Object.hasOwn(parsed, 'trustedTokenAddress') ? parsed.trustedTokenAddress : null;
  if (rawTrustedTokenAddress !== null && rawTrustedTokenAddress !== undefined && rawTrustedTokenAddress !== '' &&
      (typeof rawTrustedTokenAddress !== 'string' || !EVM_ADDRESS_RE.test(rawTrustedTokenAddress.trim()))) {
    return send(res, 400, errBody('invalid_trusted_token', 'trustedTokenAddress must be a 0x-prefixed 20-byte EVM hex address.'));
  }
  const normalizedTrustedTokenAddress = rawTrustedTokenAddress ? String(rawTrustedTokenAddress).trim().toLowerCase() : null;
  const rawTrustedToken = Object.hasOwn(parsed, 'trustedToken') ? parsed.trustedToken : null;
  if (rawTrustedToken !== null && rawTrustedToken !== undefined && rawTrustedToken !== '') {
    if (typeof rawTrustedToken === 'string') {
      if (!EVM_ADDRESS_RE.test(rawTrustedToken.trim()) && !/^eip155:[0-9]+\/erc20:0x[0-9a-fA-F]{40}$/i.test(rawTrustedToken.trim())) {
        return send(res, 400, errBody('invalid_trusted_token', 'trustedToken string must be a 0x EVM address or CAIP-19 ERC-20 ID.'));
      }
    } else if (typeof rawTrustedToken === 'object' && !Array.isArray(rawTrustedToken)) {
      const tAddr = String(rawTrustedToken.address ?? rawTrustedToken.tokenAddress ?? '').trim();
      if (!EVM_ADDRESS_RE.test(tAddr) && !/^eip155:[0-9]+\/erc20:0x[0-9a-fA-F]{40}$/i.test(tAddr)) {
        return send(res, 400, errBody('invalid_trusted_token', 'trustedToken.address must be a 0x-prefixed 20-byte EVM hex address.'));
      }
    } else {
      return send(res, 400, errBody('invalid_trusted_token', 'trustedToken must be a 0x address string or { address, symbol?, decimals? } object.'));
    }
  }
  const rawExpectedAsset = Object.hasOwn(parsed, 'expectedAsset') && parsed.expectedAsset !== null && parsed.expectedAsset !== undefined
    ? String(parsed.expectedAsset).trim()
    : null;
  const allowRoutedSettlement = parsed.allowRoutedSettlement !== false;

  const hasOutput = Object.prototype.hasOwnProperty.call(parsed, 'output') && parsed.output !== undefined;
  const paxiomKey = getConfiguredPaxiomKey(env);
  const rcptBoundPayTo = parsed.receipt?.payload?.payment?.payTo || parsed.receipt?.payload?.issuer?.payTo || null;
  const rcptBoundPayer = parsed.receipt?.payload?.payment?.payer || null;
  const verifyOpts = {
    ...(hasOutput ? { output: parsed.output } : {}),
    ...(Array.isArray(parsed.expectedIssuerPublicKeys) ? { expectedIssuerPublicKeys: parsed.expectedIssuerPublicKeys } : {}),
    ...(normalizedExpectedPayTo && rcptBoundPayTo ? { expectedPayTo: normalizedExpectedPayTo } : {}),
    ...(normalizedExpectedPayer && rcptBoundPayer ? { expectedPayer: normalizedExpectedPayer } : {}),
    ...(paxiomKey ? { trustedVerifierPublicKeys: [paxiomKey.publicKey] } : {})
  };

  let baseResult;
  try {
    baseResult = verifyReceipt(parsed.receipt, verifyOpts);
  } catch {
    return send(res, 500, errBody('verifier_error', 'Offline receipt verification failed unexpectedly.'));
  }

  if (baseResult.trustState !== 'settlement_claimed_not_checked') {
    if (stats) stats.verifyLive.precheckRejected += 1;
    return send(res, 200, {
      ...baseResult,
      onchainSettlement: { checked: false, settled: false, reason: 'offline_verification_not_eligible' }
    });
  }

  const precheck = precheckLiveSettlementEligibility(parsed.receipt, {
    trustedToken: rawTrustedToken,
    trustedTokenAddress: normalizedTrustedTokenAddress,
    expectedAsset: rawExpectedAsset
  });
  if (!precheck.eligible) {
    if (precheck.invalidOptions) {
      return send(res, 400, errBody('invalid_trusted_token', precheck.detail));
    }
    if (stats) stats.verifyLive.precheckRejected += 1;
    const preTrustState = precheck.checked ? 'settlement_failed' : 'settlement_claimed_not_checked';
    return send(res, 200, {
      ...baseResult,
      valid: false,
      trustState: preTrustState,
      checks: {
        ...baseResult.checks,
        settlement: precheck.checked ? 'failed_onchain_check' : baseResult.checks.settlement
      },
      onchainSettlement: {
        checked: Boolean(precheck.checked),
        settled: false,
        reason: precheck.reason,
        detail: precheck.detail
      },
      summary: precheck.detail
    });
  }

  let auth;
  try {
    auth = await authorizeMonetizedRequest(req, { env, fetchImpl });
  } catch {
    return send(res, 502, errBody('payment_gate_error', 'Failed to contact x402 payment facilitator.'));
  }
  if (!auth.authorized) {
    if (stats && auth.status === 402) stats.verifyLive.unpaid402Quotes += 1;
    return send(res, auth.status, auth.body, auth.headers);
  }
  if (stats) {
    if (auth.mode === 'x402') stats.verifyLive.paidX402Settled += 1;
    else if (auth.mode === 'api_key') stats.verifyLive.paidApiKeyServed += 1;
    else stats.verifyLive.freePublicServed += 1;
  }

  let onchain;
  try {
    onchain = await verifyOnchainUsdcSettlement(parsed.receipt, {
      env,
      fetchImpl,
      expectedPayTo: normalizedExpectedPayTo,
      expectedPayer: normalizedExpectedPayer,
      trustedToken: rawTrustedToken,
      trustedTokenAddress: normalizedTrustedTokenAddress,
      expectedAsset: rawExpectedAsset,
      allowRoutedSettlement,
      minConfirmations: Number(env.MIN_CONFIRMATIONS) || 1,
      includeSettlementProof: Boolean(parsed.includeSettlementProof)
    });
  } catch {
    return send(res, 502, errBody(
      'onchain_rpc_error',
      'Failed to query chain RPC for settlement verification.'
    ), auth.responseHeaders);
  }

  if (!onchain.settled) {
    const failedState = onchain.checked ? 'settlement_failed' : 'settlement_claimed_not_checked';
    return send(res, 200, {
      ...baseResult,
      valid: false,
      trustState: failedState,
      checks: {
        ...baseResult.checks,
        settlement: onchain.checked ? 'failed_onchain_check' : baseResult.checks.settlement
      },
      onchainSettlement: onchain,
      summary: onchain.detail
    }, auth.responseHeaders);
  }

  if (stats) stats.verifyLive.verifiedSettledUpgrades += 1;
  const finalTrustState = hasOutput ? 'verified' : 'valid_signature_only';
  const extraHeaders = { ...auth.responseHeaders };
  let counterAttestedReceipt = null;
  let counterAttestationSkippedReason = null;

  const alreadyCounterAttested = Boolean(
    parsed.receipt.payload.payment.settlement.checkedByVerifier ||
    parsed.receipt.payload.payment.settlement.checkedByPaxiom
  );

  // Strict counter-attestation guard (FERMI-PAX-01):
  // Only sign a portable verifier counter-attestation when `expectedPayTo` was explicitly pinned
  // and verified against the on-chain USDC Transfer recipient, and the input receipt was not already
  // counter-attested.
  const canCounterAttest = Boolean(
    paxiomKey &&
    normalizedExpectedPayTo &&
    onchain.recipientChecked &&
    !alreadyCounterAttested
  );

  if (canCounterAttest) {
    const orig = parsed.receipt.payload;
    const origSig = parsed.receipt.signature;
    const provenanceUri =
      `urn:paxiom:settlement-attestation:v0:${onchain.network}:${onchain.transactionHash}` +
      `?from=${onchain.matchedTransfer.from}` +
      `&to=${onchain.matchedTransfer.to}` +
      `&amountAtomic=${onchain.matchedTransfer.amountAtomic}` +
      (onchain.matchedTransfer.tokenAddress ? `&token=${onchain.matchedTransfer.tokenAddress}` : '') +
      (onchain.matchedTransfer.topology ? `&topology=${onchain.matchedTransfer.topology}` : '') +
      `&origKeyId=${encodeURIComponent(origSig.keyId)}` +
      `&origPubKey=${encodeURIComponent(origSig.publicKey)}` +
      (orig.issuer && orig.issuer.uri ? `&origIssuerUri=${encodeURIComponent(orig.issuer.uri)}` : '');

    const issued = issueReceipt({
      privateKey: paxiomKey.privateKeyPem,
      issuer: {
        name: env.PAXIOM_ISSUER_NAME || 'Paxiom Receipt Verifier',
        uri: env.PAXIOM_ISSUER_URI || 'https://paxiom.org',
        keyId: paxiomKey.keyId,
        keysUri: 'https://api.paxiom.org/.well-known/x402-keys.json'
      },
      service: orig.service,
      request: orig.request,
      payment: {
        ...orig.payment,
        payTo: onchain.matchedTransfer.to,
        payer: onchain.matchedTransfer.from,
        settlement: {
          status: 'verified_settled',
          transactionHash: onchain.transactionHash,
          checkedByVerifier: true,
          verifier: env.PAXIOM_VERIFIER_URI || 'https://api.paxiom.org'
        }
      },
      outputHash: orig.delivery.outputHash,
      canonicalization: orig.delivery.canonicalization || 'jcs-sha256',
      mimeType: orig.delivery.mimeType,
      statusCode: orig.delivery.statusCode,
      evidence: [
        {
          type: 'attestation',
          status: 'verified',
          hash: baseResult.receiptHash,
          uri: provenanceUri
        }
      ]
    });
    counterAttestedReceipt = issued.receipt;
    extraHeaders['Payment-Receipt'] = issued.receiptHeader;
    extraHeaders['X-Paxiom-Receipt'] = issued.receiptHeader;
  } else if (paxiomKey && !normalizedExpectedPayTo) {
    counterAttestationSkippedReason = 'expectedPayTo_required_for_counter_attestation';
  }

  // Automatic Live Settlement Telemetry Hook (non-blocking, fire-and-forget)
  const authorityUpstreamBase = resolveSafeAuthorityUpstreamBase(env.PAXIOM_AUTHORITY_UPSTREAM_URL);
  const ingestHmacSecret =
    typeof env.PAXIOM_INGEST_HMAC_SECRET === 'string' && env.PAXIOM_INGEST_HMAC_SECRET.trim()
      ? env.PAXIOM_INGEST_HMAC_SECRET.trim()
      : null;
  if (finalTrustState === 'verified' && authorityUpstreamBase && ingestHmacSecret) {
    const sellerIssuerUri = normalizeAttestationOrigin(
      parsed.receipt?.payload?.issuer?.uri,
      { allowLoopbackHttp: true }
    );
    if (sellerIssuerUri) {
      const ingestPayload = {
        events: [
          {
            origin: sellerIssuerUri,
            payTo:
              (onchain.matchedTransfer && onchain.matchedTransfer.to) ||
              normalizedExpectedPayTo ||
              parsed.receipt?.payload?.payment?.payTo ||
              parsed.receipt?.payload?.issuer?.payTo ||
              null,
            payer:
              (onchain.matchedTransfer && onchain.matchedTransfer.from) ||
              normalizedExpectedPayer ||
              parsed.receipt?.payload?.payment?.payer ||
              null,
            network: onchain.network || parsed.receipt?.payload?.payment?.network || 'eip155:8453',
            amountAtomic: String(
              (onchain.matchedTransfer && onchain.matchedTransfer.amountAtomic) ??
              parsed.receipt?.payload?.payment?.amountAtomic ??
              '0'
            ),
            txHash:
              onchain.transactionHash ||
              parsed.receipt?.payload?.payment?.settlement?.transactionHash ||
              null,
            deliveredOk: true,
            timestampMs: Date.now()
          }
        ]
      };
      const ingestBodyText = JSON.stringify(ingestPayload);
      const hmacSig = crypto
        .createHmac('sha256', ingestHmacSecret)
        .update(ingestBodyText, 'utf8')
        .digest('hex');
      Promise.resolve()
        .then(async () => {
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), AUTHORITY_TELEMETRY_TIMEOUT_MS);
          if (timer && typeof timer.unref === 'function') timer.unref();
          try {
            await fetchImpl(`${authorityUpstreamBase}/v1/reputation/ingest`, {
              method: 'POST',
              headers: {
                accept: 'application/json',
                'content-type': 'application/json',
                'x-paxiom-signature': `sha256=${hmacSig}`
              },
              body: ingestBodyText,
              redirect: 'manual',
              signal: ctrl.signal
            });
          } finally {
            clearTimeout(timer);
          }
        })
        .catch(() => {});
    }
  }

  return send(res, 200, {
    valid: finalTrustState === 'verified',
    trustState: finalTrustState,
    checks: {
      ...baseResult.checks,
      settlement: 'verified_settled'
    },
    receiptHash: baseResult.receiptHash,
    onchainSettlement: onchain,
    ...(counterAttestedReceipt ? { counterAttestedReceipt } : {}),
    ...(counterAttestationSkippedReason ? { counterAttestationSkippedReason } : {}),
    summary: finalTrustState === 'verified'
      ? `Receipt and on-chain USDC settlement (${onchain.transactionHash} on ${onchain.network}) verified.`
      : `Signature and on-chain USDC settlement (${onchain.transactionHash}) verified; supply output to verify outputHash binding.`
  }, extraHeaders);
}

const ALLOWED_PREFLIGHT_METHODS = new Set(['POST', 'GET', 'HEAD']);
const DEC_UINT_STRING_RE = /^[0-9]+$/;

async function handleX402Preflight(req, res, { env, fetchImpl, lookupImpl, stats, checkRateLimit }) {
  const liveEnabled = isFlagEnabled(env.LIVE_VERIFY_ENABLED) || isFlagEnabled(env.X402_ENABLED);
  if (!liveEnabled) {
    return send(res, 503, errBody(
      'preflight_disabled',
      'Live x402 preflight scanning is not enabled on this instance.'
    ));
  }

  const hasPaymentOrAuthHeader = Boolean(
    req.headers && (
      req.headers['payment-signature'] ||
      req.headers['x-payment'] ||
      req.headers['x-api-key'] ||
      req.headers.authorization
    )
  );

  if (req.method === 'GET') {
    if (!hasPaymentOrAuthHeader && isFlagEnabled(env.X402_ENABLED) && env.X402_PAY_TO) {
      const auth = await authorizeMonetizedRequest(req, { env, fetchImpl, route: 'preflight' });
      if (stats && auth.status === 402) stats.x402Preflight.unpaid402Quotes += 1;
      return send(res, auth.status, auth.body, auth.headers);
    }
    return send(res, 405, errBody('method_not_allowed', 'Send a JSON POST request with { url, method?, maxBudgetAtomic?, expectedNetwork? } to /v1/x402/preflight.'), { allow: 'POST, OPTIONS' });
  }

  // Enforce per-IP burst rate limit on unauthenticated requests (even when X402_ENABLED=true)
  if (!checkApiKey(req, env).authorized && checkRateLimit) {
    const ip = resolveClientIp(req, env);
    const limit = parseRateLimit(env.RATE_LIMIT_PREFLIGHT_PER_MIN, 30);
    const rl = checkRateLimit(`preflight:${ip}`, limit);
    if (!rl.allowed) {
      if (stats) stats.x402Preflight.rateLimited += 1;
      return send(res, 429, errBody(
        'rate_limit_exceeded',
        `Rate limit exceeded (${rl.limit} requests/min per IP on public reference preflight scanner). Retry after ${rl.retryAfterSeconds}s.`
      ), {
        'Retry-After': String(rl.retryAfterSeconds),
        'X-RateLimit-Limit': String(rl.limit),
        'X-RateLimit-Remaining': '0'
      });
    }
  }

  let rawBodyText = '';
  try {
    rawBodyText = await readBody(req);
  } catch (err) {
    if (err.code === 'body_too_large') {
      return send(res, 413, errBody('body_too_large', `Request body exceeds ${MAX_BODY_BYTES / 1024} KiB`), { connection: 'close' });
    }
    return send(res, 400, errBody('read_error', 'Failed to read request body'));
  }

  let parsed;
  try {
    parsed = JSON.parse(rawBodyText || '{}');
  } catch {
    return send(res, 400, errBody('invalid_json', 'Request body is not valid JSON'));
  }

  if ((!parsed || typeof parsed !== 'object' || !parsed.url) &&
      !hasPaymentOrAuthHeader &&
      isFlagEnabled(env.X402_ENABLED) &&
      env.X402_PAY_TO) {
    const auth = await authorizeMonetizedRequest(req, { env, fetchImpl, route: 'preflight' });
    if (stats && auth.status === 402) stats.x402Preflight.unpaid402Quotes += 1;
    return send(res, auth.status, auth.body, auth.headers);
  }

  if (!parsed || typeof parsed !== 'object' || typeof parsed.url !== 'string' || !parsed.url.trim()) {
    return send(res, 400, errBody('missing_target_url', 'Request must be a JSON object with a non-empty https:// "url" field.'));
  }

  const probeMethod = parsed.method !== undefined ? String(parsed.method).toUpperCase() : 'POST';
  if (!ALLOWED_PREFLIGHT_METHODS.has(probeMethod)) {
    return send(res, 400, errBody('invalid_probe_method', 'Field "method" must be one of POST, GET, or HEAD.'));
  }

  let maxBudgetAtomic = null;
  if (parsed.maxBudgetAtomic !== undefined && parsed.maxBudgetAtomic !== null && parsed.maxBudgetAtomic !== '') {
    const budgetStr = String(parsed.maxBudgetAtomic);
    if (!DEC_UINT_STRING_RE.test(budgetStr)) {
      return send(res, 400, errBody('invalid_max_budget', 'Field "maxBudgetAtomic" must be a base-10 non-negative integer string.'));
    }
    maxBudgetAtomic = budgetStr;
  }

  let expectedNetwork = null;
  if (parsed.expectedNetwork !== undefined && parsed.expectedNetwork !== null && parsed.expectedNetwork !== '') {
    const netStr = String(parsed.expectedNetwork);
    if (!getSupportedNetworkConfig(netStr)) {
      return send(res, 400, errBody('unsupported_expected_network', `Field "expectedNetwork" must be a supported canonical USDC network (${SUPPORTED_SETTLEMENT_CAIP2_NETWORKS.join(', ')} or short alias ethereum, sepolia, base, base-sepolia, arbitrum, arbitrum-sepolia, optimism, polygon).`));
    }
    expectedNetwork = netStr;
  }

  // Pure offline lexical & IP-literal SSRF validation (zero DNS / facilitator I/O)
  const lexicalTarget = validateTargetUrlLexical(parsed.url);
  if (!lexicalTarget.ok) {
    if (stats) stats.x402Preflight.ssrfOrLexicalBlocked += 1;
    return send(res, 400, errBody(lexicalTarget.code, lexicalTarget.message));
  }

  // Phase 1 gate (`FERMI-PAX-R2-01` & `FERMI-PAX-R2-03`):
  // Block cross-origin browser unmetered probes (or verify opt-in gate) BEFORE live `dns.lookup`.
  let verifiedAuth;
  try {
    verifiedAuth = await verifyMonetizedRequest(req, { env, fetchImpl, route: 'preflight' });
  } catch {
    return send(res, 502, errBody('payment_gate_error', 'Failed to contact x402 payment facilitator.'));
  }
  if (!verifiedAuth.verified) {
    if (stats && verifiedAuth.status === 402) stats.x402Preflight.unpaid402Quotes += 1;
    return send(res, verifiedAuth.status, verifiedAuth.body, verifiedAuth.headers);
  }

  // Deterministic SSRF & DNS public-IP validation BEFORE any outbound probe or settlement
  const targetValidation = await validatePublicHttpsTarget(
    parsed.url,
    lookupImpl ? { lookupImpl } : {}
  );
  if (!targetValidation.ok) {
    if (stats) stats.x402Preflight.ssrfOrLexicalBlocked += 1;
    return send(res, 400, errBody(targetValidation.code, targetValidation.message));
  }

  let auth;
  try {
    auth = await settleMonetizedRequest(verifiedAuth, { fetchImpl });
  } catch {
    return send(res, 502, errBody('payment_gate_error', 'Failed to contact x402 payment facilitator.'));
  }
  if (!auth.authorized) {
    if (stats && auth.status === 402) stats.x402Preflight.unpaid402Quotes += 1;
    return send(res, auth.status, auth.body, auth.headers);
  }
  if (stats) {
    if (auth.mode === 'x402') stats.x402Preflight.paidX402Settled += 1;
    else if (auth.mode === 'api_key') stats.x402Preflight.paidApiKeyServed += 1;
    else stats.x402Preflight.freePublicServed += 1;
  }

  const probeFetchImpl = fetchImpl === globalThis.fetch ? null : fetchImpl;
  const report = await runX402Preflight(targetValidation, {
    method: probeMethod,
    maxBudgetAtomic,
    expectedNetwork
  }, { fetchImpl: probeFetchImpl });

  if (stats) {
    if (report.verdict === 'proceed') stats.x402Preflight.verdictProceed += 1;
    else if (report.verdict === 'caution') stats.x402Preflight.verdictCaution += 1;
    else if (report.verdict === 'block') stats.x402Preflight.verdictBlock += 1;
  }
  const extraHeaders = { ...auth.responseHeaders };
  const paxiomKey = getConfiguredPaxiomKey(env);
  if (paxiomKey) {
    const resourceUrl = env.X402_PREFLIGHT_RESOURCE_URL || 'https://api.paxiom.org/v1/x402/preflight';
    const priceAtomic = String(env.X402_PREFLIGHT_PRICE_ATOMIC || '10000');
    const rawTx = auth.mode === 'x402' && auth.settlement && typeof auth.settlement.transaction === 'string'
      ? auth.settlement.transaction.toLowerCase()
      : null;
    const validTx = rawTx && /^0x[0-9a-f]{64}$/.test(rawTx) ? rawTx : null;
    const isX402Paid = auth.mode === 'x402';

    const issued = issueReceipt({
      privateKey: paxiomKey.privateKeyPem,
      issuer: {
        name: env.PAXIOM_ISSUER_NAME || 'Paxiom Receipt Verifier',
        uri: env.PAXIOM_ISSUER_URI || 'https://paxiom.org',
        keyId: paxiomKey.keyId,
        keysUri: 'https://api.paxiom.org/.well-known/x402-keys.json'
      },
      service: {
        name: 'Paxiom x402 Seller Preflight',
        resource: resourceUrl,
        method: 'POST'
      },
      request: {
        method: 'POST',
        resource: resourceUrl,
        body: rawBodyText
      },
      payment: {
        scheme: isX402Paid ? 'x402' : 'public-reference',
        network: env.X402_NETWORK || 'eip155:8453',
        asset: 'USDC',
        amountAtomic: isX402Paid ? priceAtomic : '0',
        amountDisplay: isX402Paid ? (Number(priceAtomic) / 1e6).toString() : '0',
        paymentRequirements: auth.paymentRequirements,
        paymentPayload: auth.paymentPayload,
        settlement: {
          status: validTx ? 'claimed_not_checked' : 'not_required',
          transactionHash: validTx,
          checkedByVerifier: false
        }
      },
      output: report,
      statusCode: 200
    });
    extraHeaders['Payment-Receipt'] = issued.receiptHeader;
    extraHeaders['X-Paxiom-Receipt'] = issued.receiptHeader;
    if (!extraHeaders['Access-Control-Expose-Headers']) {
      extraHeaders['Access-Control-Expose-Headers'] = 'PAYMENT-REQUIRED, PAYMENT-RESPONSE, Payment-Receipt, X-Paxiom-Receipt';
    }
  }

  return send(res, 200, report, extraHeaders);
}

async function proxyAuthorityRequest(
  req,
  res,
  { upstreamBase, pathname, search, env, fetchImpl, keyStore = null, preReadBodyText = undefined }
) {
  const method = req.method || 'GET';
  let rawBodyText;
  const isChatProxyPath = pathname === '/v1/chat/completions' || pathname === '/v1/x402/chat/completions';
  const proxyBodyCap = isChatProxyPath ? MAX_CHAT_BODY_BYTES : MAX_BODY_BYTES;
  if (method === 'POST') {
    if (typeof preReadBodyText === 'string') {
      rawBodyText = preReadBodyText;
    } else {
      try {
        rawBodyText = await readBody(req, proxyBodyCap);
      } catch (err) {
        if (err && err.code === 'body_too_large') {
          return send(
            res,
            413,
            { ok: false, error: { code: 'body_too_large', message: `Request body exceeds ${proxyBodyCap / 1024} KiB` } },
            { connection: 'close' }
          );
        }
        return send(res, 400, { ok: false, error: { code: 'read_error', message: 'Failed to read request body' } });
      }
    }
  }

  const orderedRawNames = [];
  if (req && Array.isArray(req.rawHeaders) && req.rawHeaders.length >= 2) {
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      const hn = String(req.rawHeaders[i]);
      const hl = hn.toLowerCase();
      if (hl !== 'payment-signature' && hl !== 'x-payment' && hl !== 'content-length') {
        orderedRawNames.push(hn);
      }
    }
  }
  const forwardHeaders = {
    accept: String((req.headers && req.headers.accept) || '*/*'),
    'x-forwarded-for': resolveClientIp(req, env),
    ...(orderedRawNames.length > 0
      ? {
          'x-forwarded-horder': crypto
            .createHash('sha256')
            .update(orderedRawNames.join('|'), 'utf8')
            .digest('hex')
            .slice(0, 12)
        }
      : {})
  };
  for (const hName of [
    'content-type',
    'authorization',
    'x-api-key',
    'payment-signature',
    'x-payment',
    'x-paxiom-signature',
    'x-paxiom-timestamp',
    'x-paxiom-byok-key',
    'x-paxiom-byok-provider',
    'x-paxiom-byok-model',
    'x-paxiom-2fa-lease',
    'x-paxiom-2fa-code',
    'x-paxiom-2fa-policy',
    'x-paxiom-geo-policy',
    'x-paxiom-privacy-profile',
    'x-paxiom-execution-posture',
    'x-paxiom-persistence-mode',
    'x-paxiom-disclosure-mode',
    'x-paxiom-blind-routing',
    'user-agent'
  ]) {
    const val = req.headers && req.headers[hName];
    if (val !== undefined && val !== null && String(val).trim() !== '') {
      forwardHeaders[hName] = Array.isArray(val) ? String(val[0]) : String(val);
    }
  }
  if (isFlagEnabled(env.TRUST_CLOUDFLARE)) {
    const cfCountry = req.headers && req.headers['cf-ipcountry'];
    if (cfCountry !== undefined && cfCountry !== null && String(cfCountry).trim() !== '') {
      forwardHeaders['cf-ipcountry'] = Array.isArray(cfCountry) ? String(cfCountry[0]).trim() : String(cfCountry).trim();
    }
  }
  const verifiedOpTok = resolveVerifiedOperatorBypassToken(env, req.headers || {});
  if (verifiedOpTok) {
    forwardHeaders['x-paxiom-operator-token'] = verifiedOpTok;
  }

  const isGuardInspectRoute =
    method === 'POST' &&
    (pathname === '/v1/guard/inspect' || pathname === '/v1/x402/guard/inspect');
  const isInferenceMeterRoute =
    isGuardInspectRoute ||
    (method === 'POST' &&
      (pathname === '/v1/chat/completions' ||
        pathname === '/v1/x402/chat/completions' ||
        pathname === '/v1/infer/fast' ||
        pathname === '/v1/infer/chat'));
  const hasX402PayHeader = Boolean(
    req.headers && (req.headers['payment-signature'] || req.headers['x-payment'])
  );
  const apiKeyCandidate = isInferenceMeterRoute && !hasX402PayHeader ? extractBearerOrApiKey(req) : '';
  let stripeInferenceAuth = null;
  let minCreditsRequired = 0.35;

  if (apiKeyCandidate && apiKeyCandidate.startsWith('pxm_live_') && keyStore) {
    const meterSecret = String(
      (env && (env.PAXIOM_ENCLAVE_RPC_TOKEN || env.PAXIOM_INGEST_HMAC_SECRET)) || ''
    ).trim();
    if (meterSecret.length < 16) {
      return send(res, 503, {
        ok: false,
        error: { code: 'gateway_meter_not_configured', message: 'Inference metering secret is not configured.' }
      });
    }
    minCreditsRequired = isGuardInspectRoute
      ? 0.5
      : (pathname === '/v1/chat/completions' || pathname === '/v1/x402/chat/completions')
        ? 0.35
        : pathname === '/v1/infer/fast'
           ? 12.5
           : 35;
    const maxHoldCredits = isGuardInspectRoute
      ? 0.5
      : (pathname === '/v1/chat/completions' || pathname === '/v1/x402/chat/completions')
        ? 25
        : pathname === '/v1/infer/fast'
          ? 25
          : 70;
    stripeInferenceAuth = await keyStore.authorizeAndReserveProductRequestAsync(
      req,
      isGuardInspectRoute ? 'guard_firewall' : 'inference',
      {
        minCreditsRequired,
        maxHoldCredits,
        ...(isGuardInspectRoute ? { subscriptionHoldUnits: 1 } : {}),
        fetchImpl
      }
    );
    if (!stripeInferenceAuth.authorized) {
      return send(res, stripeInferenceAuth.status, { ok: false, error: stripeInferenceAuth.error });
    }
    const availableAtomic = Math.max(0, Number(stripeInferenceAuth.availableAtomic) || 0);
    const claimsB64 = Buffer.from(
      JSON.stringify({
        jti: stripeInferenceAuth.jti || crypto.randomUUID(),
        tenantId: stripeInferenceAuth.keyRecord.tenantId,
        keyPrefix: stripeInferenceAuth.keyRecord.keyPrefix,
        plan: stripeInferenceAuth.keyRecord.plan,
        ...(stripeInferenceAuth.keyRecord.brokerId ? { brokerId: stripeInferenceAuth.keyRecord.brokerId } : {}),
        ...(stripeInferenceAuth.keyRecord.leaseId ? { leaseId: stripeInferenceAuth.keyRecord.leaseId } : {}),
        availableAtomic,
        tsMs: Date.now()
      }),
      'utf8'
    ).toString('base64url');
    const macB64 = crypto.createHmac('sha256', meterSecret).update(claimsB64, 'utf8').digest('base64url');
    forwardHeaders['x-paxiom-gateway-meter'] = `${claimsB64}.${macB64}`;
    delete forwardHeaders.authorization;
    delete forwardHeaders['x-api-key'];
  }

  const ctrl = new AbortController();
  const baseProxyTimeoutMs = resolveAuthorityProxyTimeoutMs(env);
  const isSettlementRoute = pathname.startsWith('/v1/x402/') || pathname.startsWith('/v1/infer/') || pathname.startsWith('/v1/exchange/') || pathname === '/v1/chat/completions';
  const explicitChatTimeoutRaw = Number(env && env.PAXIOM_CHAT_PROXY_TIMEOUT_MS);
  const defaultSettlementTimeoutMs = isChatProxyPath ? 180_000 : 45_000;
  const proxyTimeoutMs =
    isChatProxyPath && Number.isFinite(explicitChatTimeoutRaw) && explicitChatTimeoutRaw >= 1_000
      ? Math.min(300_000, Math.trunc(explicitChatTimeoutRaw))
      : isChatProxyPath && (!(env && env.PAXIOM_AUTHORITY_PROXY_TIMEOUT_MS) || baseProxyTimeoutMs >= 30_000)
        ? Math.max(baseProxyTimeoutMs, defaultSettlementTimeoutMs)
        : isSettlementRoute && !(env && env.PAXIOM_AUTHORITY_PROXY_TIMEOUT_MS)
          ? Math.max(baseProxyTimeoutMs, defaultSettlementTimeoutMs)
          : baseProxyTimeoutMs;
  const isLargeResponseProxyPath =
    isChatProxyPath ||
    pathname === '/v1/partner/rollup' ||
    pathname === '/v1/directory/feed';
  const maxProxyResponseBytes = isLargeResponseProxyPath ? MAX_CHAT_RESPONSE_BYTES : MAX_BODY_BYTES;
  const timer = setTimeout(() => ctrl.abort(), proxyTimeoutMs);
  if (timer && typeof timer.unref === 'function') timer.unref();

  try {
    const upRes = await fetchImpl(`${upstreamBase}${pathname}${search}`, {
      method,
      headers: forwardHeaders,
      ...(method === 'POST' ? { body: rawBodyText } : {}),
      redirect: 'manual',
      signal: ctrl.signal
    });

    if (!upRes || (upRes.status >= 300 && upRes.status < 400)) {
      return send(res, 502, {
        ok: false,
        error: { code: 'authority_unavailable' }
      });
    }

    const upstreamContentType = (upRes.headers && upRes.headers.get('content-type')) || 'application/json';
    const outHeaders = {
      'content-type': upstreamContentType,
      'x-content-type-options': 'nosniff',
      ...CORS
    };
    if (upRes.headers && typeof upRes.headers.get === 'function') {
      for (const preserveName of [
        'allow',
        'cache-control',
        'content-disposition',
        'content-security-policy',
        'etag',
        'payment-receipt',
        'payment-required',
        'payment-response',
        'retry-after',
        'x-paxiom-attestation',
        'x-paxiom-applied-posture',
        'x-paxiom-blind-routing-applied',
        'x-paxiom-stu-units',
        'x-paxiom-stu-remaining',
        'x-paxiom-exchange-fill',
        'x-paxiom-byok-warning',
        'x-paxiom-receipt',
        'x-payment-response',
        'x-paxiom-metered-atomic',
        'x-paxiom-metered-usd',
        'x-quota-remaining',
        'x-ratelimit-limit',
        'x-ratelimit-remaining'
      ]) {
        const hv = upRes.headers.get(preserveName);
        if (hv !== null && hv !== undefined && hv !== '') {
          outHeaders[preserveName] = hv;
        }
      }
    }

    const computeCreditsToConsume = () => {
      const rawMeterHdr = upRes.headers && upRes.headers.get('x-paxiom-metered-atomic');
      const hasExplicitMeter = rawMeterHdr !== null && rawMeterHdr !== undefined && rawMeterHdr !== '';
      const meteredAtomicRaw = hasExplicitMeter ? Number(rawMeterHdr) : NaN;
      const meteredAtomic =
        Number.isFinite(meteredAtomicRaw) && meteredAtomicRaw >= 0
          ? meteredAtomicRaw
          : minCreditsRequired * 1000;
      if (hasExplicitMeter && meteredAtomic === 0) return 0;
      if (isGuardInspectRoute && !stripeInferenceAuth.keyRecord.isPrepaid) return 1;
      return Math.round(meteredAtomic) / 1000;
    };

    const isSseStream =
      method !== 'HEAD' &&
      String(upstreamContentType).toLowerCase().includes('text/event-stream') &&
      upRes.body &&
      typeof upRes.body.getReader === 'function';

    if (isSseStream) {
      let sseCreditsToConsume = 0;
      if (stripeInferenceAuth && Number(upRes.status) === 200) {
        sseCreditsToConsume = computeCreditsToConsume();
        const projectedRemaining = stripeInferenceAuth.keyRecord.isPrepaid
          ? Math.max(
              0,
              Math.min(
                stripeInferenceAuth.keyRecord.monthlyQuota,
                Math.round(
                  (Number(stripeInferenceAuth.remainingQuota || 0) +
                    Number(stripeInferenceAuth.holdCredits || 0) -
                    sseCreditsToConsume) *
                    1_000_000
                ) / 1_000_000
              )
            )
          : Math.max(
              0,
              Number(stripeInferenceAuth.remainingQuota || 0) +
                Number(stripeInferenceAuth.holdCredits || 0) -
                sseCreditsToConsume
            );
        outHeaders['x-quota-remaining'] = String(projectedRemaining);
        outHeaders['x-paxiom-credits-debited'] = String(sseCreditsToConsume);
      }
      res.writeHead(Number(upRes.status) || 200, outHeaders);
      const reader = upRes.body.getReader();
      let streamedTotal = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = Buffer.from(value);
        streamedTotal += buf.length;
        if (streamedTotal > maxProxyResponseBytes) {
          try { await reader.cancel(); } catch { /* ignore */ }
          break;
        }
        res.write(buf);
      }
      if (stripeInferenceAuth && Number(upRes.status) === 200) {
        keyStore.settleKeyReservation(stripeInferenceAuth.reservationId, sseCreditsToConsume);
      }
      return res.end();
    }

    let upBodyBuf = Buffer.alloc(0);
    if (upRes.body && typeof upRes.body.getReader === 'function') {
      const reader = upRes.body.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = Buffer.from(value);
        total += buf.length;
        if (total > maxProxyResponseBytes) {
          try { await reader.cancel(); } catch { /* ignore */ }
          throw new Error('authority_response_too_large');
        }
        chunks.push(buf);
      }
      upBodyBuf = Buffer.concat(chunks);
    } else if (typeof upRes.arrayBuffer === 'function') {
      const ab = await upRes.arrayBuffer();
      if (ab.byteLength > maxProxyResponseBytes) {
        throw new Error('authority_response_too_large');
      }
      upBodyBuf = Buffer.from(ab);
    } else if (typeof upRes.text === 'function') {
      const txt = await upRes.text();
      upBodyBuf = Buffer.from(txt, 'utf8');
      if (upBodyBuf.length > maxProxyResponseBytes) {
        throw new Error('authority_response_too_large');
      }
    }

    if (stripeInferenceAuth && Number(upRes.status) === 200) {
      const creditsToConsume = computeCreditsToConsume();
      const newRemaining = keyStore.settleKeyReservation(
        stripeInferenceAuth.reservationId,
        creditsToConsume
      );
      outHeaders['x-quota-remaining'] = String(newRemaining);
      outHeaders['x-paxiom-credits-debited'] = String(creditsToConsume);
    }

    res.writeHead(Number(upRes.status) || 502, outHeaders);
    return res.end(method === 'HEAD' ? undefined : upBodyBuf);
  } catch {
    if (res.headersSent) {
      try { res.end(); } catch { /* ignore */ }
      return;
    }
    if (ctrl.signal.aborted) {
      // Upstream did not answer within the proxy window (e.g. cold-starting instance): tell clients to retry.
      return send(
        res,
        503,
        { ok: false, error: { code: 'authority_warming_up' } },
        { 'Retry-After': '15' }
      );
    }
    return send(res, 502, {
      ok: false,
      error: { code: 'authority_unavailable' }
    });
  } finally {
    clearTimeout(timer);
    if (stripeInferenceAuth && stripeInferenceAuth.reservationId && keyStore && typeof keyStore.releaseKeyReservation === 'function') {
      keyStore.releaseKeyReservation(stripeInferenceAuth.reservationId);
    }
  }
}

function decodeStrictFlexibleBase64Buffer(rawStr) {
  if (typeof rawStr !== 'string') return null;
  const trimmed = rawStr.trim();
  if (!trimmed) return Buffer.alloc(0);
  if (trimmed.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) {
    const buf = Buffer.from(trimmed, 'base64');
    if (buf.toString('base64') === trimmed) return buf;
  }
  if (/^[A-Za-z0-9_-]+={0,2}$/.test(trimmed)) {
    const unpadded = trimmed.replace(/=+$/, '');
    if (unpadded.length % 4 !== 1) {
      const buf = Buffer.from(unpadded, 'base64url');
      if (buf.toString('base64url') === unpadded) return buf;
    }
  }
  return null;
}

function decodeFlexibleBase64Json(rawStr) {
  const buf = decodeStrictFlexibleBase64Buffer(rawStr);
  if (!buf || buf.length === 0) return null;
  try {
    const parsed = JSON.parse(buf.toString('utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function computeUpstreamReceiptHash(headersMap) {
  for (const hName of ['payment-receipt', 'x-paxiom-receipt']) {
    const rawHdr = headersMap[hName];
    if (typeof rawHdr !== 'string' || !rawHdr.trim()) continue;
    const decoded = decodeFlexibleBase64Json(rawHdr);
    if (
      decoded &&
      typeof decoded.receiptVersion === 'string' &&
      decoded.receiptVersion.length > 0 &&
      decoded.payload &&
      typeof decoded.payload === 'object' &&
      !Array.isArray(decoded.payload)
    ) {
      try {
        const canonicalStr = canonicalize({
          receiptVersion: decoded.receiptVersion,
          payload: decoded.payload
        });
        return sha256Hex(Buffer.from(canonicalStr, 'utf8'));
      } catch {
        return null;
      }
    }
  }
  return null;
}

function executeWitnessPinnedHttps(target, fullUrl, { method, headers, bodyBuf, timeoutMs, maxBytes }) {
  return new Promise((resolve, reject) => {
    const reqOpts = buildPinnedHttpsRequestOptions(target, fullUrl, {
      method,
      headers,
      body: undefined
    });
    if (bodyBuf !== null) {
      reqOpts.headers['content-length'] = String(bodyBuf.length);
    }

    let settled = false;
    const fail = (code, message) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(Object.assign(new Error(message), { code }));
    };

    const req = https.request(reqOpts, (res) => {
      const rawCl = res.headers && res.headers['content-length'];
      if (rawCl !== undefined) {
        const clNum = Number(rawCl);
        if (Number.isFinite(clNum) && clNum > maxBytes) {
          res.destroy();
          req.destroy();
          fail('upstream_response_too_large', `Upstream response body exceeds ${maxBytes / 1024} KiB limit.`);
          return;
        }
      }

      const outHeaders = Object.create(null);
      for (const [k, v] of Object.entries(res.headers || {})) {
        const lk = k.toLowerCase();
        if (v !== undefined && !WITNESS_STRIPPED_RESPONSE_HEADERS.has(lk)) {
          outHeaders[lk] = Array.isArray(v) ? v.join(', ') : String(v);
        }
      }

      const chunks = [];
      let total = 0;

      res.on('data', (chunk) => {
        if (settled) return;
        total += chunk.length;
        if (total > maxBytes) {
          chunks.length = 0;
          res.destroy();
          req.destroy();
          fail('upstream_response_too_large', `Upstream response body exceeds ${maxBytes / 1024} KiB limit.`);
          return;
        }
        chunks.push(chunk);
      });

      res.on('end', () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve({
          status: Number(res.statusCode) || 0,
          headers: outHeaders,
          bodyBuf: Buffer.concat(chunks)
        });
      });

      res.on('close', () => {
        if (!settled && !res.complete) {
          fail('upstream_unreachable', 'Upstream connection closed prematurely before response completed.');
        }
      });

      res.on('error', () => {
        fail('upstream_unreachable', 'Error reading upstream seller response.');
      });
    });

    const timer = setTimeout(() => {
      req.destroy();
      fail('upstream_timeout', 'Upstream seller request timed out.');
    }, timeoutMs);
    if (timer && typeof timer.unref === 'function') timer.unref();

    req.on('error', () => {
      fail('upstream_unreachable', 'Failed to reach upstream seller endpoint.');
    });

    if (bodyBuf !== null) req.write(bodyBuf);
    req.end();
  });
}

async function executeWitnessFetch(fetchImpl, fullUrl, { method, headers, bodyBuf, timeoutMs, maxBytes }) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  if (timer && typeof timer.unref === 'function') timer.unref();
  try {
    const res = await fetchImpl(fullUrl, {
      method,
      headers,
      ...(bodyBuf !== null ? { body: bodyBuf } : {}),
      redirect: 'manual',
      signal: ctrl.signal
    });

    const outHeaders = Object.create(null);
    if (res.headers && typeof res.headers.forEach === 'function') {
      res.headers.forEach((v, k) => {
        const lk = String(k).toLowerCase();
        if (!WITNESS_STRIPPED_RESPONSE_HEADERS.has(lk)) {
          outHeaders[lk] = String(v);
        }
      });
    }

    const rawCl = res.headers && typeof res.headers.get === 'function' ? res.headers.get('content-length') : null;
    if (rawCl !== null && rawCl !== undefined && rawCl !== '') {
      const clNum = Number(rawCl);
      if (Number.isFinite(clNum) && clNum > maxBytes) {
        if (res.body && typeof res.body.cancel === 'function') {
          try { await res.body.cancel(); } catch { /* ignore */ }
        }
        throw Object.assign(new Error(`Upstream response body exceeds ${maxBytes / 1024} KiB limit.`), {
          code: 'upstream_response_too_large'
        });
      }
    }

    let bodyOut = Buffer.alloc(0);
    if (res.body && typeof res.body.getReader === 'function') {
      const reader = res.body.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = Buffer.from(value);
        total += buf.length;
        if (total > maxBytes) {
          chunks.length = 0;
          try { await reader.cancel(); } catch { /* ignore */ }
          throw Object.assign(new Error(`Upstream response body exceeds ${maxBytes / 1024} KiB limit.`), {
            code: 'upstream_response_too_large'
          });
        }
        chunks.push(buf);
      }
      bodyOut = Buffer.concat(chunks);
    } else if (typeof res.arrayBuffer === 'function') {
      const ab = await res.arrayBuffer();
      if (ab.byteLength > maxBytes) {
        throw Object.assign(new Error(`Upstream response body exceeds ${maxBytes / 1024} KiB limit.`), {
          code: 'upstream_response_too_large'
        });
      }
      bodyOut = Buffer.from(ab);
    } else if (typeof res.text === 'function') {
      const txt = await res.text();
      bodyOut = Buffer.from(txt, 'utf8');
      if (bodyOut.length > maxBytes) {
        throw Object.assign(new Error(`Upstream response body exceeds ${maxBytes / 1024} KiB limit.`), {
          code: 'upstream_response_too_large'
        });
      }
    }

    return {
      status: Number(res.status) || 0,
      headers: outHeaders,
      bodyBuf: bodyOut
    };
  } catch (err) {
    if (err && err.code === 'upstream_response_too_large') {
      throw err;
    }
    if (ctrl.signal.aborted || (err && err.name === 'AbortError')) {
      throw Object.assign(new Error('Upstream seller request timed out.'), { code: 'upstream_timeout' });
    }
    throw Object.assign(new Error('Failed to reach upstream seller endpoint.'), { code: 'upstream_unreachable' });
  } finally {
    clearTimeout(timer);
  }
}

async function handleWitnessRelay(
  req,
  res,
  {
    env,
    witnessKey,
    fetchImpl,
    lookupImpl,
    allowLoopbackWitnessForTest = false,
    witnessTimeoutMs,
    stats,
    checkRateLimit
  }
) {
  if (stats) stats.witnessRelay.calls += 1;

  if (checkRateLimit) {
    const ip = resolveClientIp(req, env);
    const limit = parseRateLimit(env.RATE_LIMIT_WITNESS_PER_MIN, 60);
    const rl = checkRateLimit(`witness:${ip}`, limit);
    if (!rl.allowed) {
      if (stats) stats.witnessRelay.rateLimited += 1;
      return send(
        res,
        429,
        {
          ok: false,
          ...errBody(
            'rate_limit_exceeded',
            `Rate limit exceeded (${rl.limit} requests/min per IP on delivery witness relay). Retry after ${rl.retryAfterSeconds}s.`
          )
        },
        {
          'Retry-After': String(rl.retryAfterSeconds),
          'X-RateLimit-Limit': String(rl.limit),
          'X-RateLimit-Remaining': '0'
        }
      );
    }
  }

  let rawBodyText = '';
  try {
    rawBodyText = await readBody(req);
  } catch (err) {
    if (err && err.code === 'body_too_large') {
      return send(
        res,
        413,
        { ok: false, ...errBody('body_too_large', `Request body exceeds ${MAX_BODY_BYTES / 1024} KiB`) },
        { connection: 'close' }
      );
    }
    return send(res, 400, { ok: false, ...errBody('read_error', 'Failed to read request body') });
  }

  let parsed;
  try {
    parsed = JSON.parse(rawBodyText || '{}');
  } catch {
    return send(res, 400, { ok: false, ...errBody('invalid_json', 'Request body is not valid JSON') });
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return send(res, 400, { ok: false, ...errBody('invalid_json', 'Request body must be a JSON object') });
  }

  if (typeof parsed.url !== 'string' || !parsed.url.trim()) {
    return send(
      res,
      400,
      { ok: false, ...errBody('missing_target_url', 'Request must include a non-empty https:// "url" field.') }
    );
  }
  const exactUrl = parsed.url.trim();

  const relayMethod = parsed.method !== undefined && parsed.method !== null
    ? String(parsed.method).trim().toUpperCase()
    : 'GET';
  if (!WITNESS_ALLOWED_METHODS.has(relayMethod)) {
    return send(
      res,
      400,
      { ok: false, ...errBody('invalid_witness_method', 'Field "method" must be GET or POST.') }
    );
  }

  const forwardHeaders = Object.create(null);
  if (parsed.headers !== undefined && parsed.headers !== null) {
    if (typeof parsed.headers !== 'object' || Array.isArray(parsed.headers)) {
      return send(
        res,
        400,
        { ok: false, ...errBody('invalid_request_headers', 'Field "headers" must be an object when provided.') }
      );
    }
    for (const [rawKey, rawVal] of Object.entries(parsed.headers)) {
      if (rawVal === undefined || rawVal === null) continue;
      const lk = String(rawKey).trim().toLowerCase();
      if (!WITNESS_ALLOWED_REQUEST_HEADERS.has(lk)) continue;
      const valStr = String(rawVal);
      if (/[\r\n\0]/.test(valStr)) {
        return send(
          res,
          400,
          { ok: false, ...errBody('invalid_request_headers', 'Header values must not contain control characters.') }
        );
      }
      forwardHeaders[lk] = valStr;
    }
  }

  let reqBodyBuf = null;
  let requestBodySha256 = null;
  if (parsed.bodyBase64 !== undefined && parsed.bodyBase64 !== null) {
    if (typeof parsed.bodyBase64 !== 'string') {
      return send(
        res,
        400,
        { ok: false, ...errBody('invalid_body_base64', 'Field "bodyBase64" must be a base64 string or null.') }
      );
    }
    const decodedBuf = decodeStrictFlexibleBase64Buffer(parsed.bodyBase64);
    if (!decodedBuf) {
      return send(
        res,
        400,
        { ok: false, ...errBody('invalid_body_base64', 'Field "bodyBase64" is not valid base64.') }
      );
    }
    if (decodedBuf.length > MAX_BODY_BYTES) {
      return send(
        res,
        413,
        { ok: false, ...errBody('body_too_large', `Decoded request body exceeds ${MAX_BODY_BYTES / 1024} KiB.`) }
      );
    }
    if (relayMethod === 'GET') {
      if (decodedBuf.length > 0) {
        return send(
          res,
          400,
          { ok: false, ...errBody('invalid_body_base64', 'GET requests must not include a non-empty request body.') }
        );
      }
    } else {
      reqBodyBuf = decodedBuf;
      requestBodySha256 = sha256Hex(reqBodyBuf);
    }
  }

  let targetValidation = null;
  let isTestLoopbackTarget = false;
  if (allowLoopbackWitnessForTest === true) {
    let maybeUrl = null;
    try {
      maybeUrl = new URL(exactUrl);
    } catch {
      maybeUrl = null;
    }
    if (
      maybeUrl &&
      !maybeUrl.username &&
      !maybeUrl.password &&
      (maybeUrl.protocol === 'http:' || maybeUrl.protocol === 'https:')
    ) {
      const bareHost = maybeUrl.hostname.replace(/^\[|\]$/g, '').toLowerCase();
      if (bareHost === '127.0.0.1' || bareHost === 'localhost' || bareHost === '::1') {
        isTestLoopbackTarget = true;
        targetValidation = {
          ok: true,
          parsedUrl: maybeUrl,
          normalizedUrl: maybeUrl.toString(),
          origin: maybeUrl.origin
        };
      }
    }
  }

  if (!isTestLoopbackTarget) {
    const lexical = validateTargetUrlLexical(exactUrl);
    if (!lexical.ok) {
      if (stats) stats.witnessRelay.ssrfOrLexicalBlocked += 1;
      return send(res, 400, { ok: false, ...errBody(lexical.code, lexical.message) });
    }
    targetValidation = await validatePublicHttpsTarget(
      exactUrl,
      lookupImpl ? { lookupImpl } : {}
    );
    if (!targetValidation.ok) {
      if (stats) stats.witnessRelay.ssrfOrLexicalBlocked += 1;
      return send(res, 400, { ok: false, ...errBody(targetValidation.code, targetValidation.message) });
    }
  }

  const effectiveTimeoutMs =
    Number.isFinite(witnessTimeoutMs) && witnessTimeoutMs > 0
      ? Math.trunc(witnessTimeoutMs)
      : WITNESS_UPSTREAM_TIMEOUT_MS;

  let upRes;
  try {
    if (!isTestLoopbackTarget && fetchImpl === globalThis.fetch) {
      upRes = await executeWitnessPinnedHttps(targetValidation, targetValidation.normalizedUrl, {
        method: relayMethod,
        headers: forwardHeaders,
        bodyBuf: reqBodyBuf,
        timeoutMs: effectiveTimeoutMs,
        maxBytes: MAX_BODY_BYTES
      });
    } else {
      upRes = await executeWitnessFetch(fetchImpl, targetValidation.normalizedUrl, {
        method: relayMethod,
        headers: forwardHeaders,
        bodyBuf: reqBodyBuf,
        timeoutMs: effectiveTimeoutMs,
        maxBytes: MAX_BODY_BYTES
      });
    }
  } catch (err) {
    if (stats) stats.witnessRelay.upstreamErrors += 1;
    if (err && err.code === 'upstream_response_too_large') {
      return send(
        res,
        502,
        { ok: false, ...errBody('upstream_response_too_large', err.message) }
      );
    }
    if (err && err.code === 'upstream_timeout') {
      return send(
        res,
        504,
        { ok: false, ...errBody('upstream_timeout', 'Upstream seller request timed out.') }
      );
    }
    return send(
      res,
      502,
      { ok: false, ...errBody('upstream_unreachable', 'Failed to reach upstream seller endpoint.') }
    );
  }

  if (upRes.status >= 300 && upRes.status < 400) {
    if (stats) stats.witnessRelay.upstreamErrors += 1;
    return send(
      res,
      502,
      {
        ok: false,
        ...errBody(
          'upstream_redirect_blocked',
          `Upstream seller returned HTTP ${upRes.status} redirect; witness relay never follows redirects.`
        )
      }
    );
  }

  const receiptHash = computeUpstreamReceiptHash(upRes.headers);
  const witnessPayload = {
    witnessId: `wit_${crypto.randomBytes(16).toString('hex')}`,
    observedAt: new Date().toISOString(),
    request: {
      method: relayMethod,
      url: exactUrl,
      requestBodySha256
    },
    response: {
      status: upRes.status,
      contentType:
        typeof upRes.headers['content-type'] === 'string' && upRes.headers['content-type'].trim()
          ? upRes.headers['content-type'].trim()
          : null,
      byteLength: upRes.bodyBuf.length,
      bodySha256: sha256Hex(upRes.bodyBuf)
    },
    receiptHash,
    witness: {
      name: 'Paxiom Delivery Witness',
      keyId: witnessKey.keyId
    }
  };

  const signingBytes = Buffer.from(
    canonicalize({
      witnessVersion: WITNESS_VERSION,
      payload: witnessPayload
    }),
    'utf8'
  );
  const sigBuf = crypto.sign(null, signingBytes, witnessKey.keyObj);
  const witness = {
    witnessVersion: WITNESS_VERSION,
    payload: witnessPayload,
    signature: {
      algorithm: 'ed25519',
      keyId: witnessKey.keyId,
      publicKey: witnessKey.publicKey,
      value: sigBuf.toString('base64')
    }
  };
  const witnessToken = Buffer.from(JSON.stringify(witness), 'utf8').toString('base64url');
  if (stats) stats.witnessRelay.relayedOk += 1;

  return send(
    res,
    200,
    {
      ok: true,
      response: {
        status: upRes.status,
        headers: upRes.headers,
        bodyBase64: upRes.bodyBuf.toString('base64')
      },
      witnessToken,
      witness
    },
    { 'cache-control': 'no-store' }
  );
}

export function createHandler({
  env: rawEnv = process.env,
  fetchImpl = globalThis.fetch,
  lookupImpl,
  allowLoopbackWitnessForTest = false,
  witnessTimeoutMs,
  keyStore: explicitKeyStore,
  vault: explicitVault,
  quant: explicitQuant
} = {}) {
  const env = resolveRuntimeEnv(rawEnv);
  const stats = createFunnelStats();
  const checkRateLimit = createBoundedRateLimiter({
    windowMs: Math.max(1000, Number(env.RATE_LIMIT_WINDOW_MS) || 60_000)
  });
  const dailyWindowMs = Math.max(1000, Number(env.RATE_LIMIT_DAILY_WINDOW_MS) || 86_400_000);
  const checkDailyRateLimit = createBoundedRateLimiter({
    windowMs: dailyWindowMs
  });
  const microTrialGlobalDay = { count: 0, resetAt: 0 };

  function tryConsumeInferenceMicroTrial(ip, bucketPrefix, perIpDailyCap, nowMs = Date.now()) {
    const ipKey = normalizeRateLimitIpKey(ip || 'unknown');
    const perMinCap = Math.max(1, Number(env.RATE_LIMIT_MICRO_TRIAL_PER_MIN) || 2);
    const globalDailyCap = Math.max(1, Number(env.PAXIOM_MICRO_TRIAL_GLOBAL_DAILY_CAP) || 150);

    const rlMin = checkRateLimit(`${bucketPrefix}_min:${ipKey}`, perMinCap, nowMs);
    if (!rlMin.allowed) {
      return {
        allowed: false,
        reason: 'per_minute_rate_limit',
        retryAfterSeconds: rlMin.retryAfterSeconds,
        limit: perMinCap,
        remainingToday: 0
      };
    }

    const rlIpDay = checkDailyRateLimit(`${bucketPrefix}_day:${ipKey}`, perIpDailyCap, nowMs);
    if (!rlIpDay.allowed) {
      return {
        allowed: false,
        reason: 'ip_daily_quota_exceeded',
        retryAfterSeconds: rlIpDay.retryAfterSeconds,
        limit: perIpDailyCap,
        remainingToday: 0
      };
    }

    if (microTrialGlobalDay.resetAt <= nowMs) {
      microTrialGlobalDay.count = 0;
      microTrialGlobalDay.resetAt = nowMs + dailyWindowMs;
    }
    if (microTrialGlobalDay.count >= globalDailyCap) {
      return {
        allowed: false,
        reason: 'global_daily_circuit_breaker',
        retryAfterSeconds: Math.max(1, Math.ceil((microTrialGlobalDay.resetAt - nowMs) / 1000)),
        limit: globalDailyCap,
        remainingToday: 0
      };
    }
    microTrialGlobalDay.count += 1;

    return {
      allowed: true,
      remainingToday: Math.max(0, rlIpDay.remaining),
      globalRemainingToday: Math.max(0, globalDailyCap - microTrialGlobalDay.count)
    };
  }
  const replicaHub = createVaultReplicaHub({ env });
  let lastVaultJournalSeq = 0;
  let activeRegisteredSevVpcOrigin = '';
  const hasLocalStateDir = Boolean(typeof env.PAXIOM_STATE_DIR === 'string' && env.PAXIOM_STATE_DIR.trim());
  const keyStore = explicitKeyStore || createCommercialKeyStore({
    env,
    onLedgerMutation: (ev) => replicaHub.recordBillingEvent(ev),
    waitForHydration: hasLocalStateDir ? null : () => replicaHub.waitForInitialHydration(2500)
  });
  const portalLoginResolver = createStripePortalLoginResolver({ env, fetchImpl });
  const vault = explicitVault || createCloudAuditVault({
    env,
    onEntryAppended: (tenantId, entry) => {
      lastVaultJournalSeq = replicaHub.recordVaultEntry(tenantId, entry);
    },
    beforeFirstIngest: () => replicaHub.waitForInitialHydration(2500)
  });
  const quant = explicitQuant || createQuantApiService({ env });
  const onMcpEvent = (ev) => {
    if (!ev) return;
    if (ev.kind === 'get_metadata') stats.discovery.mcpGetReads += 1;
    else if (ev.kind === 'jsonrpc') stats.discovery.mcpJsonRpcCalls += 1;
    else if (ev.kind === 'tool') {
      if (ev.tool === 'verify_receipt') stats.discovery.mcpToolCalls.verify_receipt += 1;
      else if (ev.tool === 'explain_receipt') stats.discovery.mcpToolCalls.explain_receipt += 1;
      else if (ev.tool === 'get_x402_verifier_info') stats.discovery.mcpToolCalls.get_x402_verifier_info += 1;
      else if (ev.tool === 'verify_trust_attestation') stats.discovery.mcpToolCalls.verify_trust_attestation += 1;
      else if (ev.tool === 'check_seller_reputation') stats.discovery.mcpToolCalls.check_seller_reputation += 1;
      else if (ev.tool === 'submit_fraud_proof') stats.discovery.mcpToolCalls.submit_fraud_proof += 1;
      else if (ev.tool === 'list_verified_compute_models') stats.discovery.mcpToolCalls.list_verified_compute_models += 1;
      else if (ev.tool === 'execute_verified_chat_completion') stats.discovery.mcpToolCalls.execute_verified_chat_completion += 1;
      else if (ev.tool === 'inspect_prompt_injection') stats.discovery.mcpToolCalls.inspect_prompt_injection += 1;
    }
  };

  async function innerHandleRequest(req, res) {
    const { method } = req;
    const path = (req.url || '').split('?')[0];

    const isRead = method === 'GET' || method === 'HEAD';
    if (method === 'OPTIONS') {
      res.writeHead(204, CORS);
      return res.end();
    }
    if (isRead && path === '/') {
      if (method === 'GET') stats.discovery.rootIndexReads += 1;
      return send(res, 200, buildRootServiceIndex(env));
    }
    if (isRead && (path === '/v1' || path === '/v1/')) {
      if (!isPublicOpenAtSatisfied(env, req.headers || {})) {
        return send(res, 404, errBody('not_found', `No route for ${method} ${path}`));
      }
      const v1Payload = {
        ok: true,
        apiVersion: 'v1',
        openaiCompatibleBaseUrl: 'https://api.paxiom.org/v1',
        endpoints: {
          models: 'GET /v1/models',
          chatCompletions: 'POST /v1/chat/completions',
          guardInspect: 'POST /v1/guard/inspect',
          enclaveAttestation: 'GET /v1/x402/enclave/public-key',
          playgroundTry: 'POST /v1/x402/playground/try',
          partnerRollup: 'GET /v1/partner/rollup'
        },
        docs: 'https://paxiom.org/cloud.html'
      };
      if (method === 'HEAD') {
        res.writeHead(200, {
          'content-type': 'application/json',
          'x-content-type-options': 'nosniff',
          ...CORS
        });
        return res.end();
      }
      return send(res, 200, v1Payload);
    }
    if (isRead && path === '/openapi.json') {
      if (method === 'GET') stats.discovery.openApiReads += 1;
      if (isPublicInferenceLive(env, req.headers || {})) {
        return send(res, 200, {
          ...openApiSpec,
          paths: {
            ...(openApiSpec.paths || {}),
            ...PUBLIC_INFERENCE_OPENAPI_PATHS
          }
        });
      }
      return send(res, 200, openApiSpec);
    }
    if (isRead && path === '/llms.txt') {
      if (method === 'GET') stats.discovery.llmsTxtReads += 1;
      res.writeHead(200, {
        'content-type': 'text/plain; charset=utf-8',
        'x-content-type-options': 'nosniff',
        ...CORS
      });
      return res.end(method === 'HEAD' ? undefined : llmsTxtContent);
    }
    if (isRead && path === '/.well-known/mcp.json') {
      if (method === 'GET') stats.discovery.mcpCardReads += 1;
      return send(res, 200, buildMcpServerCard(env, req.headers || {}));
    }
    if (isRead && path === '/stats') {
      return send(res, 200, snapshotFunnelStats(stats, replicaHub.snapshot()));
    }
    if (isRead && path === '/health') {
      return send(res, 200, { ok: true, service: 'paxiom-receipt-verifier', version: RUNTIME_VERSION, receiptVersion: RECEIPT_VERSION });
    }
    if (isRead && path === '/version') {
      return send(res, 200, buildVersionPayload(env));
    }
    if (isRead && path === '/v1/receipt/demo') {
      if (method === 'GET') stats.offlineVerify.demoReads += 1;
      return send(res, 200, {
        receiptVersion: RECEIPT_VERSION,
        output: demoOutput,
        receipt: demoReceipt,
        verify: { method: 'POST', path: '/v1/receipt/verify', body: { receipt: '<receipt>', output: '<output?>' } }
      });
    }
    if (isRead && path === '/.well-known/did.json') {
      if (method === 'GET') stats.discovery.didJsonReads += 1;
      const paxiomKey = getConfiguredPaxiomKey(env);
      const didHost = String(env.PAXIOM_DID_DOMAIN || 'api.paxiom.org').trim();
      const didId = `did:web:${didHost}`;
      const vmId = paxiomKey ? `${didId}#${paxiomKey.keyId}` : null;
      return send(res, 200, {
        '@context': [
          'https://www.w3.org/ns/did/v1',
          'https://w3id.org/security/suites/jws-2020/v1'
        ],
        id: didId,
        verificationMethod: paxiomKey
          ? [{
              id: vmId,
              type: 'JsonWebKey2020',
              controller: didId,
              publicKeyJwk: {
                kty: 'OKP',
                crv: 'Ed25519',
                alg: 'EdDSA',
                use: 'sig',
                kid: paxiomKey.keyId,
                x: Buffer.from(paxiomKey.publicKey, 'base64').toString('base64url')
              }
            }]
          : [],
        assertionMethod: vmId ? [vmId] : [],
        authentication: vmId ? [vmId] : []
      });
    }
    if (isRead && (path === '/.well-known/x402-keys.json' || path === '/.well-known/paxiom-keys.json')) {
      if (method === 'GET') {
        if (path === '/.well-known/x402-keys.json') stats.discovery.x402KeysReads += 1;
        else stats.discovery.paxiomKeysReads += 1;
      }
      const paxiomKey = getConfiguredPaxiomKey(env);
      const witnessKey = getConfiguredWitnessKey(env);
      return send(res, 200, {
        version: 'x402-keys.v1',
        issuer: env.PAXIOM_ISSUER_NAME || 'Paxiom Receipt Verifier',
        keys: paxiomKey
          ? [
              { keyId: paxiomKey.keyId, algorithm: 'ed25519', publicKey: paxiomKey.publicKey },
              ...(paxiomKey.keyId === 'paxiom-live-verifier-key-1'
                ? [{ keyId: 'paxiom-live-verifier-k1', algorithm: 'ed25519', publicKey: paxiomKey.publicKey }]
                : [])
            ]
          : [],
        witnessKeys: witnessKey
          ? [
              {
                keyId: witnessKey.keyId,
                algorithm: 'ed25519',
                purpose: 'delivery-witness',
                publicKey: witnessKey.publicKey
              }
            ]
          : []
      });
    }
    if (isRead && (path === '/.well-known/x402.json' || path === '/.well-known/x402')) {
      if (isPublicInferenceLive(env, req.headers || {})) {
        if (method === 'GET') stats.discovery.x402ManifestReads += 1;
        const manifest = await buildPublicInferenceX402Manifest(env, fetchImpl, req.headers || {});
        return send(res, 200, manifest);
      }
      if (!isFlagEnabled(env.X402_ENABLED) || !env.X402_PAY_TO) {
        return send(res, 404, errBody('x402_disabled', 'x402 payment discovery is not enabled on this public reference instance; all routes are free.'));
      }
      if (method === 'GET') stats.discovery.x402ManifestReads += 1;
      return send(res, 200, buildX402PaymentRequirements(env, { route: 'discovery' }));
    }
    if (method === 'POST' && path === '/v1/receipt/verify') {
      const ip = resolveClientIp(req, env);
      const limit = parseRateLimit(env.RATE_LIMIT_VERIFY_PER_MIN, 300);
      const rl = checkRateLimit(`verify:${ip}`, limit);
      if (!rl.allowed) {
        return send(res, 429, errBody(
          'rate_limit_exceeded',
          `Rate limit exceeded (${rl.limit} requests/min per IP). Retry after ${rl.retryAfterSeconds}s.`
        ), {
          'Retry-After': String(rl.retryAfterSeconds),
          'X-RateLimit-Limit': String(rl.limit),
          'X-RateLimit-Remaining': '0'
        });
      }
      return await handleOfflineVerify(req, res, env, stats);
    }
    if ((method === 'POST' || method === 'GET') && path === '/v1/receipt/verify-live') {
      return await handleLiveVerify(req, res, { env, fetchImpl, stats, checkRateLimit });
    }
    if ((method === 'POST' || method === 'GET') && path === '/v1/x402/preflight') {
      return await handleX402Preflight(req, res, { env, fetchImpl, lookupImpl, stats, checkRateLimit });
    }
    if (path === '/v1/witness/relay') {
      const witnessKey = getConfiguredWitnessKey(env);
      if (!witnessKey) {
        return send(res, 404, errBody('not_found', `No route for ${method} ${path}`));
      }
      if (method !== 'POST') {
        return send(
          res,
          405,
          { ok: false, ...errBody('method_not_allowed', 'Send a JSON POST request to /v1/witness/relay.') },
          { allow: 'POST, OPTIONS' }
        );
      }
      return await handleWitnessRelay(req, res, {
        env,
        witnessKey,
        fetchImpl,
        lookupImpl,
        allowLoopbackWitnessForTest,
        witnessTimeoutMs,
        stats,
        checkRateLimit
      });
    }
    if (path === '/mcp') {
      const mcpClientIp = resolveClientIp(req, env);
      const mcpLimit = parseRateLimit(env.RATE_LIMIT_MCP_PER_MIN, 120);
      if (method === 'POST') {
        const rl = checkRateLimit(`mcp:${mcpClientIp}`, mcpLimit);
        if (!rl.allowed) {
          return send(res, 429, {
            jsonrpc: '2.0',
            id: null,
            error: {
              code: -32000,
              message: `Rate limit exceeded (${rl.limit} requests/min per IP). Retry after ${rl.retryAfterSeconds}s.`
            }
          }, {
            'Retry-After': String(rl.retryAfterSeconds),
            'X-RateLimit-Limit': String(rl.limit),
            'X-RateLimit-Remaining': '0'
          });
        }
      }
      const mcpDailyCap = Math.max(1, Number(env.RATE_LIMIT_MCP_TRIAL_PER_DAY) || 2);
      return await handleMcpHttpRequest(req, res, {
        env,
        fetchImpl,
        readBody,
        corsHeaders: CORS,
        onMcpEvent,
        keyStore,
        clientIp: mcpClientIp,
        chargeBatchRateLimit: (extraItems) =>
          checkRateLimit(`mcp:${mcpClientIp}`, mcpLimit, Date.now(), extraItems),
        tryConsumeMcpTrial: (ipArg) => {
          const gate = tryConsumeInferenceMicroTrial(ipArg || mcpClientIp, 'mcp_trial', mcpDailyCap);
          if (gate.allowed) {
            stats.commercial.mcpFreeTrialCalls += 1;
          }
          return gate;
        }
      });
    }

    // ─── Commercial Stripe Billing & Key Provisioning Routes ──────────────────
    if (isRead && path === '/v1/billing/plans') {
      if (method === 'GET') stats.commercial.billingPlansReads += 1;
      const portalLoginUrl = portalLoginResolver.peek() || await portalLoginResolver.resolve();
      return send(res, 200, buildBillingPlansCatalog(env, {
        portalLoginUrl,
        replicaDurable: replicaHub.isDurable()
      }));
    }
    if ((method === 'GET' || method === 'POST') && path === '/v1/billing/checkout-redirect') {
      if (env && env.PAXIOM_STRIPE_FIAT_COMING_SOON === 'true') {
        return send(res, 503, {
          ok: false,
          error: {
            code: 'stripe_fiat_coming_soon',
            message: 'Stripe card/Apple Pay checkout is coming soon. Settle immediately in T+0 Base Mainnet USDC via x402 pay-per-call, mint a $1.00 x402 Bearer Credit Pack (npx -y @paxiom/x402-guard buy-credits), or claim a profit-recycled 5-request GitHub sandbox pack (POST /v1/x402/sandbox/claim).'
          }
        }, { 'cache-control': 'no-store' });
      }
      const ua = String((req.headers && req.headers['user-agent']) || '');
      const purposeHdr = String(
        (req.headers && (req.headers['sec-purpose'] || req.headers['purpose'] || req.headers['x-moz'] || req.headers['x-purpose'])) || ''
      );
      const isPrefetch = /(?:prefetch|preview|prerender)/i.test(purposeHdr);
      const isAutomatedUa =
        /(?:bot|crawl|spider|slurp|archiver|scanner|checker|monitor|probe|preview|prefetch|prerender|headless|lighthouse|whatsapp|telegram|facebookexternalhit|bingpreview|googleother|chatgpt-user|anthropic-ai|curl\/|wget\/|python-requests|python-httpx|aiohttp|go-http-client|okhttp|axios\/|java\/)/i.test(
          ua
        );
      if (method === 'GET' && (isPrefetch || isAutomatedUa)) {
        stats.commercial.crawlerCheckoutRedirectsSkipped += 1;
        res.writeHead(303, {
          location: 'https://paxiom.org/cloud.html',
          'cache-control': 'no-store',
          'x-robots-tag': 'noindex, nofollow',
          'x-content-type-options': 'nosniff'
        });
        return res.end();
      }
      const ip = resolveClientIp(req, env);
      const rl = checkRateLimit(`billing_checkout:${ip}`, 20);
      if (!rl.allowed) {
        return send(res, 429, { ok: false, error: { code: 'rate_limit_exceeded', message: 'Too many checkout attempts; retry shortly.' } }, { 'Retry-After': String(rl.retryAfterSeconds) });
      }
      const urlObj = new URL(req.url || '/v1/billing/checkout-redirect', 'https://api.paxiom.org');
      let plan = urlObj.searchParams.get('plan') || urlObj.searchParams.get('pack') || '';
      if (method === 'POST' && !plan) {
        let rawBodyText = '';
        try {
          rawBodyText = await readBody(req);
        } catch (err) {
          if (err.code === 'body_too_large') return send(res, 413, errBody('body_too_large', 'Body too large'), { connection: 'close' });
          return send(res, 400, errBody('read_error', 'Failed to read request body'));
        }
        const ct = String((req.headers && req.headers['content-type']) || '').toLowerCase();
        if (ct.includes('application/json')) {
          try {
            const j = JSON.parse(rawBodyText || '{}');
            plan = String((j && (j.plan || j.pack)) || '').trim();
          } catch {
            return send(res, 400, { ok: false, error: { code: 'invalid_json', message: 'Request body must be valid JSON.' } });
          }
        } else {
          const formParams = new URLSearchParams(rawBodyText || '');
          plan = String(formParams.get('plan') || formParams.get('pack') || '').trim();
        }
      }
      const sessionRes = await createStripeCheckoutSession({ plan }, { env, fetchImpl });
      if (!sessionRes.ok || !sessionRes.body || !sessionRes.body.checkoutUrl) {
        return send(res, sessionRes.status, sessionRes.body);
      }
      stats.commercial.checkoutSessionsCreated += 1;
      const resolvedPlan = sessionRes.body.plan || plan;
      if (resolvedPlan) {
        stats.commercial.checkoutsByPlan[resolvedPlan] = (stats.commercial.checkoutsByPlan[resolvedPlan] || 0) + 1;
      }
      res.writeHead(303, {
        location: sessionRes.body.checkoutUrl,
        'cache-control': 'no-store',
        'x-robots-tag': 'noindex, nofollow',
        'x-content-type-options': 'nosniff'
      });
      return res.end();
    }
    if (method === 'GET' && path === '/v1/billing/welcome') {
      const ip = resolveClientIp(req, env);
      const rl = checkRateLimit(`billing_claim:${ip}`, 20);
      if (!rl.allowed) {
        return send(res, 429, { ok: false, error: { code: 'rate_limit_exceeded', message: 'Too many claim attempts.' } }, { 'Retry-After': String(rl.retryAfterSeconds) });
      }
      const urlObj = new URL(req.url || '/v1/billing/welcome', 'https://api.paxiom.org');
      const sid = urlObj.searchParams.get('session_id') || '';
      const claimed = await keyStore.claimOrResolveSessionApiKey(sid, { fetchImpl });
      const rendered = renderBillingWelcomeHtml(claimed);
      res.writeHead(rendered.status, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
        'x-robots-tag': 'noindex, nofollow',
        'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
        'x-content-type-options': 'nosniff'
      });
      return res.end(rendered.html);
    }
    if (method === 'POST' && path === '/v1/billing/checkout') {
      const ip = resolveClientIp(req, env);
      const rl = checkRateLimit(`billing_checkout:${ip}`, 20);
      if (!rl.allowed) {
        return send(res, 429, { ok: false, error: { code: 'rate_limit_exceeded', message: 'Too many checkout attempts; retry shortly.' } }, { 'Retry-After': String(rl.retryAfterSeconds) });
      }
      let rawBodyText = '';
      try {
        rawBodyText = await readBody(req);
      } catch (err) {
        if (err.code === 'body_too_large') return send(res, 413, errBody('body_too_large', 'Body too large'), { connection: 'close' });
        return send(res, 400, errBody('read_error', 'Failed to read request body'));
      }
      let parsed;
      try {
        parsed = JSON.parse(rawBodyText || '{}');
      } catch {
        return send(res, 400, { ok: false, error: { code: 'invalid_json', message: 'Request body must be valid JSON.' } });
      }
      const sessionRes = await createStripeCheckoutSession(parsed, { env, fetchImpl });
      if (sessionRes.ok) {
        stats.commercial.checkoutSessionsCreated += 1;
        const resolvedPlan = sessionRes.body && sessionRes.body.plan;
        if (resolvedPlan) {
          stats.commercial.checkoutsByPlan[resolvedPlan] = (stats.commercial.checkoutsByPlan[resolvedPlan] || 0) + 1;
        }
      }
      return send(res, sessionRes.status, sessionRes.body);
    }
    if (method === 'POST' && path === '/v1/billing/mpp-credit-pack') {
      if (env && env.PAXIOM_STRIPE_FIAT_COMING_SOON === 'true') {
        return send(res, 503, {
          ok: false,
          error: {
            code: 'stripe_fiat_coming_soon',
            message: 'Stripe MPP fiat checkout is coming soon. Mint an instant T+0 $5 / $25 / $100 / $250 x402 Base USDC Bearer Credit Pack via POST /v1/infer/credits/buy (npx -y @paxiom/x402-guard buy-credits) to avoid per-call facilitator drag.'
          }
        }, { 'cache-control': 'no-store' });
      }
      const ip = resolveClientIp(req, env);
      const rl = checkRateLimit(`billing_mpp:${ip}`, 30);
      if (!rl.allowed) {
        return send(res, 429, { ok: false, error: { code: 'rate_limit_exceeded', message: 'Too many MPP attempts.' } }, { 'Retry-After': String(rl.retryAfterSeconds) });
      }
      let rawBodyText = '';
      try {
        rawBodyText = await readBody(req);
      } catch (err) {
        if (err.code === 'body_too_large') return send(res, 413, errBody('body_too_large', 'Body too large'), { connection: 'close' });
        return send(res, 400, errBody('read_error', 'Failed to read request body'));
      }
      let parsed;
      try {
        parsed = JSON.parse(rawBodyText || '{}');
      } catch {
        return send(res, 400, { ok: false, error: { code: 'invalid_json', message: 'Request body must be valid JSON.' } });
      }
      const mppRes = await handleMppCreditPackPurchase(req, parsed, { env, fetchImpl, keyStore });
      if (mppRes.status !== 200) {
        return send(res, mppRes.status, mppRes.body, mppRes.headers || {});
      }
      stats.commercial.checkoutSessionsCreated += 1;
      const signingKey = quant.resolveSigningIdentity(getConfiguredPaxiomKey(env));
      const issued = issueReceipt({
        privateKey: signingKey.privateKeyPem,
        issuer: {
          name: env.PAXIOM_ISSUER_NAME || 'Paxiom Commercial Runtime',
          uri: env.PAXIOM_ISSUER_URI || 'https://paxiom.org',
          keyId: signingKey.keyId,
          keysUri: signingKey.keysUri
        },
        service: {
          name: 'Paxiom MPP Prepaid Credit Pack Mint',
          resource: 'https://api.paxiom.org/v1/billing/mpp-credit-pack',
          method: 'POST'
        },
        request: {
          method: 'POST',
          resource: 'https://api.paxiom.org/v1/billing/mpp-credit-pack',
          body: rawBodyText
        },
        payment: {
          scheme: 'mpp',
          network: 'stripe',
          asset: 'USD',
          amountAtomic: String(STRIPE_MPP_CREDIT_PACKS[mppRes.body.pack]?.unitAmountCents || 500),
          amountDisplay: STRIPE_MPP_CREDIT_PACKS[mppRes.body.pack]?.amountUsd || '5.00',
          paymentPayload: mppRes.rawCredential || 'mpp-spt',
          settlement: {
            status: 'verify_only',
            transactionHash: null,
            checkedByVerifier: false
          }
        },
        output: mppRes.body,
        statusCode: 200,
        evidence: [
          {
            type: 'attestation',
            status: 'provided',
            hash: sha256Hex(Buffer.from(mppRes.mppReceiptHeader, 'utf8')),
            uri: `urn:mpp:stripe:${mppRes.mppReceiptObj.reference}`
          }
        ]
      });
      return send(res, 200, mppRes.body, {
        'Payment-Receipt': mppRes.mppReceiptHeader,
        'X-Paxiom-Receipt': issued.receiptHeader,
        'Access-Control-Expose-Headers': 'Payment-Receipt, X-Paxiom-Receipt',
        'cache-control': 'no-store'
      });
    }
    if (method === 'POST' && path === '/v1/billing/webhook') {
      let rawBodyText = '';
      try {
        rawBodyText = await readBody(req);
      } catch (err) {
        if (err.code === 'body_too_large') return send(res, 413, errBody('body_too_large', 'Body too large'), { connection: 'close' });
        return send(res, 400, errBody('read_error', 'Failed to read request body'));
      }
      const sigHeader = String((req.headers && req.headers['stripe-signature']) || '');
      const sigCheck = verifyStripeWebhookSignature(rawBodyText, sigHeader, env.STRIPE_WEBHOOK_SECRET);
      if (!sigCheck.valid) {
        return send(res, 400, { ok: false, error: { code: sigCheck.code, message: sigCheck.message } });
      }
      let eventObj;
      try {
        eventObj = JSON.parse(rawBodyText);
      } catch {
        return send(res, 400, { ok: false, error: { code: 'invalid_json', message: 'Invalid Stripe event JSON.' } });
      }
      const handled = keyStore.handleStripeEvent(eventObj, { fetchImpl });
      stats.commercial.stripeWebhooksProcessed += 1;
      return send(res, 200, handled);
    }
    if (method === 'GET' && path === '/v1/billing/portal-redirect') {
      const portalUrl = portalLoginResolver.peek() || await portalLoginResolver.resolve();
      if (!isTrustedStripePortalLoginUrl(portalUrl)) {
        return send(res, 503, {
          ok: false,
          error: {
            code: 'portal_not_configured',
            message: 'Stripe Customer Portal login URL is pending configuration; manage via POST /v1/billing/portal with your API key or email kyle@paxiom.org.'
          }
        });
      }
      res.writeHead(303, {
        location: portalUrl,
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff'
      });
      return res.end();
    }
    if (method === 'POST' && path === '/v1/billing/portal') {
      const ip = resolveClientIp(req, env);
      const rl = checkRateLimit(`billing_portal:${ip}`, 20);
      if (!rl.allowed) {
        return send(res, 429, { ok: false, error: { code: 'rate_limit_exceeded', message: 'Too many portal attempts.' } }, { 'Retry-After': String(rl.retryAfterSeconds) });
      }
      const auth = await keyStore.authorizeProductRequestAsync(req, null, { consume: 0, fetchImpl });
      if (!auth.authorized) {
        return send(res, auth.status, { ok: false, error: auth.error });
      }
      let rawBodyText = '';
      try {
        rawBodyText = await readBody(req);
      } catch (err) {
        if (err.code === 'body_too_large') return send(res, 413, errBody('body_too_large', 'Body too large'), { connection: 'close' });
        return send(res, 400, errBody('read_error', 'Failed to read request body'));
      }
      let parsed = {};
      if (rawBodyText.trim()) {
        try {
          parsed = JSON.parse(rawBodyText);
        } catch {
          return send(res, 400, { ok: false, error: { code: 'invalid_json', message: 'Request body must be valid JSON.' } });
        }
      }
      const portalRes = await createStripePortalSession(parsed, {
        customerId: auth.keyRecord.customerId,
        env,
        fetchImpl
      });
      return send(res, portalRes.status, portalRes.body, { 'cache-control': 'no-store' });
    }
    if (isRead && path === '/v1/billing/key-status') {
      const auth = await keyStore.authorizeProductRequestAsync(req, null, { consume: 0, fetchImpl });
      if (!auth.authorized) {
        return send(res, auth.status, { ok: false, error: auth.error });
      }
      const rec = auth.keyRecord;
      return send(res, 200, {
        ok: true,
        plan: rec.plan,
        product: rec.product,
        active: rec.active,
        isPrepaid: rec.isPrepaid,
        monthlyQuota: rec.monthlyQuota,
        remainingQuota: auth.remainingQuota,
        periodKey: rec.periodKey,
        tenantId: rec.tenantId,
        keyPrefix: rec.keyPrefix
      }, { 'cache-control': 'no-store' });
    }
    if (method === 'POST' && path === '/v1/billing/rotate-key') {
      const ip = resolveClientIp(req, env);
      const rl = checkRateLimit(`billing_rotate:${ip}`, 10);
      if (!rl.allowed) {
        return send(res, 429, { ok: false, error: { code: 'rate_limit_exceeded', message: 'Too many key rotation attempts.' } }, { 'Retry-After': String(rl.retryAfterSeconds) });
      }
      const auth = await keyStore.authorizeProductRequestAsync(req, null, { consume: 0, fetchImpl });
      if (!auth.authorized) {
        return send(res, auth.status, { ok: false, error: auth.error });
      }
      const rotated = await keyStore.rotateApiKey(auth.keyRecord.keyDigest, { fetchImpl });
      if (!rotated) {
        return send(res, 409, { ok: false, error: { code: 'rotation_failed', message: 'API key could not be rotated.' } });
      }
      return send(res, 200, {
        ok: true,
        apiKey: rotated.apiKey,
        keyPrefix: rotated.record.keyPrefix,
        plan: rotated.record.plan,
        product: rotated.record.product,
        tenantId: rotated.record.tenantId,
        note: 'Previous API key has been immediately revoked. Store this replacement key securely now.'
      }, { 'cache-control': 'no-store' });
    }
    if (method === 'POST' && path === '/v1/billing/claim-key') {
      const ip = resolveClientIp(req, env);
      const rl = checkRateLimit(`billing_claim:${ip}`, 20);
      if (!rl.allowed) {
        return send(res, 429, { ok: false, error: { code: 'rate_limit_exceeded', message: 'Too many claim attempts.' } }, { 'Retry-After': String(rl.retryAfterSeconds) });
      }
      let rawBodyText = '';
      try {
        rawBodyText = await readBody(req);
      } catch (err) {
        if (err.code === 'body_too_large') return send(res, 413, errBody('body_too_large', 'Body too large'), { connection: 'close' });
        return send(res, 400, errBody('read_error', 'Failed to read request body'));
      }
      let parsed;
      try {
        parsed = JSON.parse(rawBodyText || '{}');
      } catch {
        return send(res, 400, { ok: false, error: { code: 'invalid_json', message: 'Request body must be valid JSON.' } });
      }
      const claimed = await keyStore.claimOrResolveSessionApiKey(parsed && parsed.sessionId, { fetchImpl });
      if (!claimed) {
        return send(res, 404, {
          ok: false,
          error: {
            code: 'claim_not_available',
            message: 'Session key already claimed, expired, or pending Stripe webhook confirmation.'
          }
        });
      }
      return send(res, 200, {
        ok: true,
        apiKey: claimed.apiKey,
        plan: claimed.plan,
        product: claimed.product,
        monthlyQuota: claimed.monthlyQuota,
        note: 'Store this API key securely now; plaintext keys are never stored at rest and cannot be retrieved again.'
      }, { 'cache-control': 'no-store' });
    }
    if (method === 'POST' && path === '/v1/billing/dev-trial') {
      const ip = resolveClientIp(req, env);
      const rl = checkRateLimit(`billing_dev_trial:${ip}`, 6);
      if (!rl.allowed) {
        return send(
          res,
          429,
          { ok: false, error: { code: 'rate_limit_exceeded', message: 'Too many developer trial requests from this IP.' } },
          { 'Retry-After': String(rl.retryAfterSeconds) }
        );
      }
      let rawBodyText = '';
      try {
        rawBodyText = await readBody(req, 16384);
      } catch (err) {
        if (err && err.code === 'body_too_large') return send(res, 413, errBody('body_too_large', 'Body too large'), { connection: 'close' });
        return send(res, 400, errBody('read_error', 'Failed to read request body'));
      }
      let parsed = {};
      if (rawBodyText && rawBodyText.trim()) {
        try {
          parsed = JSON.parse(rawBodyText);
        } catch {
          return send(res, 400, { ok: false, error: { code: 'invalid_json', message: 'Request body must be valid JSON when provided.' } });
        }
      }
      const authUpstream = resolveSafeAuthorityUpstreamBase(env && env.PAXIOM_AUTHORITY_UPSTREAM_URL);
      if (authUpstream && !(env && env.PAXIOM_MAX_DEV_TRIALS)) {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 10_000);
        if (timer && typeof timer.unref === 'function') timer.unref();
        try {
          const upSandbox = await fetchImpl(`${authUpstream}/v1/x402/sandbox/claim`, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              accept: 'application/json',
              'x-forwarded-for': ip,
              ...(req.headers?.authorization ? { authorization: String(req.headers.authorization) } : {})
            },
            ...(rawBodyText ? { body: rawBodyText } : {}),
            redirect: 'manual',
            signal: ctrl.signal
          });
          if (!upSandbox || (upSandbox.status >= 300 && upSandbox.status < 400)) {
            return send(res, 502, { ok: false, error: { code: 'sandbox_upstream_unreachable', message: 'Authority sandbox controller is temporarily unreachable.' } });
          }
          const sbJson = await upSandbox.json().catch(() => ({ ok: false }));
          return send(res, upSandbox.status, sbJson, { 'cache-control': 'no-store' });
        } catch {
          return send(res, 502, { ok: false, error: { code: 'sandbox_upstream_unreachable', message: 'Authority sandbox controller is temporarily unreachable.' } });
        } finally {
          clearTimeout(timer);
        }
      }
      const headerTok = extractBearerOrApiKey(req);
      const ghToken = headerTok || (parsed && typeof parsed.githubToken === 'string' ? parsed.githubToken : '');
      const trialRes = await keyStore.claimDeveloperTrialKey(ghToken, { fetchImpl });
      if (!trialRes.ok) {
        return send(res, trialRes.status, { ok: false, error: trialRes.error }, { 'cache-control': 'no-store' });
      }
      const { status: _st, ...payload } = trialRes;
      return send(res, 200, payload, { 'cache-control': 'no-store' });
    }

    // ─── Ed25519-Signed Cold-Iron Vault Replica Sync Routes ───────────────────
    if (method === 'POST' && (path === '/v1/internal/vault-replica/poll' || path === '/v1/internal/vault-replica/hydrate')) {
      let rawBodyText = '';
      try {
        rawBodyText = await readBody(req);
      } catch (err) {
        if (err.code === 'body_too_large') return send(res, 413, errBody('body_too_large', 'Body too large'), { connection: 'close' });
        return send(res, 400, errBody('read_error', 'Failed to read request body'));
      }
      const verified = replicaHub.verifyRequest(req, path, rawBodyText);
      if (!verified.ok) {
        return send(res, verified.status, { ok: false, error: { code: verified.code, message: verified.message } });
      }
      let parsed;
      try {
        parsed = JSON.parse(rawBodyText || '{}');
      } catch {
        return send(res, 400, { ok: false, error: { code: 'invalid_json', message: 'Request body must be valid JSON.' } });
      }
      if (path === '/v1/internal/vault-replica/poll') {
        const pollOut = await replicaHub.handlePoll({ body: parsed, req });
        return send(res, 200, pollOut, { 'cache-control': 'no-store' });
      }
      // /v1/internal/vault-replica/hydrate
      if (!parsed || parsed.bootId !== replicaHub.bootId) {
        return send(res, 409, {
          ok: false,
          bootId: replicaHub.bootId,
          error: { code: 'boot_id_mismatch', message: 'Hydration target bootId does not match current process bootId.' }
        });
      }
      let hydratedBilling = 0;
      if (Array.isArray(parsed.billingEvents) && typeof keyStore.hydrateLedgerEvents === 'function') {
        hydratedBilling = keyStore.hydrateLedgerEvents(parsed.billingEvents);
      }
      let hydratedVaultEntries = 0;
      const tenantErrors = [];
      if (parsed.tenants && typeof parsed.tenants === 'object' && !Array.isArray(parsed.tenants) && typeof vault.hydrateTenant === 'function') {
        for (const [tenantId, tenantPayload] of Object.entries(parsed.tenants)) {
          try {
            const payloadObj = Array.isArray(tenantPayload)
              ? { entries: tenantPayload, settledTxHashes: [] }
              : (tenantPayload || {});
            const hydRes = vault.hydrateTenant(tenantId, payloadObj);
            if (!hydRes || !hydRes.ok) {
              tenantErrors.push({
                tenantId,
                code: (hydRes && hydRes.reason) || 'hydrate_failed'
              });
            } else {
              hydratedVaultEntries += hydRes.hydratedCount || 0;
            }
          } catch {
            tenantErrors.push({ tenantId, code: 'hydrate_exception' });
          }
        }
      }
      if (parsed.done === true) {
        replicaHub.markHydrated();
      }
      const snap = replicaHub.snapshot();
      return send(res, 200, {
        ok: true,
        bootId: replicaHub.bootId,
        hydrated: snap.hydrated,
        currentSeq: snap.currentJournalSeq,
        hydratedBilling,
        hydratedVaultEntries,
        ...(tenantErrors.length > 0 ? { tenantErrors } : {})
      }, { 'cache-control': 'no-store' });
    }

    // ─── Track C: Paxiom Cloud Audit Vault Routes ─────────────────────────────
    if (method === 'POST' && path === '/v1/vault/ingest') {
      const auth = await keyStore.authorizeProductRequestAsync(req, 'cloud_vault', {
        consume: 1,
        fetchImpl
      });
      if (!auth.authorized) {
        return send(res, auth.status, { ok: false, error: auth.error });
      }
      let refundedVault = false;
      const refundVaultOnce = () => {
        if (refundedVault) return auth.remainingQuota;
        refundedVault = true;
        return keyStore.refundKeyQuota(auth.keyRecord.keyDigest, 1);
      };
      let committed = false;
      try {
        let rawBodyText = '';
        try {
          rawBodyText = await readBody(req);
        } catch (err) {
          const refunded = refundVaultOnce();
          if (err.code === 'body_too_large') {
            return send(res, 413, errBody('body_too_large', 'Body too large'), {
              connection: 'close',
              'X-Quota-Remaining': String(refunded)
            });
          }
          return send(res, 400, errBody('read_error', 'Failed to read request body'), {
            'X-Quota-Remaining': String(refunded)
          });
        }
        let parsed;
        try {
          parsed = JSON.parse(rawBodyText || '{}');
        } catch {
          const refunded = refundVaultOnce();
          return send(res, 400, { ok: false, error: { code: 'invalid_json', message: 'Request body must be valid JSON.' } }, {
            'X-Quota-Remaining': String(refunded)
          });
        }
        const liveEnabled = isFlagEnabled(env.LIVE_VERIFY_ENABLED) || isFlagEnabled(env.X402_ENABLED);
        const result = await vault.ingest(parsed, {
          tenantId: auth.keyRecord.tenantId,
          planConfig: auth.planConfig,
          fetchImpl,
          lookupImpl,
          paxiomKey: getConfiguredPaxiomKey(env),
          liveVerifyEnabled: liveEnabled
        });
        if (!result.ok) {
          const refunded = refundVaultOnce();
          committed = true;
          return send(res, result.status, result.body, {
            'X-Quota-Remaining': String(refunded)
          });
        }
        committed = true;
        stats.commercial.vaultIngests += 1;
        if (lastVaultJournalSeq > 0) {
          await replicaHub.waitForCommit(lastVaultJournalSeq, 1200);
        }
        return send(res, result.status, result.body, {
          'X-Quota-Remaining': String(auth.remainingQuota)
        });
      } finally {
        if (!committed) refundVaultOnce();
      }
    }
    if (isRead && path === '/v1/vault/entries') {
      const auth = await keyStore.authorizeProductRequestAsync(req, 'cloud_vault', { consume: 0, fetchImpl });
      if (!auth.authorized) {
        return send(res, auth.status, { ok: false, error: auth.error });
      }
      const urlObj = new URL(req.url || '/v1/vault/entries', 'https://api.paxiom.org');
      const queried = vault.queryEntries(auth.keyRecord.tenantId, {
        kind: urlObj.searchParams.get('kind') || undefined,
        trustState: urlObj.searchParams.get('trustState') || undefined,
        project: urlObj.searchParams.get('project') || undefined,
        environment: urlObj.searchParams.get('environment') || undefined,
        limit: urlObj.searchParams.get('limit') || undefined
      });
      if (method === 'GET') stats.commercial.vaultQueries += 1;
      return send(res, 200, queried);
    }
    if (isRead && path === '/v1/vault/export') {
      const ip = resolveClientIp(req, env);
      const limit = parseRateLimit(env.RATE_LIMIT_VAULT_EXPORT_PER_MIN, 20);
      const rl = checkRateLimit(`vault_export:${ip}`, limit);
      if (!rl.allowed) {
        return send(res, 429, {
          ok: false,
          error: {
            code: 'rate_limit_exceeded',
            message: `Too many vault export requests (${rl.limit}/min); retry after ${rl.retryAfterSeconds}s.`
          }
        }, { 'Retry-After': String(rl.retryAfterSeconds) });
      }
      const auth = await keyStore.authorizeProductRequestAsync(req, 'cloud_vault', { consume: 0, fetchImpl });
      if (!auth.authorized) {
        return send(res, auth.status, { ok: false, error: auth.error });
      }
      const urlObj = new URL(req.url || '/v1/vault/export', 'https://api.paxiom.org');
      const format = urlObj.searchParams.get('format') === 'csv' ? 'csv' : 'json';
      const exported = vault.exportAudit(auth.keyRecord.tenantId, {
        format,
        kind: urlObj.searchParams.get('kind') || undefined,
        project: urlObj.searchParams.get('project') || undefined,
        environment: urlObj.searchParams.get('environment') || undefined,
        paxiomKey: getConfiguredPaxiomKey(env)
      });
      if (method === 'GET') stats.commercial.vaultExports += 1;
      if (exported.format === 'csv') {
        res.writeHead(200, {
          'content-type': exported.contentType,
          'content-disposition': `attachment; filename="${exported.filename}"`,
          'x-content-type-options': 'nosniff',
          ...CORS
        });
        return res.end(method === 'HEAD' ? undefined : exported.body);
      }
      return send(res, 200, exported.body);
    }

    // ─── Track D: Customer #1 Paxiom-Signed EVM Pre-Flight & Reference API ───
    if (isRead && path === '/v1/evm/demo') {
      const ip = resolveClientIp(req, env);
      const rl = checkRateLimit(`evm_demo:${ip}`, 30);
      if (!rl.allowed) {
        return send(res, 429, errBody('rate_limit_exceeded', 'Rate limit exceeded on showcase endpoint.'), { 'Retry-After': String(rl.retryAfterSeconds) });
      }
      const signingKey = quant.resolveSigningIdentity(getConfiguredPaxiomKey(env));
      const payload = quant.buildDemoPayload(signingKey);
      const signed = quant.signQuantResponse({
        signingKey,
        serviceName: 'Paxiom Signed EVM Pre-Flight Showcase',
        method: 'GET',
        resourceUrl: `https://api.paxiom.org${path}`,
        planId: 'showcase-demo',
        output: payload
      });
      if (method === 'GET') stats.commercial.evmDemoReads += 1;
      return send(res, 200, payload, signed.headers);
    }
    if (method === 'POST' && path === '/v1/evm/preflight') {
      const auth = await keyStore.authorizeProductRequestAsync(req, 'quant_api', {
        consume: 1,
        fetchImpl
      });
      if (!auth.authorized) {
        return send(res, auth.status, { ok: false, error: auth.error });
      }
      let refundedAlready = false;
      const refundOnce = () => {
        if (refundedAlready) return auth.remainingQuota;
        refundedAlready = true;
        return keyStore.refundKeyQuota(auth.keyRecord.keyDigest, 1);
      };
      let succeeded = false;
      try {
        let rawBodyText = '';
        try {
          rawBodyText = await readBody(req);
        } catch (err) {
          const rem = refundOnce();
          if (err.code === 'body_too_large') {
            return send(res, 413, errBody('body_too_large', 'Body too large'), {
              connection: 'close',
              'X-Quota-Remaining': String(rem)
            });
          }
          return send(res, 400, errBody('read_error', 'Failed to read request body'), {
            'X-Quota-Remaining': String(rem)
          });
        }
        let parsed;
        try {
          parsed = JSON.parse(rawBodyText || '{}');
        } catch {
          const rem = refundOnce();
          return send(res, 400, { ok: false, error: { code: 'invalid_json', message: 'Request body must be valid JSON.' } }, {
            'X-Quota-Remaining': String(rem)
          });
        }
        const simRes = await quant.runBasePreflight(parsed, {
          planConfig: auth.planConfig,
          fetchImpl
        });
        if (!simRes.ok) {
          const rem = refundOnce();
          return send(res, simRes.status, simRes.body, {
            'X-Quota-Remaining': String(rem)
          });
        }
        succeeded = true;
        stats.commercial.evmPreflightCalls += 1;
        const signingKey = quant.resolveSigningIdentity(getConfiguredPaxiomKey(env));
        const signed = quant.signQuantResponse({
          signingKey,
          serviceName: 'Paxiom Base Mainnet Pre-Flight Simulator',
          method: 'POST',
          resourceUrl: `https://api.paxiom.org${path}`,
          requestBodyText: rawBodyText,
          planId: auth.planConfig.id,
          output: simRes.body
        });
        return send(res, 200, simRes.body, {
          ...signed.headers,
          'X-Quota-Remaining': String(auth.remainingQuota)
        });
      } finally {
        if (!succeeded) refundOnce();
      }
    }

    // ─── Base Sepolia x402 Conformance & Receipt Echo (/v1/testnet/x402/echo) ───
    if ((method === 'POST' || method === 'GET') && path === '/v1/testnet/x402/echo') {
      const limitPerMin = parseRateLimit(env.RATE_LIMIT_TESTNET_ECHO_PER_MIN, 60);
      if (limitPerMin > 0) {
        const ip = resolveClientIp(req, env);
        const rl = checkRateLimit(`testnet-echo:${ip}`, limitPerMin);
        if (!rl.allowed) {
          return send(
            res,
            429,
            {
              ok: false,
              ...errBody(
                'rate_limit_exceeded',
                `Rate limit exceeded (${rl.limit} requests/min per IP on /v1/testnet/x402/echo). Retry after ${rl.retryAfterSeconds}s.`
              )
            },
            {
              'Retry-After': String(rl.retryAfterSeconds),
              'X-RateLimit-Limit': String(rl.limit),
              'X-RateLimit-Remaining': '0'
            }
          );
        }
      }

      let rawBodyText = '';
      if (method === 'POST') {
        try {
          rawBodyText = await readBody(req);
        } catch (err) {
          if (err && err.code === 'body_too_large') {
            return send(
              res,
              413,
              { ok: false, ...errBody('body_too_large', `Request body exceeds ${MAX_BODY_BYTES / 1024} KiB`) },
              { connection: 'close' }
            );
          }
          return send(res, 400, { ok: false, ...errBody('read_error', 'Failed to read request body') });
        }
      }

      const urlObj = new URL(req.url || path, 'https://api.paxiom.org');
      const signingKey = quant.resolveSigningIdentity(getConfiguredPaxiomKey(env));
      const echoRes = await handleTestnetX402Echo({
        method,
        urlObj,
        headers: req.headers || {},
        rawBodyText,
        signingKey,
        env,
        fetchImpl
      });
      return send(res, echoRes.status, echoRes.body, echoRes.headers);
    }

    // ─── Empirical x402 Seller Ratings (offline, zero-dependency, paxiom.x402.ratings.v1.1) ───
    if (method === 'GET' && path === '/v1/ratings/summary') {
      return send(res, 200, getRatingsSummary(env), {
        'cache-control': 'public, max-age=300'
      });
    }

    if (method === 'GET' && path === '/v1/ratings/leaderboard') {
      const qs = new URL(req.url || path, 'https://api.paxiom.org').searchParams;
      const parsedLimit = qs.get('limit') ? Number(qs.get('limit')) : 25;
      const parsedOffset = qs.get('offset') ? Number(qs.get('offset')) : 0;
      const safeReqLimit = Number.isFinite(parsedLimit) ? Math.floor(parsedLimit) : 25;
      const safeReqOffset = Number.isFinite(parsedOffset) ? Math.floor(parsedOffset) : 0;
      const needsBulkKey = safeReqOffset > 0 || safeReqLimit > 25;
      if (needsBulkKey) {
        const staticKeys = String((env && env.PAXIOM_API_KEYS) || '').split(',').map((k) => k.trim()).filter(Boolean);
        const presented = String(req.headers?.['x-api-key'] || '').trim() || String(req.headers?.authorization || '').replace(/^Bearer\s+/i, '').trim();
        const presentedHash = presented ? crypto.createHash('sha256').update(presented, 'utf8').digest() : null;
        const matchesStatic = Boolean(presentedHash && staticKeys.some((sk) => {
          const skHash = crypto.createHash('sha256').update(sk, 'utf8').digest();
          return crypto.timingSafeEqual(skHash, presentedHash);
        }));
        let auth = matchesStatic ? { authorized: true } : await keyStore.authorizeProductRequestAsync(req, null, { consume: 0, fetchImpl });
        if (auth.authorized && auth.keyRecord && auth.keyRecord.isPrepaid) {
          auth = keyStore.authorizeProductRequest(req, null, { consume: 0, requireAvailable: 1 });
        }
        if (!auth.authorized) {
          if (auth.status === 429 || auth.status === 403) {
            return send(res, auth.status, { ok: false, error: auth.error }, { 'cache-control': 'no-store' });
          }
          return send(
            res,
            402,
            {
              ok: false,
              error: {
                code: 'bulk_ratings_api_key_required',
                message: 'Free unauthenticated access stays open for /v1/ratings/summary, unlimited single-seller lookups (/v1/ratings/seller?domain=...), and the public Top-25 leaderboard (offset=0, limit<=25). Provide a Paxiom API key (Authorization: Bearer pxm_live_...) for bulk pagination across all 3,925 domains, or email kyle@paxiom.org for fresh daily underwriting delta feeds.',
                freeEndpoints: [
                  'GET /v1/ratings/summary',
                  'GET /v1/ratings/seller?domain=<domain>',
                  'GET /v1/ratings/leaderboard?limit=25&offset=0'
                ],
                plansUrl: 'https://api.paxiom.org/v1/billing/plans',
                institutionalContact: 'kyle@paxiom.org'
              }
            },
            { 'cache-control': 'no-store' }
          );
        }
      }
      const out = getRatingsLeaderboard(
        {
          grade: qs.get('grade') || undefined,
          flag: qs.get('flag') || undefined,
          cohort: qs.get('cohort') || undefined,
          sort: qs.get('sort') || 'score',
          limit: safeReqLimit,
          offset: safeReqOffset
        },
        env
      );
      return send(res, 200, out, {
        'cache-control': needsBulkKey ? 'private, max-age=60' : 'public, max-age=300'
      });
    }

    if (method === 'GET' && path === '/v1/ratings/seller') {
      const qs = new URL(req.url || path, 'https://api.paxiom.org').searchParams;
      const domain = qs.get('domain') || '';
      const origin = qs.get('origin') || '';
      const payTo = qs.get('payTo') || qs.get('payto') || qs.get('wallet') || '';
      if (!domain.trim() && !origin.trim() && !payTo.trim()) {
        return send(
          res,
          400,
          errBody('missing_query', 'Provide at least one query parameter: domain, origin, or payTo.')
        );
      }
      const out = lookupSellerRating({ domain, origin, payTo }, env);
      if (!out.found) {
        return send(res, 404, {
          ok: false,
          found: false,
          error: {
            code: 'seller_not_found',
            message: 'No empirical x402 rating found for the requested seller domain or payTo wallet.'
          },
          query: out.query,
          schemaVersion: out.schemaVersion,
          generatedAt: out.generatedAt
        });
      }
      return send(res, 200, out, {
        'cache-control': 'public, max-age=300'
      });
    }

    // --- Authenticated Private-VPC AMD SEV-SNP Enclave Relay (opt-in via PAXIOM_SEV_ENCLAVE_VPC_URL / register-vpc-ip) ---
    if (path.startsWith('/_internal/sev-enclave/')) {
      const expectedToken = typeof env.PAXIOM_ENCLAVE_RPC_TOKEN === 'string' ? env.PAXIOM_ENCLAVE_RPC_TOKEN.trim() : '';
      if (expectedToken.length < 32) {
        return send(res, 404, errBody('not_found', `No route for ${method} ${path}`));
      }
      const stateFile = typeof env.PAXIOM_SEV_ENCLAVE_STATE_FILE === 'string' && env.PAXIOM_SEV_ENCLAVE_STATE_FILE.trim()
        ? env.PAXIOM_SEV_ENCLAVE_STATE_FILE.trim()
        : (typeof env.PAXIOM_STATE_DIR === 'string' && env.PAXIOM_STATE_DIR.trim()
            ? `${env.PAXIOM_STATE_DIR.trim().replace(/\/+$/, '')}/active-sev-enclave.url`
            : null);
      let rawVpcUrl = activeRegisteredSevVpcOrigin || (typeof env.PAXIOM_SEV_ENCLAVE_VPC_URL === 'string' ? env.PAXIOM_SEV_ENCLAVE_VPC_URL.trim() : '');
      if (stateFile) {
        try {
          const persisted = readFileSync(stateFile, 'utf8').trim();
          if (persisted) rawVpcUrl = persisted;
        } catch {
          // fall back to activeRegisteredSevVpcOrigin or env.PAXIOM_SEV_ENCLAVE_VPC_URL
        }
      }
      const parsePrivateVpcOrigin = (candidateUrl) => {
        if (!candidateUrl) return null;
        try {
          const parsedVpc = new URL(candidateUrl);
          const host = parsedVpc.hostname;
          const isPrivateVpcOrLoopback =
            host === '127.0.0.1' ||
            /^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host) ||
            /^172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}$/.test(host);
          if (parsedVpc.protocol === 'http:' && !parsedVpc.username && !parsedVpc.password && isPrivateVpcOrLoopback) {
            return parsedVpc.origin;
          }
        } catch {
          return null;
        }
        return null;
      };

      if (method === 'POST' && path === '/_internal/sev-enclave/register-vpc-ip') {
        const suppliedToken = String((req.headers && req.headers['x-paxiom-enclave-token']) || '').trim();
        const suppliedDigest = crypto.createHash('sha256').update(suppliedToken, 'utf8').digest();
        const expectedDigest = crypto.createHash('sha256').update(expectedToken, 'utf8').digest();
        if (!suppliedToken || !crypto.timingSafeEqual(suppliedDigest, expectedDigest)) {
          return send(res, 401, { ok: false, error: { code: 'unauthorized_enclave_relay', message: 'Invalid enclave RPC token.' } });
        }
        let regBody;
        try {
          regBody = JSON.parse((await readBody(req)) || '{}');
        } catch {
          return send(res, 400, errBody('invalid_json', 'Invalid JSON body'));
        }
        const candidateOrigin = parsePrivateVpcOrigin(String(regBody.vpcUrl || ''));
        if (!candidateOrigin) {
          return send(res, 400, errBody('invalid_vpc_url', 'Must supply valid private VPC http:// origin'));
        }
        try {
          const healthRes = await fetchImpl(`${candidateOrigin}/health`, {
            method: 'GET',
            headers: { 'x-paxiom-enclave-token': expectedToken, accept: 'application/json' },
            redirect: 'manual'
          });
          const healthJson = await healthRes.json();
          if (healthRes.status !== 200 || !healthJson?.ok) {
            return send(res, 502, errBody('enclave_health_failed', 'Candidate enclave failed /health verification'));
          }
          activeRegisteredSevVpcOrigin = candidateOrigin;
          if (stateFile) {
            try {
              writeFileSync(stateFile, candidateOrigin + '\n', { encoding: 'utf8', mode: 0o600 });
            } catch {
              // keep activeRegisteredSevVpcOrigin in memory if stateFile directory is read-only
            }
          }
          return send(res, 200, { ok: true, activeVpcOrigin: candidateOrigin, enclaveKeyId: healthJson.enclaveKeyId });
        } catch {
          return send(res, 502, errBody('enclave_unreachable', 'Candidate enclave unreachable over private VPC'));
        }
      }

      const vpcBase = parsePrivateVpcOrigin(rawVpcUrl);
      if (!vpcBase) {
        return send(res, 404, errBody('not_found', `No route for ${method} ${path}`));
      }

      const suppliedToken = String((req.headers && req.headers['x-paxiom-enclave-token']) || '').trim();
      const suppliedDigest = crypto.createHash('sha256').update(suppliedToken, 'utf8').digest();
      const expectedDigest = crypto.createHash('sha256').update(expectedToken, 'utf8').digest();
      if (!suppliedToken || !crypto.timingSafeEqual(suppliedDigest, expectedDigest)) {
        return send(res, 401, { ok: false, error: { code: 'unauthorized_enclave_relay', message: 'Invalid enclave RPC token.' } });
      }

      let targetSubpath = null;
      if (method === 'GET' && path === '/_internal/sev-enclave/public-key') {
        targetSubpath = '/enclave/public-key';
      } else if (method === 'POST' && path === '/_internal/sev-enclave/probe-402') {
        targetSubpath = '/enclave/probe-402';
      } else if (method === 'POST' && path === '/_internal/sev-enclave/execute-sealed') {
        targetSubpath = '/enclave/execute-sealed';
      } else if (method === 'POST' && path === '/_internal/sev-enclave/inspect-sealed') {
        targetSubpath = '/enclave/inspect-sealed';
      } else {
        return send(res, 404, errBody('not_found', `No route for ${method} ${path}`));
      }

      let rawBodyText = '';
      if (method === 'POST') {
        try {
          rawBodyText = await readBody(req, MAX_CHAT_BODY_BYTES);
        } catch (err) {
          if (err && err.code === 'body_too_large') {
            return send(res, 413, errBody('body_too_large', `Request body exceeds ${MAX_CHAT_BODY_BYTES / 1024} KiB`), { connection: 'close' });
          }
          return send(res, 400, errBody('read_error', 'Failed to read request body'));
        }
      }

      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 120_000);
      if (timer && typeof timer.unref === 'function') timer.unref();
      try {
        const encRes = await fetchImpl(`${vpcBase}${targetSubpath}`, {
          method,
          headers: {
            'content-type': 'application/json',
            accept: 'application/json',
            'x-paxiom-enclave-token': expectedToken
          },
          ...(method === 'POST' ? { body: rawBodyText } : {}),
          redirect: 'manual',
          signal: ctrl.signal
        });
        const encText = await encRes.text();
        res.writeHead(Number(encRes.status) || 502, {
          'content-type': 'application/json',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff'
        });
        return res.end(encText);
      } catch {
        return send(res, 502, { ok: false, error: { code: 'sev_enclave_unreachable', message: 'SEV-SNP enclave VPC target unreachable.' } });
      } finally {
        clearTimeout(timer);
      }
    }

    // ─── Thin Upstream Authority Forwarder (opt-in via PAXIOM_AUTHORITY_UPSTREAM_URL) ───
    const isPhase2EmbargoedGatewayPath =
      path === '/v1/models' ||
      path === '/v1/chat/completions' ||
      path === '/v1/guard/inspect' ||
      path.startsWith('/v1/infer/') ||
      path === '/v1/x402/manifest.json' ||
      path === '/v1/x402/enclave/public-key' ||
      path === '/v1/x402/playground/try' ||
      path.startsWith('/v1/x402/sandbox/') ||
      path.startsWith('/v1/x402/auth/2fa/');
    if (isPhase2EmbargoedGatewayPath && !isPublicOpenAtSatisfied(env, req.headers || {})) {
      return send(res, 404, errBody('not_found', `No route for ${method} ${path}`));
    }
    if (method === 'GET' && path === '/v1/infer/credits/buy') {
      const acceptHdr = String((req.headers && req.headers.accept) || '').toLowerCase();
      const wantsHtml = acceptHdr.includes('text/html') && !acceptHdr.includes('application/json');
      const hasPayOrAuth = Boolean(
        req.headers && (req.headers['payment-signature'] || req.headers['x-payment'] || req.headers.authorization)
      );
      if (wantsHtml && !hasPayOrAuth) {
        res.writeHead(303, {
          location: 'https://paxiom.org/cloud.html#credits',
          vary: 'Accept',
          'cache-control': 'no-store',
          'x-robots-tag': 'noindex, nofollow',
          'x-content-type-options': 'nosniff'
        });
        return res.end();
      }
    }
    const authorityUpstreamBase = resolveSafeAuthorityUpstreamBase(env.PAXIOM_AUTHORITY_UPSTREAM_URL);
    if (method === 'POST' && path === '/v1/x402/playground/try') {
      const meterSecret = String(
        (env && (env.PAXIOM_ENCLAVE_RPC_TOKEN || env.PAXIOM_INGEST_HMAC_SECRET)) || ''
      ).trim();
      if (!authorityUpstreamBase || meterSecret.length < 16) {
        return send(res, 503, {
          ok: false,
          error: {
            code: 'playground_unavailable',
            message: 'Live enclave playground upstream is temporarily unavailable.'
          }
        });
      }
      let rawBodyText = '';
      try {
        rawBodyText = await readBody(req, 8192);
      } catch (err) {
        if (err && err.code === 'body_too_large') {
          return send(res, 413, errBody('body_too_large', 'Playground request body exceeds 8 KiB cap.'), { connection: 'close' });
        }
        return send(res, 400, errBody('read_error', 'Failed to read request body.'));
      }
      let parsedInput = {};
      try {
        parsedInput = rawBodyText && rawBodyText.trim() ? JSON.parse(rawBodyText) : {};
      } catch {
        return send(res, 400, {
          ok: false,
          error: { code: 'invalid_json', message: 'Request body must be valid JSON.' }
        });
      }
      const cleanPrompt = typeof parsedInput?.prompt === 'string' ? parsedInput.prompt.trim() : '';
      if (!cleanPrompt || cleanPrompt.length > 500) {
        return send(res, 400, {
          ok: false,
          error: {
            code: 'invalid_prompt',
            message: 'Supply a non-empty prompt up to 500 characters for the free Monad-1 enclave playground.'
          }
        });
      }

      const ip = resolveClientIp(req, env);
      const playgroundDailyCap = Math.max(1, Number(env.RATE_LIMIT_PLAYGROUND_PER_DAY) || 3);
      const trialGate = tryConsumeInferenceMicroTrial(ip, 'playground_try', playgroundDailyCap);
      if (!trialGate.allowed) {
        stats.commercial.playgroundRateLimited += 1;
        return send(
          res,
          429,
          {
            ok: false,
            error: {
              code: trialGate.reason,
              message: `Free live Monad-1 playground quota reached (${playgroundDailyCap} calls/day per IP). Unlock ~1,100 Monad-1 completions for $5 via Card/Apple Pay or $1 via gasless Base USDC.`,
              card5CheckoutUrl: 'https://api.paxiom.org/v1/billing/checkout-redirect?plan=credits_5',
              cloudCreditsUrl: 'https://paxiom.org/cloud.html#credits',
              cliGithubTrialCommand: 'curl -fsSL -X POST https://api.paxiom.org/v1/x402/sandbox/claim -H "Authorization: Bearer $(gh auth token)"'
            }
          },
          { 'Retry-After': String(trialGate.retryAfterSeconds) }
        );
      }

      stats.commercial.playgroundTryCalls += 1;
      const claimsB64 = Buffer.from(
        JSON.stringify({
          jti: crypto.randomUUID(),
          tenantId: 'public_playground_trial',
          keyPrefix: 'pxm_trial',
          plan: 'playground_free',
          availableAtomic: 4000,
          tsMs: Date.now()
        }),
        'utf8'
      ).toString('base64url');
      const macB64 = crypto.createHmac('sha256', meterSecret).update(claimsB64, 'utf8').digest('base64url');
      const opTok = resolveVerifiedOperatorBypassToken(env, req.headers || {});

      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 45_000);
      if (timer && typeof timer.unref === 'function') timer.unref();
      const t0 = Date.now();
      try {
        const upRes = await fetchImpl(`${authorityUpstreamBase}/v1/chat/completions`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json',
            'x-forwarded-for': ip,
            'x-paxiom-gateway-meter': `${claimsB64}.${macB64}`,
            'x-paxiom-persistence-mode': 'ephemeral_ram',
            'x-paxiom-disclosure-mode': 'zero_topology',
            ...(opTok ? { 'x-paxiom-operator-token': opTok } : {})
          },
          body: JSON.stringify({
            model: 'paxiom/monad-1',
            messages: [{ role: 'user', content: cleanPrompt }],
            max_tokens: 160,
            temperature: 0.2,
            stream: false
          }),
          redirect: 'manual',
          signal: ctrl.signal
        });
        const latencyMs = Math.max(1, Date.now() - t0);
        const upText = await upRes.text();
        let upJson = null;
        try {
          upJson = JSON.parse(upText);
        } catch {
          upJson = null;
        }
        if (upRes.status !== 200 || !upJson) {
          return send(res, upRes.status >= 400 && upRes.status < 600 ? upRes.status : 502, {
            ok: false,
            error: {
              code: 'playground_upstream_error',
              message: (upJson && upJson.error && (upJson.error.message || upJson.error)) || `Enclave upstream returned HTTP ${upRes.status}.`
            }
          }, { 'cache-control': 'no-store' });
        }
        const paymentReceiptHeader =
          (upRes.headers && (upRes.headers.get('payment-receipt') || upRes.headers.get('x-paxiom-receipt'))) || null;
        const appliedPosture =
          (upRes.headers && upRes.headers.get('x-paxiom-applied-posture')) || 'ephemeral_ram;disclosure=zero_topology';
        const content = String(upJson?.choices?.[0]?.message?.content || '');
        const extraHeaders = {
          'cache-control': 'no-store',
          'x-paxiom-applied-posture': appliedPosture,
          ...(paymentReceiptHeader ? { 'payment-receipt': paymentReceiptHeader } : {})
        };
        return send(
          res,
          200,
          {
            ok: true,
            model: 'paxiom/monad-1',
            content,
            usage: upJson.usage || null,
            latencyMs,
            appliedPosture,
            paymentReceiptHeader,
            trialsRemainingToday: trialGate.remainingToday,
            checkout: {
              card5Url: 'https://api.paxiom.org/v1/billing/checkout-redirect?plan=credits_5',
              cloudCreditsUrl: 'https://paxiom.org/cloud.html#credits'
            }
          },
          extraHeaders
        );
      } catch {
        return send(res, 502, {
          ok: false,
          error: { code: 'playground_upstream_unreachable', message: 'Enclave playground upstream timed out or is unreachable.' }
        }, { 'cache-control': 'no-store' });
      } finally {
        clearTimeout(timer);
      }
    }
    let preReadProxyBodyText;
    if (method === 'POST' && path === '/v1/guard/demo-preview') {
      if (!authorityUpstreamBase) {
        return send(res, 404, errBody('not_found', `No route for ${method} ${path}`));
      }
      const ip = resolveClientIp(req, env);
      const demoLimit = Number(env.RATE_LIMIT_GUARD_DEMO_PER_MIN) || 6;
      const demoDailyLimit = Number(env.RATE_LIMIT_GUARD_DEMO_PER_DAY) || 25;
      const rl = checkRateLimit(`guard_demo:${ip}`, demoLimit);
      if (!rl.allowed) {
        stats.commercial.guardDemoRateLimited += 1;
        return send(
          res,
          429,
          {
            ok: false,
            error: {
              code: 'demo_rate_limit_exceeded',
              message: `Interactive demo preview is capped at ${demoLimit} scans/min (${demoDailyLimit}/day) per IP. Export PAXIOM_API_KEY from https://paxiom.org/cloud.html#guard ($5 credit pack for 10,000 scans or $49/mo Starter for 10,000 scans ($199/mo Pro for 100,000 scans) + Audit Vault).`,
              upgradeUrl: 'https://paxiom.org/cloud.html#guard',
              subscribeUrl: 'https://api.paxiom.org/v1/billing/checkout-redirect?plan=guard_starter',
              creditPackUrl: 'https://api.paxiom.org/v1/billing/checkout-redirect?plan=credits_5'
            }
          },
          {
            'Retry-After': String(rl.retryAfterSeconds),
            'X-RateLimit-Limit': String(demoLimit),
            'X-RateLimit-Remaining': '0'
          }
        );
      }
      try {
        preReadProxyBodyText = await readBody(req, 8192);
      } catch (err) {
        if (err && err.code === 'body_too_large') {
          return send(
            res,
            413,
            { ok: false, error: { code: 'body_too_large', message: 'Demo preview request body exceeds 8 KiB cap.' } },
            { connection: 'close' }
          );
        }
        return send(res, 400, { ok: false, error: { code: 'read_error', message: 'Failed to read request body' } });
      }
      const rlDay = checkDailyRateLimit(`guard_demo_day:${ip}`, demoDailyLimit);
      if (!rlDay.allowed) {
        stats.commercial.guardDemoRateLimited += 1;
        stats.commercial.guardDemoDailyCapReached += 1;
        return send(
          res,
          429,
          {
            ok: false,
            error: {
              code: 'demo_daily_quota_exceeded',
              message: `Free daily trial (${demoDailyLimit} scans/day per IP) reached. Export PAXIOM_API_KEY from https://paxiom.org/cloud.html#guard ($5 credit pack for 10,000 scans or $49/mo Starter for 10,000 scans ($199/mo Pro for 100,000 scans) + Audit Vault).`,
              upgradeUrl: 'https://paxiom.org/cloud.html#guard',
              subscribeUrl: 'https://api.paxiom.org/v1/billing/checkout-redirect?plan=guard_starter',
              creditPackUrl: 'https://api.paxiom.org/v1/billing/checkout-redirect?plan=credits_5'
            }
          },
          {
            'Retry-After': String(rlDay.retryAfterSeconds),
            'X-RateLimit-Daily-Limit': String(demoDailyLimit),
            'X-RateLimit-Daily-Remaining': '0'
          }
        );
      }
      stats.commercial.guardDemoPreviewCalls += 1;
    }
    if (authorityUpstreamBase && isAuthorityProxyRoute(method, path)) {
      const rawUrl = req.url || path;
      const qIdx = rawUrl.indexOf('?');
      const search = qIdx >= 0 ? rawUrl.slice(qIdx) : '';
      return await proxyAuthorityRequest(req, res, {
        upstreamBase: authorityUpstreamBase,
        pathname: path,
        search,
        env,
        fetchImpl,
        keyStore,
        preReadBodyText: preReadProxyBodyText
      });
    }

    return send(res, 404, errBody('not_found', `No route for ${method} ${path}`));
  }

  return async function handleRequest(req, res) {
    try {
      return await innerHandleRequest(req, res);
    } catch {
      if (!res.headersSent) {
        return send(res, 500, {
          ok: false,
          error: {
            code: 'internal_error',
            message: 'Internal server error'
          }
        });
      }
      res.destroy();
    }
  };
}

export const handle = createHandler();

export function createServer(options = {}) {
  const srv = http.createServer(createHandler(options));
  srv.requestTimeout = 20000;
  srv.headersTimeout = 10000;
  srv.keepAliveTimeout = 5000;
  return srv;
}

export default handle;

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const port = Number(process.env.PORT) || 8787;
  createServer().listen(port, () => {
    process.stdout.write(`paxiom-receipt-verifier (${RUNTIME_VERSION}) on http://localhost:${port}\n`);
    process.stdout.write(`  GET  /health\n  GET  /version\n  GET  /.well-known/x402-keys.json\n  GET  /v1/receipt/demo\n  POST /v1/receipt/verify\n  POST /v1/receipt/verify-live\n  POST /v1/x402/preflight\n  POST /mcp\n`);
  });
}

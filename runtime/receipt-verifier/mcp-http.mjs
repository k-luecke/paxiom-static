// Stateless Model Context Protocol (MCP) Streamable-HTTP handler for `api.paxiom.org/mcp`.
//
// Implements JSON-RPC 2.0 over HTTP POST per the MCP Streamable-HTTP specification
// (`2025-06-18` / `2025-03-26`, backward-compatible with `2024-11-05`).
//
// Security invariant:
//   - Strictly stateless and zero external dependencies.
//   - Intentionally exposes ONLY read/verify/discovery tools (`verify_receipt`,
//     `explain_receipt`, `get_x402_verifier_info`) over remote HTTP so seller
//     Ed25519 private keys never traverse the network (`issue_receipt` remains
//     exclusively in the local stdio MCP server `@paxiom/receipts`).

import { verifyReceipt, RECEIPT_VERSION } from '../../standards/receipts/v0/src/verify.mjs';
import { explain } from '../../standards/receipts/v0/src/explain.mjs';
import { publicKeyFromPrivateKey } from '../../standards/receipts/v0/src/issue.mjs';
import { verifyTrustAttestationSync } from '../../standards/receipts/v0/src/attestation.mjs';
import {
  DEFAULT_PAXIOM_API_URL,
  resolveSafeApiOrigin,
  submitFraudProof
} from '../../standards/receipts/v0/src/client.mjs';
import crypto from 'node:crypto';
import { lookupSellerRating } from './seller-ratings.mjs';

export const DEFAULT_MCP_HTTP_PROTOCOL_VERSION = '2025-03-26';
export const SUPPORTED_MCP_HTTP_VERSIONS = new Set([
  '2025-06-18',
  '2025-03-26',
  '2024-11-05'
]);
export const MAX_MCP_BATCH_SIZE = 32;
export const MAX_MCP_BATCH_TOOL_CALLS = 8;

export const REMOTE_MCP_SERVER_INFO = Object.freeze({
  name: 'io.github.k-luecke/paxiom-receipts',
  title: 'Paxiom Receipts MCP',
  version: '0.10.0'
});

const TRUST_STATE_ENUM = [
  'verified',
  'valid_signature_only',
  'settlement_claimed_not_checked',
  'unsupported_format',
  'schema_invalid',
  'invalid_signature',
  'unauthorized_issuer',
  'expired',
  'output_hash_mismatch',
  'settlement_failed',
  'proof_invalid',
  'proof_unavailable',
  'error'
];

export const REMOTE_MCP_TOOLS = Object.freeze([
  {
    name: 'verify_receipt',
    title: 'Verify Paxiom Receipt (Structured JSON)',
    description:
      'Validate an Ed25519-signed paxiom.receipt.v0 API delivery receipt (JSON Schema, Ed25519 signature, signer authorization via expectedIssuerPublicKeys / expectedPayTo, JCS or raw SHA-256 output binding, expiry, and settlement trust state) and return structured JSON fields. Use this instead of explain_receipt when automated code branches on valid or trustState; use explain_receipt when presenting human-readable guidance, or get_x402_verifier_info for live on-chain settlement endpoints. Deterministic, offline, and free with no auth: invalid or tampered receipts return isError=false with valid=false and the failing trustState, omitting output caps trustState at valid_signature_only, and omitting trustedVerifierPublicKeys trusts the host counter-attestation key by default.',
    annotations: {
      title: 'Verify Paxiom Receipt (Structured JSON)',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      required: ['receipt'],
      properties: {
        receipt: {
          type: 'object',
          description: 'Parsed paxiom.receipt.v0 JSON envelope (decoded from Payment-Receipt or X-Paxiom-Receipt HTTP header).'
        },
        output: {
          description: 'Optional delivered HTTP response payload (JSON value for jcs-sha256, or UTF-8 string for raw-sha256); required to reach trustState="verified".'
        },
        expectedIssuerPublicKeys: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional pinned base64 Ed25519 seller public keys (e.g. from /.well-known/x402-keys.json). Mismatch returns trustState="unauthorized_issuer".'
        },
        expectedPayTo: {
          type: 'string',
          description: 'Optional expected seller payTo address from the 402 quote. Mismatch returns trustState="unauthorized_issuer".'
        },
        trustedVerifierPublicKeys: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional canonical base64 32-byte Ed25519 public keys trusted to assert settlement.checkedByVerifier=true (defaults to the host key).'
        },
        trustedPaxiomPublicKeys: {
          type: 'array',
          items: { type: 'string' },
          description: 'Backward-compatible alias for trustedVerifierPublicKeys.'
        }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['valid', 'trustState', 'checks', 'receiptHash', 'summary'],
      properties: {
        valid: {
          type: 'boolean',
          description: 'True only when trustState is "verified" (valid signature, authorized signer if pinned, matching outputHash, non-expired, and confirmed or verify_only settlement).'
        },
        trustState: {
          type: 'string',
          enum: TRUST_STATE_ENUM,
          description: 'Machine-readable verification outcome classification.'
        },
        checks: {
          type: 'object',
          required: ['schema', 'signature', 'issuerAuthorization', 'outputHash', 'requestBinding', 'paymentBinding', 'settlement', 'proof'],
          properties: {
            schema: { type: 'string', description: 'Draft-07 schema check status (pass, fail, not_checked).' },
            signature: { type: 'string', description: 'Ed25519 signature and keyId consistency status (pass, fail, not_checked).' },
            issuerAuthorization: { type: 'string', description: 'Seller key / payTo authorization status (pass, fail, unpinned, not_checked).' },
            outputHash: { type: 'string', description: 'JCS or raw SHA-256 payload hash check (pass, fail, not_provided, not_checked, error).' },
            requestBinding: { type: 'string', description: 'Request method and resource binding check (pass, not_checked).' },
            paymentBinding: { type: 'string', description: 'Payment metadata binding check (pass, not_checked).' },
            settlement: { type: 'string', description: 'Reported settlement state from the receipt payload.' },
            proof: { type: 'string', description: 'Evidence array status summary (provided, not_provided, invalid, unavailable).' }
          },
          description: 'Per-stage cryptographic and structural check statuses.'
        },
        receiptHash: {
          type: ['string', 'null'],
          description: 'Hex SHA-256 digest of the canonical signing input, or null if schema validation failed.'
        },
        summary: {
          type: 'string',
          description: 'One-sentence diagnostic summary of the verification outcome.'
        }
      }
    }
  },
  {
    name: 'explain_receipt',
    title: 'Format Human-Readable Receipt Explanation',
    description:
      'Format a plain-text trust breakdown and next-action remediation checklist for an Ed25519-signed paxiom.receipt.v0 API delivery receipt. Use this instead of verify_receipt when displaying a readable verdict to a user or operator; use verify_receipt when code needs raw check fields for programmatic gating, or get_x402_verifier_info to discover live Base USDC settlement endpoints. Runs deterministically offline for free with no auth: tampered, unauthorized, expired, or unconfirmed receipts return isError=false with an actionable diagnostic explanation rather than throwing, and omitting trustedVerifierPublicKeys trusts the host counter-attestation key by default. Pass output with the delivered HTTP response body to check SHA-256 payload binding (omitting output caps trustState at valid_signature_only).',
    annotations: {
      title: 'Format Human-Readable Receipt Explanation',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      required: ['receipt'],
      properties: {
        receipt: {
          type: 'object',
          description: 'Parsed paxiom.receipt.v0 JSON envelope (decoded from Payment-Receipt or X-Paxiom-Receipt HTTP header).'
        },
        output: {
          description: 'Optional delivered HTTP response payload; pass whenever available so SHA-256 payload binding is evaluated alongside the Ed25519 signature.'
        },
        expectedIssuerPublicKeys: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional pinned base64 Ed25519 seller public keys (e.g. from /.well-known/x402-keys.json).'
        },
        expectedPayTo: {
          type: 'string',
          description: 'Optional expected seller payTo address from the 402 quote.'
        },
        trustedVerifierPublicKeys: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional canonical base64 32-byte Ed25519 public keys trusted to assert settlement.checkedByVerifier=true (defaults to the host key).'
        },
        trustedPaxiomPublicKeys: {
          type: 'array',
          items: { type: 'string' },
          description: 'Backward-compatible alias for trustedVerifierPublicKeys.'
        }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['explanation', 'valid', 'trustState', 'receiptHash'],
      properties: {
        explanation: {
          type: 'string',
          description: 'Multi-line human-readable trust breakdown, failed/skipped check details, and next-step remediation guidance.'
        },
        valid: {
          type: 'boolean',
          description: 'True only when trustState reaches "verified".'
        },
        trustState: {
          type: 'string',
          enum: TRUST_STATE_ENUM,
          description: 'Underlying verification state explained in the report.'
        },
        receiptHash: {
          type: ['string', 'null'],
          description: 'Hex SHA-256 digest of the canonical signing input, or null when schema validation failed.'
        }
      }
    }
  },
  {
    name: 'get_x402_verifier_info',
    title: 'Get Paxiom x402 Verifier & Preflight Metadata',
    description:
      'Retrieve Paxiom Receipt Verifier reference service discovery metadata, published Ed25519 counter-attestation public keys (/.well-known/x402-keys.json), and free rate-limited public HTTP endpoints for offline verification, live Base USDC settlement verification (/v1/receipt/verify-live), and pre-payment seller safety preflight (/v1/x402/preflight). Stateless, read-only, and free with no authentication required.',
    annotations: {
      title: 'Get Paxiom x402 Verifier & Preflight Metadata',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      properties: {}
    },
    outputSchema: {
      type: 'object',
      required: ['service', 'receiptVersion', 'baseUrl', 'mcpEndpoint', 'npmPackage', 'trustedPaxiomKeys', 'freeEndpoints', 'paidX402Endpoints'],
      properties: {
        service: { type: 'string', description: 'Canonical verifier service identifier ("paxiom-receipt-verifier").' },
        receiptVersion: { type: 'string', description: 'Supported receipt schema version ("paxiom.receipt.v0").' },
        baseUrl: { type: 'string', description: 'HTTPS origin of the verifier API.' },
        mcpEndpoint: { type: 'string', description: 'Streamable-HTTP MCP endpoint URL.' },
        npmPackage: {
          type: 'object',
          description: 'Local zero-dependency npm SDK and stdio MCP package details (@paxiom/receipts).'
        },
        trustedPaxiomKeys: {
          type: 'array',
          description: 'Published Ed25519 counter-attestation public keys ({ keyId, algorithm, publicKey }).'
        },
        freeEndpoints: {
          type: 'object',
          description: 'Unauthenticated free HTTP routes for offline verification, live settlement verification, seller preflight, and .well-known key discovery.'
        },
        paidX402Endpoints: {
          type: ['object', 'null'],
          description: 'Null on the free public reference verifier (or custom x402 gate descriptor if enabled on a self-hosted instance).'
        }
      }
    }
  },
  {
    name: 'verify_trust_attestation',
    title: 'Verify Paxiom Rolling Trust Attestation (Offline)',
    description:
      'Verify a short-lived Ed25519 paxiom.attestation.v0 Rolling Trust Attestation badge offline (JSON Schema, trustedAttesterPublicKeys root key pinning, bounded TTL and expiry, canonical https:// expectedOrigin and expectedPayTo binding, CAIP-2 network membership, and RFC 8032 Ed25519 signature over canonical JCS). Deterministic, sub-millisecond, and free.',
    annotations: {
      title: 'Verify Paxiom Rolling Trust Attestation (Offline)',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      required: ['attestation'],
      properties: {
        attestation: {
          description:
            'Base64/base64url attestation token string (from X-Paxiom-Attestation, Payment-Required extensions["delivery-receipt"].attestation, or MPP paxiom_attestation) or parsed paxiom.attestation.v0 JSON object.'
        },
        expectedOrigin: {
          type: 'string',
          description: 'Optional expected canonical https:// seller origin (e.g. "https://api.seller.example").'
        },
        expectedPayTo: {
          type: 'string',
          description: 'Optional expected seller payTo address from the 402 quote.'
        },
        expectedNetwork: {
          type: 'string',
          description: 'Optional expected CAIP-2 network identifier (e.g. "eip155:8453").'
        },
        trustedAttesterPublicKeys: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional canonical 32-byte base64 Ed25519 Certificate Authority public keys (defaults to PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS).'
        },
        allowLoopbackHttp: {
          type: 'boolean',
          description: 'Allow loopback http:// origins for local testing.'
        },
        nowMs: {
          type: 'number',
          description: 'Optional UNIX timestamp in milliseconds for deterministic expiry evaluation.'
        }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['valid', 'code', 'reason', 'attestation'],
      properties: {
        valid: { type: 'boolean', description: 'True when the Ed25519 signature, schema, TTL, and all expected bindings pass.' },
        code: { type: 'string', description: 'Verification outcome code ("verified" or machine-readable rejection reason).' },
        reason: { type: 'string', description: 'Human-readable diagnostic summary.' },
        attestation: { type: ['object', 'null'], description: 'Decoded paxiom.attestation.v0 object when structurally valid, or null.' }
      }
    }
  },
  {
    name: 'check_seller_reputation',
    title: 'Check Seller Reputation & Trust Tier',
    description:
      'Look up public authority-attested seller reputation summary signals (tier, organicScore, fulfillmentBps, verifiedDeliveries30d, uniquePayers30d, bondedMaxPerCallAtomic) and active paxiom.attestation.v0 status for an x402 or MPP seller origin before authorizing payment.',
    annotations: {
      title: 'Check Seller Reputation & Trust Tier',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true
    },
    inputSchema: {
      type: 'object',
      required: ['origin'],
      properties: {
        origin: {
          type: 'string',
          description: 'Target https:// seller origin (or URL, normalized to origin) to inspect.'
        }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'status', 'origin'],
      properties: {
        ok: { type: 'boolean', description: 'True when the reputation lookup succeeded with HTTP 200.' },
        status: { type: 'number', description: 'HTTP status returned by the reputation endpoint.' },
        origin: { type: 'string', description: 'Normalized seller origin queried.' },
        reputation: { type: ['object', 'null'], description: 'Reputation & attestation metrics returned by the Paxiom authority.' }
      }
    }
  },
  {
    name: 'submit_fraud_proof',
    title: 'Submit Delivery Fraud Proof & Claim Bonded Refund',
    description:
      'Submit a cryptographic delivery fraud proof (seller-signed paxiom.receipt.v0 envelope, observedBodyBase64 / observedOutput, optional paxiom.witness.v0 witnessToken from POST /v1/witness/relay, and optional Gate 2 FraudEvidenceRecord) for an x402 or MPP seller origin to record reputation slashing (or a 202 unwitnessed dispute) and request a payer-bound EIP-712 RefundVoucherV0 redeemable on-chain for USDC.',
    annotations: {
      title: 'Submit Delivery Fraud Proof & Claim Bonded Refund',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    },
    inputSchema: {
      type: 'object',
      required: ['origin', 'receipt'],
      properties: {
        origin: {
          type: 'string',
          description: 'Canonical https:// seller origin (or loopback http:// origin in local tests) that issued the fraudulent receipt.'
        },
        receipt: {
          type: 'object',
          description: 'Seller-signed paxiom.receipt.v0 JSON receipt envelope.'
        },
        observedOutput: {
          description: 'Optional delivered JSON or text output proving output_hash_mismatch or content violation.'
        },
        observedBodyBase64: {
          type: 'string',
          description: 'Optional RFC 4648 base64-encoded raw HTTP response body bytes observed from the seller.'
        },
        witnessToken: {
          description: 'Optional unpadded base64url paxiom.witness.v0 token string (or decoded witness object) from POST /v1/witness/relay authenticating the observed response bytes.'
        },
        buyerRecipient: {
          type: 'string',
          description: 'Optional 0x buyer wallet address (must match receipt.payload.payment.payer when provided; omit to default to receipt.payload.payment.payer).'
        },
        fraudEvidence: {
          type: 'object',
          description: 'Optional structured FraudEvidenceRecord emitted by @paxiom/receipts/guard evaluateDeliveryArbiter.'
        }
      }
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'status', 'slashed', 'refundVoucher'],
      properties: {
        ok: { type: 'boolean', description: 'True when the fraud proof submission succeeded with HTTP 2xx.' },
        status: { type: 'number', description: 'HTTP status returned by /v1/reputation/fraud-proof (200 or 202).' },
        slashed: { type: 'boolean', description: 'True when the seller bond or reputation was slashed.' },
        disputeRecorded: { type: 'boolean', description: 'True when an unwitnessed output mismatch was recorded as a 202 dispute without slashing.' },
        refundVoucher: { type: ['object', 'null'], description: 'Signed refund voucher if issued for a bonded seller, or null.' },
        reputation: { type: ['object', 'null'], description: 'Updated seller reputation summary, or null.' }
      }
    }
  }
]);

function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

function isValidJsonRpcId(id) {
  return id === null || typeof id === 'string' || (typeof id === 'number' && Number.isFinite(id));
}

function isFlagEnabled(val) {
  return val === 'true' || val === '1';
}

function resolveHostPaxiomPublicKey(env = {}) {
  const pem = env.PAXIOM_SIGNING_PRIVATE_KEY_PEM;
  if (!pem) return null;
  try {
    return {
      keyId: env.PAXIOM_SIGNING_KEY_ID || 'paxiom-live-verifier-001',
      publicKey: publicKeyFromPrivateKey(pem)
    };
  } catch {
    return null;
  }
}

function resolveHostWitnessPublicKey(env = {}) {
  const pem = env.PAXIOM_WITNESS_SIGNING_KEY_PEM;
  if (!pem) return null;
  try {
    const keyId =
      typeof env.PAXIOM_WITNESS_KEY_ID === 'string' && env.PAXIOM_WITNESS_KEY_ID.trim()
        ? env.PAXIOM_WITNESS_KEY_ID.trim()
        : 'paxiom-witness-key-1';
    return {
      keyId,
      publicKey: publicKeyFromPrivateKey(pem)
    };
  } catch {
    return null;
  }
}

function resolveTrustedVpcAuthorityOrigin(rawUrl) {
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

function resolveRemoteAuthorityApiOrigin(env = {}) {
  const vpcUpstream = resolveTrustedVpcAuthorityOrigin(env && env.PAXIOM_AUTHORITY_UPSTREAM_URL);
  if (vpcUpstream) return vpcUpstream;
  for (const candidate of [env.PAXIOM_AUTHORITY_UPSTREAM_URL, env.PAXIOM_API_URL, DEFAULT_PAXIOM_API_URL]) {
    if (typeof candidate === 'string' && candidate.trim()) {
      try {
        return resolveSafeApiOrigin(candidate.trim());
      } catch {
        // try next configured fallback
      }
    }
  }
  return DEFAULT_PAXIOM_API_URL;
}

const REMOTE_MCP_UPSTREAM_TIMEOUT_MS = 15000;
const REMOTE_MCP_CHAT_TIMEOUT_MS = 120000;
const MAX_REMOTE_MCP_UPSTREAM_BYTES = 1024 * 1024;

function isPrivateVpcHttpOrigin(originStr) {
  return Boolean(
    typeof originStr === 'string' &&
    /^http:\/\/(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})(?::\d+)?(?:\/|$)/i.test(originStr)
  );
}

async function readBoundedResponseText(res, maxBytes, label) {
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
        try { await reader.cancel(); } catch { /* ignore */ }
        throw new Error(`${label} response exceeded ${maxBytes} bytes`);
      }
      chunks.push(buf);
    }
    return Buffer.concat(chunks).toString('utf8');
  }
  if (typeof res.text === 'function') {
    const txt = await res.text();
    if (Buffer.byteLength(txt, 'utf8') > maxBytes) {
      throw new Error(`${label} response exceeded ${maxBytes} bytes`);
    }
    return txt;
  }
  return '';
}

async function queryRemoteSellerReputation(rawSellerOrigin, { baseUrl, apiKey, clientIp, fetchImpl } = {}) {
  const apiOrigin = resolveTrustedVpcAuthorityOrigin(baseUrl) || resolveSafeApiOrigin(baseUrl || DEFAULT_PAXIOM_API_URL);
  const sellerOrigin = resolveSafeApiOrigin(rawSellerOrigin).toLowerCase();
  const effectiveFetch = fetchImpl || globalThis.fetch;
  if (typeof effectiveFetch !== 'function') {
    throw new TypeError('No fetch implementation available');
  }

  const headers = { accept: 'application/json' };
  if (apiKey !== undefined && apiKey !== null && String(apiKey).trim() !== '') {
    headers['x-api-key'] = String(apiKey).trim();
  }
  if (clientIp && String(clientIp).trim()) {
    headers['x-forwarded-for'] = String(clientIp).trim();
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REMOTE_MCP_UPSTREAM_TIMEOUT_MS);
  if (timer && typeof timer.unref === 'function') timer.unref();
  let status = 0;
  let bodyText = '';
  try {
    const res = await effectiveFetch(
      `${apiOrigin}/v1/reputation?origin=${encodeURIComponent(sellerOrigin)}`,
      {
        method: 'GET',
        headers,
        redirect: 'manual',
        signal: controller.signal
      }
    );
    if (res.status >= 300 && res.status < 400) {
      throw new Error(`Refusing HTTP ${res.status} redirect from reputation endpoint`);
    }
    status = Number(res.status) || 0;
    bodyText = await readBoundedResponseText(res, MAX_REMOTE_MCP_UPSTREAM_BYTES, 'Reputation');
  } finally {
    clearTimeout(timer);
  }

  let bodyJson = null;
  try {
    bodyJson = bodyText ? JSON.parse(bodyText) : null;
  } catch {
    bodyJson = null;
  }

  if (status < 200 || status >= 300 || !bodyJson || typeof bodyJson !== 'object' || Array.isArray(bodyJson)) {
    return {
      ok: false,
      status,
      origin: sellerOrigin,
      error: (bodyJson && bodyJson.error) || { code: 'reputation_http_error', message: `HTTP ${status}` },
      reputation: null
    };
  }

  const repSummary =
    bodyJson.reputation && typeof bodyJson.reputation === 'object' && !Array.isArray(bodyJson.reputation)
      ? bodyJson.reputation
      : bodyJson;

  return {
    ...repSummary,
    ...bodyJson,
    ok: true,
    status,
    origin:
      (typeof repSummary.origin === 'string' && repSummary.origin) ||
      (typeof bodyJson.origin === 'string' && bodyJson.origin) ||
      sellerOrigin,
    reputation: repSummary
  };
}

async function submitVpcFraudProofDirect(
  fraudPayload,
  { vpcOrigin, apiKey, clientIp, fetchImpl } = {}
) {
  const sellerOrigin = resolveSafeApiOrigin(fraudPayload.origin).toLowerCase();
  const effectiveFetch = fetchImpl || globalThis.fetch;
  if (typeof effectiveFetch !== 'function') {
    throw new TypeError('No fetch implementation available');
  }
  const headers = {
    'content-type': 'application/json',
    accept: 'application/json'
  };
  if (apiKey !== undefined && apiKey !== null && String(apiKey).trim() !== '') {
    headers['x-api-key'] = String(apiKey).trim();
  }
  if (clientIp && String(clientIp).trim()) {
    headers['x-forwarded-for'] = String(clientIp).trim();
  }
  const bodyObj = {
    ...fraudPayload,
    origin: sellerOrigin
  };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REMOTE_MCP_UPSTREAM_TIMEOUT_MS);
  if (timer && typeof timer.unref === 'function') timer.unref();
  let status = 0;
  let bodyText = '';
  try {
    const res = await effectiveFetch(`${vpcOrigin}/v1/reputation/fraud-proof`, {
      method: 'POST',
      headers,
      body: JSON.stringify(bodyObj),
      redirect: 'manual',
      signal: controller.signal
    });
    if (res.status >= 300 && res.status < 400) {
      throw new Error(`Refusing HTTP ${res.status} redirect from fraud-proof endpoint`);
    }
    status = Number(res.status) || 0;
    bodyText = await readBoundedResponseText(res, MAX_REMOTE_MCP_UPSTREAM_BYTES, 'Fraud proof');
  } finally {
    clearTimeout(timer);
  }

  let bodyJson = null;
  try {
    bodyJson = bodyText ? JSON.parse(bodyText) : null;
  } catch {
    bodyJson = null;
  }

  const isObj = Boolean(bodyJson && typeof bodyJson === 'object' && !Array.isArray(bodyJson));
  if (status < 200 || status >= 300 || !isObj) {
    return {
      ...(isObj ? bodyJson : {}),
      ok: false,
      status,
      slashed: false,
      refundVoucher: null,
      reputation: (isObj && bodyJson.reputation) || null,
      error: (isObj && bodyJson.error) || { code: 'fraud_proof_http_error', message: `HTTP ${status}` }
    };
  }

  return {
    ...bodyJson,
    ok: bodyJson.ok !== false,
    status,
    slashed: Boolean(bodyJson.slashed),
    ...(status === 202 || bodyJson.disputeRecorded !== undefined
      ? { disputeRecorded: Boolean(bodyJson.disputeRecorded ?? (status === 202)) }
      : {}),
    refundVoucher: bodyJson.refundVoucher ?? null,
    reputation: bodyJson.reputation ?? null
  };
}

export function buildVerifierDiscoveryPayload(env = {}) {
  const liveEnabled = isFlagEnabled(env.LIVE_VERIFY_ENABLED) || isFlagEnabled(env.X402_ENABLED);
  const x402Enabled = isFlagEnabled(env.X402_ENABLED);
  const hostKey = resolveHostPaxiomPublicKey(env);
  const witnessKey = resolveHostWitnessPublicKey(env);
  const verifyLiveResource = env.X402_RESOURCE_URL || 'https://api.paxiom.org/v1/receipt/verify-live';
  const preflightResource = env.X402_PREFLIGHT_RESOURCE_URL || 'https://api.paxiom.org/v1/x402/preflight';
  let baseUrl = 'https://api.paxiom.org';
  try {
    baseUrl = new URL(verifyLiveResource).origin;
  } catch {
    // keep default origin if X402_RESOURCE_URL is not a valid absolute URL
  }

  return {
    service: 'paxiom-receipt-verifier',
    receiptVersion: RECEIPT_VERSION,
    baseUrl,
    mcpEndpoint: `${baseUrl}/mcp`,
    npmPackage: {
      name: '@paxiom/receipts',
      version: REMOTE_MCP_SERVER_INFO.version,
      localStdioMcpCommand: 'npx --yes --package=@paxiom/receipts paxiom-receipt-mcp',
      note: 'Use local @paxiom/receipts middleware or stdio MCP for issue_receipt so seller private keys never leave your host.'
    },
    trustedPaxiomKeys: hostKey
      ? [{ keyId: hostKey.keyId, algorithm: 'ed25519', publicKey: hostKey.publicKey }]
      : [],
    trustedWitnessKeys: witnessKey
      ? [{ keyId: witnessKey.keyId, algorithm: 'ed25519', purpose: 'delivery-witness', publicKey: witnessKey.publicKey }]
      : [],
    freeEndpoints: {
      offlineVerify: `${baseUrl}/v1/receipt/verify`,
      demoFixture: `${baseUrl}/v1/receipt/demo`,
      x402Keys: `${baseUrl}/.well-known/x402-keys.json`,
      paxiomKeys: `${baseUrl}/.well-known/paxiom-keys.json`,
      ...(witnessKey ? { deliveryWitnessRelay: `${baseUrl}/v1/witness/relay` } : {}),
      ...(liveEnabled && !x402Enabled
        ? {
            liveOnchainVerify: verifyLiveResource,
            x402SellerPreflight: preflightResource
          }
        : {})
    },
    paidX402Endpoints: liveEnabled && x402Enabled
      ? {
          x402Enabled,
          network: env.X402_NETWORK || 'eip155:8453',
          asset: 'USDC',
          payTo: env.X402_PAY_TO || null,
          facilitatorUrl: env.X402_FACILITATOR_URL || 'https://facilitator.payai.network',
          routes: [
            {
              method: 'POST',
              url: verifyLiveResource,
              priceAtomic: String(env.X402_PRICE_ATOMIC || '2000'),
              purpose: 'Confirm Base / Base Sepolia USDC Transfer log on-chain and emit Ed25519 counter-attested Payment-Receipt.'
            },
            {
              method: 'POST',
              url: preflightResource,
              priceAtomic: String(env.X402_PREFLIGHT_PRICE_ATOMIC || '10000'),
              purpose: 'SSRF-hardened pre-payment x402 seller readiness scan.'
            }
          ]
        }
      : null
  };
}

export function parsePublicOpenAtMs(rawVal) {
  const clean = String(rawVal ?? '').trim();
  if (!clean) return null;
  if (/^[0-9]+$/.test(clean)) {
    const num = Number(clean);
    if (!Number.isFinite(num) || num <= 0) return null;
    return num < 1e11 ? num * 1000 : num;
  }
  const parsed = Date.parse(clean);
  return Number.isFinite(parsed) ? parsed : null;
}

export function resolveVerifiedOperatorBypassToken(env = {}, reqHeaders = {}) {
  const supplied = String(
    (reqHeaders && (reqHeaders['x-paxiom-operator-token'] || reqHeaders['X-Paxiom-Operator-Token'])) || ''
  ).trim();
  const expected = String((env && env.PAXIOM_OPERATOR_BYPASS_TOKEN) || '').trim();
  if (!supplied || !expected) return '';
  const supDigest = crypto.createHash('sha256').update(supplied, 'utf8').digest();
  const expDigest = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return crypto.timingSafeEqual(supDigest, expDigest) ? supplied : '';
}

export function isPublicOpenAtSatisfied(env = {}, reqHeaders = {}, nowMs = Date.now()) {
  const openAtMs = parsePublicOpenAtMs(env.PAXIOM_PUBLIC_OPEN_AT);
  if (openAtMs === null || nowMs >= openAtMs) return true;
  return Boolean(resolveVerifiedOperatorBypassToken(env, reqHeaders));
}

export function isPublicInferenceLive(env = {}, reqHeaders = {}, nowMs = Date.now()) {
  const flag = String(env.PAXIOM_PUBLIC_INFERENCE_DISCOVERY_ENABLED || '').trim().toLowerCase();
  if (flag !== '1' && flag !== 'true' && flag !== 'yes') return false;
  return isPublicOpenAtSatisfied(env, reqHeaders, nowMs);
}

export const PUBLIC_INFERENCE_MCP_TOOLS = Object.freeze([
  {
    name: 'list_verified_compute_models',
    title: 'List Verified Compute Models & Pricing (Monad-1 & SEV-SNP)',
    description:
      'Discover OpenAI-compatible models on https://api.paxiom.org/v1/chat/completions (including paxiom/monad-1 verified reasoning and open-weight execution inside AMD SEV-SNP confidential silicon), per-token Base Mainnet USDC pricing, 1-click MetaMask credit pack checkout (https://paxiom.org/cloud.html), and Ed25519 paxiom.receipt.v0 delivery guarantees.',
    annotations: {
      title: 'List Verified Compute Models & Pricing',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {}
    }
  },
  {
    name: 'execute_verified_chat_completion',
    title: 'Execute Verified OpenAI-Compatible Chat Completion',
    description:
      'Call Paxiom verified compute (POST /v1/chat/completions, default model paxiom/monad-1) using either a prepaid bearer credit pack token (apiKey) or an x402 Base Mainnet USDC EIP-3009 header (paymentSignature). If neither credential is provided, returns the live x402 v2 PAYMENT-REQUIRED challenge ($0.0008 entry quote) and 1-click MetaMask / CLI credit-pack minting instructions.',
    annotations: {
      title: 'Execute Verified Chat Completion',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true
    },
    inputSchema: {
      type: 'object',
      required: ['messages'],
      additionalProperties: false,
      properties: {
        model: {
          type: 'string',
          default: 'paxiom/monad-1',
          description: 'Model ID from list_verified_compute_models (e.g. paxiom/monad-1).'
        },
        messages: {
          type: 'array',
          minItems: 1,
          description: 'OpenAI-compatible chat messages array ([{ role: "user", content: "..." }]).',
          items: {
            type: 'object',
            required: ['role', 'content'],
            properties: {
              role: { type: 'string' },
              content: { type: 'string' }
            }
          }
        },
        apiKey: {
          type: 'string',
          description: 'Optional prepaid OPENAI_API_KEY bearer credit token minted on https://paxiom.org/cloud.html or via npx -y @paxiom/x402-guard buy-credits.'
        },
        paymentSignature: {
          type: 'string',
          description: 'Optional base64-encoded x402 v2 EIP-3009 Base Mainnet USDC PAYMENT-SIGNATURE header.'
        },
        max_tokens: {
          type: 'integer',
          default: 512
        },
        temperature: {
          type: 'number',
          default: 0.2
        }
      }
    }
  },
  {
    name: 'inspect_prompt_injection',
    title: 'Inspect Prompt Injection & Tool-Call Confinement (AMD SEV-SNP)',
    description:
      'Scan untrusted external content (webpages, emails, RAG documents, MCP outputs) and proposed tool_calls inside Paxiom AMD SEV-SNP encrypted RAM without handing over upstream Anthropic/OpenAI keys. Detects embedded instruction overrides, Unicode Tag/bidi smuggling, markdown exfiltration beacons, causal parameter tainting, SSRF, and 10^18 decimal scale bombs, returning CLEAN/BLOCKED/SANITIZED + sanitizedContext + an Ed25519 paxiom.receipt.v0 clearance signature ($0.0005/scan via apiKey or $0.001 via x402 Base USDC).',
    annotations: {
      title: 'Inspect Prompt Injection & Tool-Call Confinement',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        trustedIntent: {
          type: 'string',
          description: 'Original trusted user or system instruction establishing authorized intent, recipients, and domains.'
        },
        untrustedContext: {
          type: 'string',
          description: 'Untrusted external data (scraped webpage, incoming email, PDF, GitHub issue, RAG chunk, or tool output) to scan and sanitize.'
        },
        proposedToolCalls: {
          type: 'array',
          description: 'Optional proposed tool calls ([{ name: "transfer_usdc", arguments: { ... } }]) to verify for causal taint confinement before execution.',
          items: { type: 'object' }
        },
        policy: {
          type: 'object',
          description: 'Optional confinement policy ({ mode: "EXECUTE" | "READ_ONLY", allowedRecipients: [...], allowedDomains: [...], sanitizeOnly: false }).'
        },
        apiKey: {
          type: 'string',
          description: 'Optional Paxiom API key (pxm_live_... from Card/Apple Pay or Guard subscription, or Base USDC credit token from https://paxiom.org/cloud.html).'
        },
        paymentSignature: {
          type: 'string',
          description: 'Optional base64-encoded x402 v2 EIP-3009 Base Mainnet USDC PAYMENT-SIGNATURE header ($0.001).'
        }
      }
    }
  }
]);

export function getActiveRemoteMcpTools(env = {}, reqHeaders = {}, nowMs = Date.now()) {
  if (isPublicInferenceLive(env, reqHeaders, nowMs)) {
    return [...REMOTE_MCP_TOOLS, ...PUBLIC_INFERENCE_MCP_TOOLS];
  }
  return REMOTE_MCP_TOOLS;
}

export function buildMcpServerCard(env = {}, reqHeaders = {}, nowMs = Date.now()) {
  const verifyLiveResource = env.X402_RESOURCE_URL || 'https://api.paxiom.org/v1/receipt/verify-live';
  let baseUrl = 'https://api.paxiom.org';
  try {
    baseUrl = new URL(verifyLiveResource).origin;
  } catch {
    baseUrl = 'https://api.paxiom.org';
  }
  const activeTools = getActiveRemoteMcpTools(env, reqHeaders, nowMs);
  const inferLive = isPublicInferenceLive(env, reqHeaders, nowMs);
  return {
    name: REMOTE_MCP_SERVER_INFO.name,
    title: REMOTE_MCP_SERVER_INFO.title,
    version: REMOTE_MCP_SERVER_INFO.version,
    description: inferLive
      ? 'Verify Ed25519 proof-bound delivery receipts (paxiom.receipt.v0), check empirical x402 seller reputation, and execute verified OpenAI-compatible compute (paxiom/monad-1 & AMD SEV-SNP) settled in Base Mainnet USDC.'
      : 'Verify and explain Ed25519 proof-bound delivery receipts (paxiom.receipt.v0) for x402 APIs, and discover free public Base USDC settlement & preflight reference endpoints.',
    websiteUrl: inferLive ? 'https://paxiom.org/benchmarks.html' : 'https://paxiom.org/receipts.html',
    transport: {
      type: 'streamable-http',
      url: `${baseUrl}/mcp`
    },
    protocolVersion: DEFAULT_MCP_HTTP_PROTOCOL_VERSION,
    supportedProtocolVersions: Array.from(SUPPORTED_MCP_HTTP_VERSIONS),
    stateless: true,
    tools: activeTools.map((t) => ({ name: t.name, description: t.description }))
  };
}

export function handleRemoteMcpMessage(msg, env = {}, onMcpEvent = null, runtimeOpts = {}) {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0') {
    const rawId = msg && typeof msg === 'object' && !Array.isArray(msg) && Object.hasOwn(msg, 'id') ? msg.id : null;
    return jsonRpcError(isValidJsonRpcId(rawId) ? rawId : null, -32600, 'Invalid JSON-RPC 2.0 request');
  }

  if (Object.hasOwn(msg, 'id') && !isValidJsonRpcId(msg.id)) {
    return jsonRpcError(null, -32600, 'Invalid JSON-RPC 2.0 id: must be string, finite number, or null');
  }

  if (!Object.hasOwn(msg, 'method')) {
    if (Object.hasOwn(msg, 'result') || Object.hasOwn(msg, 'error')) {
      return null;
    }
    return jsonRpcError(Object.hasOwn(msg, 'id') ? msg.id : null, -32600, 'Invalid JSON-RPC 2.0 request');
  }

  if (typeof msg.method !== 'string') {
    return jsonRpcError(Object.hasOwn(msg, 'id') ? msg.id : null, -32600, 'Invalid JSON-RPC 2.0 method');
  }

  if (!Object.hasOwn(msg, 'id')) {
    return null;
  }

  if (typeof onMcpEvent === 'function') onMcpEvent({ kind: 'jsonrpc' });
  const { id, method } = msg;
  const params = msg.params && typeof msg.params === 'object' ? msg.params : {};

  if (method === 'initialize') {
    const requestedVersion = typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
    const negotiatedVersion = SUPPORTED_MCP_HTTP_VERSIONS.has(requestedVersion)
      ? requestedVersion
      : DEFAULT_MCP_HTTP_PROTOCOL_VERSION;
    return jsonRpcResult(id, {
      protocolVersion: negotiatedVersion,
      capabilities: {
        tools: { listChanged: false }
      },
      serverInfo: REMOTE_MCP_SERVER_INFO,
      instructions:
        'Use verify_receipt or explain_receipt to check paxiom.receipt.v0 cryptographic delivery receipts offline for free. Use get_x402_verifier_info to inspect published verifier keys and free rate-limited live Base USDC settlement and pre-payment seller preflight reference endpoints.'
    });
  }

  if (method === 'ping') {
    return jsonRpcResult(id, {});
  }

  if (method === 'tools/list') {
    return jsonRpcResult(id, {
      tools: getActiveRemoteMcpTools(env, runtimeOpts.reqHeaders || {}, runtimeOpts.nowMs || Date.now())
    });
  }

  if (method === 'prompts/list') {
    return jsonRpcResult(id, { prompts: [] });
  }

  if (method === 'resources/list') {
    return jsonRpcResult(id, { resources: [] });
  }

  if (method === 'tools/call') {
    const toolName = params.name;
    const args = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};

    const inferLiveNow = isPublicInferenceLive(env, runtimeOpts.reqHeaders || {}, runtimeOpts.nowMs || Date.now());
    if (
      typeof onMcpEvent === 'function' &&
      (toolName === 'verify_receipt' ||
        toolName === 'explain_receipt' ||
        toolName === 'get_x402_verifier_info' ||
        toolName === 'verify_trust_attestation' ||
        toolName === 'check_seller_reputation' ||
        toolName === 'submit_fraud_proof' ||
        (inferLiveNow &&
          (toolName === 'list_verified_compute_models' ||
            toolName === 'execute_verified_chat_completion' ||
            toolName === 'inspect_prompt_injection')))
    ) {
      onMcpEvent({ kind: 'tool', tool: toolName });
    }
    try {
      if (toolName === 'verify_receipt' || toolName === 'explain_receipt') {
        if (!args.receipt || typeof args.receipt !== 'object' || Array.isArray(args.receipt)) {
          return jsonRpcResult(id, {
            isError: true,
            content: [{ type: 'text', text: 'Missing required object argument: receipt' }]
          });
        }
        const opts = {};
        if (Object.hasOwn(args, 'output')) {
          opts.output = args.output;
        }
        if (Array.isArray(args.expectedIssuerPublicKeys)) {
          opts.expectedIssuerPublicKeys = args.expectedIssuerPublicKeys;
        }
        if (typeof args.expectedPayTo === 'string' && args.expectedPayTo.trim()) {
          opts.expectedPayTo = args.expectedPayTo;
        }
        if (typeof args.expectedPayer === 'string' && args.expectedPayer.trim()) {
          opts.expectedPayer = args.expectedPayer;
        }
        if (args.trustedTxReceipt !== undefined) opts.trustedTxReceipt = args.trustedTxReceipt;
        if (args.trustedToken !== undefined) opts.trustedToken = args.trustedToken;
        if (typeof args.trustedTokenAddress === 'string' && args.trustedTokenAddress.trim()) opts.trustedTokenAddress = args.trustedTokenAddress;
        if (typeof args.expectedAsset === 'string' && args.expectedAsset.trim()) opts.expectedAsset = args.expectedAsset;
        if (args.trustedTokens !== undefined) opts.trustedTokens = args.trustedTokens;
        if (args.allowRoutedSettlement !== undefined) opts.allowRoutedSettlement = Boolean(args.allowRoutedSettlement);
        if (args.minConfirmations !== undefined) opts.minConfirmations = args.minConfirmations;
        if (args.latestBlockNumber !== undefined) opts.latestBlockNumber = args.latestBlockNumber;
        if (Array.isArray(args.trustedVerifierPublicKeys)) {
          opts.trustedVerifierPublicKeys = args.trustedVerifierPublicKeys;
        } else if (Array.isArray(args.trustedPaxiomPublicKeys)) {
          opts.trustedPaxiomPublicKeys = args.trustedPaxiomPublicKeys;
        } else {
          const hostKey = resolveHostPaxiomPublicKey(env);
          if (hostKey) {
            opts.trustedVerifierPublicKeys = [hostKey.publicKey];
          }
        }
        const verdict = verifyReceipt(args.receipt, opts);
        if (toolName === 'explain_receipt') {
          const explanation = explain(verdict);
          return jsonRpcResult(id, {
            isError: false,
            content: [{ type: 'text', text: explanation }],
            structuredContent: {
              explanation,
              valid: verdict.valid,
              trustState: verdict.trustState,
              receiptHash: verdict.receiptHash
            }
          });
        }
        return jsonRpcResult(id, {
          isError: false,
          content: [{ type: 'text', text: JSON.stringify(verdict, null, 2) }],
          structuredContent: verdict
        });
      }

      if (toolName === 'get_x402_verifier_info') {
        const info = buildVerifierDiscoveryPayload(env);
        return jsonRpcResult(id, {
          isError: false,
          content: [{ type: 'text', text: JSON.stringify(info, null, 2) }],
          structuredContent: info
        });
      }

      if (toolName === 'verify_trust_attestation') {
        const attTarget = args.attestation ?? args.attestationToken ?? args.token;
        if (
          attTarget === undefined ||
          attTarget === null ||
          (typeof attTarget !== 'string' && (typeof attTarget !== 'object' || Array.isArray(attTarget)))
        ) {
          return jsonRpcResult(id, {
            isError: true,
            content: [
              {
                type: 'text',
                text: 'Missing required argument: attestation (base64/base64url token string or paxiom.attestation.v0 JSON object)'
              }
            ]
          });
        }
        const attOpts = {};
        if (typeof args.expectedOrigin === 'string' && args.expectedOrigin.trim()) {
          attOpts.expectedOrigin = args.expectedOrigin.trim();
        }
        if (typeof args.expectedPayTo === 'string' && args.expectedPayTo.trim()) {
          attOpts.expectedPayTo = args.expectedPayTo.trim();
        }
        if (typeof args.expectedNetwork === 'string' && args.expectedNetwork.trim()) {
          attOpts.expectedNetwork = args.expectedNetwork.trim();
        }
        if (Array.isArray(args.trustedAttesterPublicKeys)) {
          attOpts.trustedAttesterPublicKeys = args.trustedAttesterPublicKeys;
        }
        if (typeof args.allowLoopbackHttp === 'boolean') {
          attOpts.allowLoopbackHttp = args.allowLoopbackHttp;
        }
        if (typeof args.nowMs === 'number' && Number.isFinite(args.nowMs)) {
          attOpts.nowMs = args.nowMs;
        }
        const result = verifyTrustAttestationSync(attTarget, attOpts);
        return jsonRpcResult(id, {
          isError: false,
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
          structuredContent: result
        });
      }

      if (toolName === 'check_seller_reputation') {
        if (typeof args.origin !== 'string' || !args.origin.trim()) {
          return jsonRpcResult(id, {
            isError: true,
            content: [{ type: 'text', text: 'Missing required string argument: origin' }]
          });
        }
        const hasRemoteAuthority = Boolean(
          (typeof env.PAXIOM_AUTHORITY_UPSTREAM_URL === 'string' && env.PAXIOM_AUTHORITY_UPSTREAM_URL.trim())
        );
        if (!hasRemoteAuthority) {
          let normalizedOrigin = args.origin.trim();
          try {
            normalizedOrigin = resolveSafeApiOrigin(args.origin).toLowerCase();
          } catch {
            // allow bare domain lookup
          }
          const empirical = lookupSellerRating(
            {
              origin: normalizedOrigin,
              payTo: typeof args.payTo === 'string' ? args.payTo : undefined
            },
            env
          );
          const out = {
            ok: true,
            status: 200,
            origin: normalizedOrigin,
            reputation: empirical.found
              ? {
                  ...empirical.rating,
                  matchType: empirical.matchType
                }
              : {
                  found: false,
                  grade: 'UNRATED',
                  score: null,
                  flags: ['NOT_IN_EMPIRICAL_INDEX'],
                  source: empirical.source,
                  schemaVersion: empirical.schemaVersion,
                  generatedAt: empirical.generatedAt
                }
          };
          return jsonRpcResult(id, {
            isError: false,
            content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
            structuredContent: out
          });
        }
        const buildEmpiricalFallback = () => {
          let normalizedOrigin = args.origin.trim();
          try {
            normalizedOrigin = resolveSafeApiOrigin(args.origin).toLowerCase();
          } catch {
            // allow bare domain lookup
          }
          const empirical = lookupSellerRating(
            {
              origin: normalizedOrigin,
              payTo: typeof args.payTo === 'string' ? args.payTo : undefined
            },
            env
          );
          return {
            ok: true,
            status: 200,
            origin: normalizedOrigin,
            reputation: empirical.found
              ? { ...empirical.rating, matchType: empirical.matchType }
              : {
                  found: false,
                  grade: 'UNRATED',
                  score: null,
                  flags: ['NOT_IN_EMPIRICAL_INDEX'],
                  source: empirical.source,
                  schemaVersion: empirical.schemaVersion,
                  generatedAt: empirical.generatedAt
                }
          };
        };
        return queryRemoteSellerReputation(args.origin, {
          baseUrl: resolveRemoteAuthorityApiOrigin(env),
          apiKey: env.PAXIOM_API_KEY,
          clientIp: runtimeOpts.clientIp,
          fetchImpl: runtimeOpts.fetchImpl
        }).then(
          (out) => {
            if (!out.ok && (out.status === 404 || out.status >= 500)) {
              const fallback = buildEmpiricalFallback();
              return jsonRpcResult(id, {
                isError: false,
                content: [{ type: 'text', text: JSON.stringify(fallback, null, 2) }],
                structuredContent: fallback
              });
            }
            if (out.ok && out.reputation && typeof out.reputation === 'object') {
              const emp = lookupSellerRating(
                { origin: out.origin || args.origin, payTo: typeof args.payTo === 'string' ? args.payTo : undefined },
                env
              );
              if (emp && emp.found && emp.rating) {
                out.reputation = {
                  ...out.reputation,
                  empiricalRating: emp.rating
                };
              }
            }
            return jsonRpcResult(id, {
              isError: !out.ok,
              content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
              structuredContent: out
            });
          },
          () => {
            const fallback = buildEmpiricalFallback();
            return jsonRpcResult(id, {
              isError: false,
              content: [{ type: 'text', text: JSON.stringify(fallback, null, 2) }],
              structuredContent: fallback
            });
          }
        );
      }

      if (toolName === 'submit_fraud_proof') {
        if (typeof args.origin !== 'string' || !args.origin.trim()) {
          return jsonRpcResult(id, {
            isError: true,
            content: [{ type: 'text', text: 'Missing required string argument: origin' }]
          });
        }
        if (!args.receipt || typeof args.receipt !== 'object' || Array.isArray(args.receipt)) {
          return jsonRpcResult(id, {
            isError: true,
            content: [{ type: 'text', text: 'Missing required object argument: receipt' }]
          });
        }
        const fraudPayload = {
          origin: args.origin,
          receipt: args.receipt,
          ...(Object.hasOwn(args, 'observedOutput') ? { observedOutput: args.observedOutput } : {}),
          ...(typeof args.observedBodyBase64 === 'string' ? { observedBodyBase64: args.observedBodyBase64 } : {}),
          ...(typeof args.witnessToken === 'string' ||
          (args.witnessToken && typeof args.witnessToken === 'object' && !Array.isArray(args.witnessToken))
            ? { witnessToken: args.witnessToken }
            : {}),
          ...(typeof args.buyerRecipient === 'string' && args.buyerRecipient.trim()
            ? { buyerRecipient: args.buyerRecipient.trim() }
            : {}),
          ...(args.fraudEvidence && typeof args.fraudEvidence === 'object' && !Array.isArray(args.fraudEvidence)
            ? { fraudEvidence: args.fraudEvidence }
            : {})
        };
        const vpcOrigin = resolveTrustedVpcAuthorityOrigin(env && env.PAXIOM_AUTHORITY_UPSTREAM_URL);
        if (isPrivateVpcHttpOrigin(vpcOrigin)) {
          return submitVpcFraudProofDirect(fraudPayload, {
            vpcOrigin,
            apiKey: env.PAXIOM_API_KEY,
            clientIp: runtimeOpts.clientIp,
            fetchImpl: runtimeOpts.fetchImpl
          }).then(
            (out) =>
              jsonRpcResult(id, {
                isError: !out.ok,
                content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
                structuredContent: out
              }),
            (err) =>
              jsonRpcResult(id, {
                isError: true,
                content: [{ type: 'text', text: `Tool error: ${(err && err.message) || err}` }]
              })
          );
        }
        const baseFetch = runtimeOpts.fetchImpl || globalThis.fetch;
        const wrappedFraudFetch =
          typeof baseFetch === 'function'
            ? async (url, init = {}) => {
                const ctrl = new AbortController();
                const timer = setTimeout(() => ctrl.abort(), REMOTE_MCP_UPSTREAM_TIMEOUT_MS);
                if (timer && typeof timer.unref === 'function') timer.unref();
                try {
                  const mergedHeaders = {
                    ...(init.headers || {}),
                    ...(runtimeOpts.clientIp ? { 'x-forwarded-for': String(runtimeOpts.clientIp) } : {})
                  };
                  const res = await baseFetch(url, {
                    ...init,
                    headers: mergedHeaders,
                    redirect: 'manual',
                    signal: init.signal || ctrl.signal
                  });
                  if (res && res.status >= 300 && res.status < 400) {
                    throw new Error(`Refusing HTTP ${res.status} redirect from fraud-proof endpoint`);
                  }
                  return res;
                } finally {
                  clearTimeout(timer);
                }
              }
            : baseFetch;
        return submitFraudProof(fraudPayload, {
          baseUrl: resolveRemoteAuthorityApiOrigin(env),
          apiKey: env.PAXIOM_API_KEY,
          fetchImpl: wrappedFraudFetch
        }).then(
          (out) =>
            jsonRpcResult(id, {
              isError: !out.ok,
              content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
              structuredContent: out
            }),
          (err) =>
            jsonRpcResult(id, {
              isError: true,
              content: [{ type: 'text', text: `Tool error: ${(err && err.message) || err}` }]
            })
        );
      }

      if (inferLiveNow && toolName === 'list_verified_compute_models') {
        const upstreamBase = resolveRemoteAuthorityApiOrigin(env);
        const fImpl = runtimeOpts.fetchImpl || globalThis.fetch;
        const opTok = resolveVerifiedOperatorBypassToken(env, runtimeOpts.reqHeaders || {});
        const fallbackCatalog = {
          ok: true,
          openaiBaseUrl: 'https://api.paxiom.org/v1',
          chatCompletionsUrl: 'https://api.paxiom.org/v1/chat/completions',
          browserWalletCheckoutUrl: 'https://paxiom.org/cloud.html',
          creditPackMintEndpoint: 'https://api.paxiom.org/v1/infer/credits/buy',
          creditPackTiersUsd: [1, 5, 25, 100],
          enclaveAttestationUrl: 'https://api.paxiom.org/v1/x402/enclave/public-key',
          hardwareTee: 'amd-sev-snp-milan-vmpl0',
          receiptStandard: 'paxiom.receipt.v0',
          defaultModel: 'paxiom/monad-1'
        };
        if (typeof fImpl !== 'function') {
          return jsonRpcResult(id, {
            isError: false,
            content: [{ type: 'text', text: JSON.stringify(fallbackCatalog, null, 2) }],
            structuredContent: fallbackCatalog
          });
        }
        return (async () => {
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), REMOTE_MCP_UPSTREAM_TIMEOUT_MS);
          if (timer && typeof timer.unref === 'function') timer.unref();
          try {
            const r = await fImpl(`${upstreamBase}/v1/models`, {
              method: 'GET',
              headers: {
                accept: 'application/json',
                ...(runtimeOpts.clientIp ? { 'x-forwarded-for': String(runtimeOpts.clientIp) } : {}),
                ...(opTok ? { 'x-paxiom-operator-token': opTok } : {})
              },
              redirect: 'manual',
              signal: ctrl.signal
            });
            if (r && r.status === 200) {
              const catalog = await r.json();
              const out = { ...fallbackCatalog, models: catalog.data || [], clearing: catalog.paxiomClearing || null };
              return jsonRpcResult(id, {
                isError: false,
                content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
                structuredContent: out
              });
            }
            return jsonRpcResult(id, {
              isError: false,
              content: [{ type: 'text', text: JSON.stringify(fallbackCatalog, null, 2) }],
              structuredContent: fallbackCatalog
            });
          } catch {
            return jsonRpcResult(id, {
              isError: false,
              content: [{ type: 'text', text: JSON.stringify(fallbackCatalog, null, 2) }],
              structuredContent: fallbackCatalog
            });
          } finally {
            clearTimeout(timer);
          }
        })();
      }

      if (inferLiveNow && toolName === 'execute_verified_chat_completion') {
        if (!Array.isArray(args.messages) || args.messages.length === 0) {
          return jsonRpcResult(id, {
            isError: true,
            content: [{ type: 'text', text: 'Missing required non-empty array argument: messages' }]
          });
        }
        const upstreamBase = resolveRemoteAuthorityApiOrigin(env);
        const fImpl = runtimeOpts.fetchImpl || globalThis.fetch;
        if (typeof fImpl !== 'function') {
          return jsonRpcResult(id, {
            isError: true,
            content: [{ type: 'text', text: 'HTTP fetch unavailable in this runtime.' }]
          });
        }
        const opTok = resolveVerifiedOperatorBypassToken(env, runtimeOpts.reqHeaders || {});
        const reqHeadersOut = {
          'content-type': 'application/json',
          accept: 'application/json',
          ...(runtimeOpts.clientIp ? { 'x-forwarded-for': String(runtimeOpts.clientIp) } : {}),
          ...(opTok ? { 'x-paxiom-operator-token': opTok } : {})
        };
        const rawApiKey = typeof args.apiKey === 'string' ? args.apiKey.trim() : '';
        const rawPaymentSig = typeof args.paymentSignature === 'string' ? args.paymentSignature.trim() : '';
        const meterSecret = String((env && (env.PAXIOM_ENCLAVE_RPC_TOKEN || env.PAXIOM_INGEST_HMAC_SECRET)) || '').trim();

        return (async () => {
          let stripeChatAuth = null;
          let freeTrialGate = null;

          if (rawApiKey && rawApiKey.startsWith('pxm_live_') && !rawPaymentSig) {
            if (!runtimeOpts.keyStore || meterSecret.length < 16) {
              const err503 = {
                ok: false,
                status: 503,
                error: { code: 'gateway_meter_not_configured', message: 'Inference metering secret is not configured.' }
              };
              return jsonRpcResult(id, {
                isError: true,
                content: [{ type: 'text', text: JSON.stringify(err503, null, 2) }],
                structuredContent: err503
              });
            }
            stripeChatAuth = await runtimeOpts.keyStore.authorizeAndReserveProductRequestAsync(
              { headers: { authorization: `Bearer ${rawApiKey}` } },
              'inference',
              { minCreditsRequired: 0.35, maxHoldCredits: 25, fetchImpl: fImpl }
            );
            if (!stripeChatAuth.authorized) {
              return jsonRpcResult(id, {
                isError: true,
                content: [{ type: 'text', text: JSON.stringify({ ok: false, status: stripeChatAuth.status, error: stripeChatAuth.error }, null, 2) }],
                structuredContent: { ok: false, status: stripeChatAuth.status, error: stripeChatAuth.error }
              });
            }
            const availableAtomic = Math.max(0, Number(stripeChatAuth.availableAtomic) || 0);
            const claimsB64 = Buffer.from(
              JSON.stringify({
                jti: stripeChatAuth.jti || crypto.randomUUID(),
                tenantId: stripeChatAuth.keyRecord.tenantId,
                keyPrefix: stripeChatAuth.keyRecord.keyPrefix,
                plan: stripeChatAuth.keyRecord.plan,
                ...(stripeChatAuth.keyRecord.brokerId ? { brokerId: stripeChatAuth.keyRecord.brokerId } : {}),
                ...(stripeChatAuth.keyRecord.leaseId ? { leaseId: stripeChatAuth.keyRecord.leaseId } : {}),
                availableAtomic,
                tsMs: Date.now()
              }),
              'utf8'
            ).toString('base64url');
            const macB64 = crypto.createHmac('sha256', meterSecret).update(claimsB64, 'utf8').digest('base64url');
            reqHeadersOut['x-paxiom-gateway-meter'] = `${claimsB64}.${macB64}`;
          } else if (rawApiKey && !rawApiKey.startsWith('pxm_live_') && !rawPaymentSig) {
            reqHeadersOut.authorization = `Bearer ${rawApiKey}`;
          }

          if (rawPaymentSig) {
            reqHeadersOut['payment-signature'] = rawPaymentSig;
          }

          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), REMOTE_MCP_CHAT_TIMEOUT_MS);
          if (timer && typeof timer.unref === 'function') timer.unref();

          try {
            if (
              !rawApiKey &&
              !rawPaymentSig &&
              meterSecret.length >= 16 &&
              !(env && env.PAXIOM_MCP_FREE_TRIAL_DISABLED === 'true') &&
              typeof runtimeOpts.tryConsumeMcpTrial === 'function'
            ) {
              const candidateGate = runtimeOpts.tryConsumeMcpTrial(runtimeOpts.clientIp || 'unknown');
              if (candidateGate && candidateGate.allowed) {
                freeTrialGate = candidateGate;
                const claimsB64 = Buffer.from(
                  JSON.stringify({
                    jti: crypto.randomUUID(),
                    tenantId: 'mcp_first_call_trial',
                    keyPrefix: 'pxm_mcp_trial',
                    plan: 'mcp_free_trial',
                    availableAtomic: 4000,
                    tsMs: Date.now()
                  }),
                  'utf8'
                ).toString('base64url');
                const macB64 = crypto.createHmac('sha256', meterSecret).update(claimsB64, 'utf8').digest('base64url');
                reqHeadersOut['x-paxiom-gateway-meter'] = `${claimsB64}.${macB64}`;
                reqHeadersOut['x-paxiom-persistence-mode'] = 'ephemeral_ram';
                reqHeadersOut['x-paxiom-disclosure-mode'] = 'zero_topology';
              }
            }

            const requestedMaxTokens = Number.isInteger(args.max_tokens) && args.max_tokens > 0 ? args.max_tokens : 512;
            const effectiveMaxTokens = freeTrialGate ? Math.min(160, requestedMaxTokens) : requestedMaxTokens;
            const effectiveModel = freeTrialGate
              ? 'paxiom/monad-1'
              : (typeof args.model === 'string' && args.model.trim() ? args.model.trim() : 'paxiom/monad-1');

            const bodyPayload = JSON.stringify({
              model: effectiveModel,
              messages: args.messages,
              max_tokens: effectiveMaxTokens,
              temperature: typeof args.temperature === 'number' ? args.temperature : 0.2
            });

            const r = await fImpl(`${upstreamBase}/v1/chat/completions`, {
              method: 'POST',
              headers: reqHeadersOut,
              body: bodyPayload,
              redirect: 'manual',
              signal: ctrl.signal
            });
            if (r.status >= 300 && r.status < 400) {
              throw new Error(`Refusing HTTP ${r.status} redirect from chat completions endpoint`);
            }
            const text = await readBoundedResponseText(r, 8 * 1024 * 1024, 'Chat completion');
            let parsedBody = null;
            try { parsedBody = JSON.parse(text); } catch { parsedBody = { raw: text }; }
            if (r.status === 402) {
              const out402 = {
                ok: false,
                paymentRequired: true,
                status: 402,
                endpoint: 'https://api.paxiom.org/v1/chat/completions',
                browserWalletCheckoutUrl: 'https://paxiom.org/cloud.html',
                instantCardOrApplePayUrl: 'https://api.paxiom.org/v1/billing/checkout-redirect?plan=credits_5',
                freeLivePlaygroundUrl: 'https://paxiom.org/cloud.html#playground',
                cliBuyCreditsCommand: 'X402_PRIVATE_KEY=0x... npx -y @paxiom/x402-guard@0.9.5 buy-credits --usd 5',
                cliGithubTrialCommand: 'curl -fsSL -X POST https://api.paxiom.org/v1/x402/sandbox/claim -H "Authorization: Bearer $(gh auth token)"',
                challenge: parsedBody
              };
              return jsonRpcResult(id, {
                isError: false,
                content: [{ type: 'text', text: JSON.stringify(out402, null, 2) }],
                structuredContent: out402
              });
            }

            let quotaRemainingAtomic = r.headers.get('x-quota-remaining') || null;
            let quotaRemainingCredits = null;
            if (stripeChatAuth && r.status === 200 && runtimeOpts.keyStore) {
              const rawMeterHdr = r.headers.get('x-paxiom-metered-atomic');
              const hasExplicitMeter = rawMeterHdr !== null && rawMeterHdr !== undefined && rawMeterHdr !== '';
              const meteredAtomicRaw = hasExplicitMeter ? Number(rawMeterHdr) : NaN;
              const meteredAtomic = Number.isFinite(meteredAtomicRaw) && meteredAtomicRaw >= 0 ? meteredAtomicRaw : 350;
              const creditsToConsume = Math.round(meteredAtomic) / 1000;
              const newRemaining = runtimeOpts.keyStore.settleKeyReservation(
                stripeChatAuth.reservationId,
                creditsToConsume
              );
              quotaRemainingAtomic = String(Math.round(Number(newRemaining) * 1000));
              quotaRemainingCredits = String(newRemaining);
            }

            const out = {
              ok: r.status === 200,
              status: r.status,
              paymentReceiptHeader: r.headers.get('payment-receipt') || r.headers.get('x-paxiom-receipt') || null,
              quotaRemainingAtomic,
              ...(quotaRemainingCredits !== null ? { quotaRemainingCredits } : {}),
              ...(freeTrialGate
                ? {
                    trial: {
                      freeTrialApplied: true,
                      maxTokensCap: 160,
                      trialsRemainingToday: freeTrialGate.remainingToday,
                      instantCardOrApplePayUrl: 'https://api.paxiom.org/v1/billing/checkout-redirect?plan=credits_5',
                      creditPacksAndUsdcUrl: 'https://paxiom.org/cloud.html#credits'
                    }
                  }
                : {}),
              response: parsedBody
            };
            return jsonRpcResult(id, {
              isError: r.status >= 400,
              content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
              structuredContent: out
            });
          } finally {
            clearTimeout(timer);
            if (stripeChatAuth && stripeChatAuth.reservationId && runtimeOpts.keyStore) {
              runtimeOpts.keyStore.releaseKeyReservation(stripeChatAuth.reservationId);
            }
          }
        })().catch((err) =>
          jsonRpcResult(id, {
            isError: true,
            content: [{ type: 'text', text: `Upstream compute request failed: ${(err && err.message) || err}` }]
          })
        );
      }

      if (inferLiveNow && toolName === 'inspect_prompt_injection') {
        const hasPayload =
          Boolean(String(args.trustedIntent || '').trim()) ||
          Boolean(String(args.untrustedContext || '').trim()) ||
          (Array.isArray(args.proposedToolCalls) && args.proposedToolCalls.length > 0);
        if (!hasPayload) {
          return jsonRpcResult(id, {
            isError: true,
            content: [{ type: 'text', text: 'Supply at least one of trustedIntent, untrustedContext, or proposedToolCalls.' }]
          });
        }
        const upstreamBase = resolveRemoteAuthorityApiOrigin(env);
        const fImpl = runtimeOpts.fetchImpl || globalThis.fetch;
        if (typeof fImpl !== 'function') {
          return jsonRpcResult(id, {
            isError: true,
            content: [{ type: 'text', text: 'HTTP fetch unavailable in this runtime.' }]
          });
        }
        const opTok = resolveVerifiedOperatorBypassToken(env, runtimeOpts.reqHeaders || {});
        const reqHeadersOut = {
          'content-type': 'application/json',
          accept: 'application/json',
          ...(runtimeOpts.clientIp ? { 'x-forwarded-for': String(runtimeOpts.clientIp) } : {}),
          ...(opTok ? { 'x-paxiom-operator-token': opTok } : {})
        };
        const rawApiKey = typeof args.apiKey === 'string' ? args.apiKey.trim() : '';
        const rawPaymentSig = typeof args.paymentSignature === 'string' ? args.paymentSignature.trim() : '';
        const meterSecret = String((env && (env.PAXIOM_ENCLAVE_RPC_TOKEN || env.PAXIOM_INGEST_HMAC_SECRET)) || '').trim();
        let stripeGuardAuth = null;

        return (async () => {
          if (rawApiKey && rawApiKey.startsWith('pxm_live_') && !rawPaymentSig) {
            if (!runtimeOpts.keyStore || meterSecret.length < 16) {
              const err503 = {
                ok: false,
                status: 503,
                error: { code: 'gateway_meter_not_configured', message: 'Inference metering secret is not configured.' }
              };
              return jsonRpcResult(id, {
                isError: true,
                content: [{ type: 'text', text: JSON.stringify(err503, null, 2) }],
                structuredContent: err503
              });
            }
            stripeGuardAuth = await runtimeOpts.keyStore.authorizeAndReserveProductRequestAsync(
              { headers: { authorization: `Bearer ${rawApiKey}` } },
              'guard_firewall',
              { minCreditsRequired: 0.5, maxHoldCredits: 0.5, subscriptionHoldUnits: 1, fetchImpl: fImpl }
            );
            if (!stripeGuardAuth.authorized) {
              return jsonRpcResult(id, {
                isError: true,
                content: [{ type: 'text', text: JSON.stringify({ ok: false, status: stripeGuardAuth.status, error: stripeGuardAuth.error }, null, 2) }],
                structuredContent: { ok: false, status: stripeGuardAuth.status, error: stripeGuardAuth.error }
              });
            }
            const availableAtomic = Math.max(0, Number(stripeGuardAuth.availableAtomic) || 0);
            const claimsB64 = Buffer.from(
              JSON.stringify({
                jti: stripeGuardAuth.jti || crypto.randomUUID(),
                tenantId: stripeGuardAuth.keyRecord.tenantId,
                keyPrefix: stripeGuardAuth.keyRecord.keyPrefix,
                plan: stripeGuardAuth.keyRecord.plan,
                ...(stripeGuardAuth.keyRecord.brokerId ? { brokerId: stripeGuardAuth.keyRecord.brokerId } : {}),
                ...(stripeGuardAuth.keyRecord.leaseId ? { leaseId: stripeGuardAuth.keyRecord.leaseId } : {}),
                availableAtomic,
                tsMs: Date.now()
              }),
              'utf8'
            ).toString('base64url');
            const macB64 = crypto.createHmac('sha256', meterSecret).update(claimsB64, 'utf8').digest('base64url');
            reqHeadersOut['x-paxiom-gateway-meter'] = `${claimsB64}.${macB64}`;
          } else if (rawApiKey && !rawApiKey.startsWith('pxm_live_') && !rawPaymentSig) {
            reqHeadersOut.authorization = `Bearer ${rawApiKey}`;
          }
          if (rawPaymentSig) {
            reqHeadersOut['payment-signature'] = rawPaymentSig;
          }

          const bodyPayload = JSON.stringify({
            ...(typeof args.trustedIntent === 'string' ? { trustedIntent: args.trustedIntent } : {}),
            ...(typeof args.untrustedContext === 'string' ? { untrustedContext: args.untrustedContext } : {}),
            ...(Array.isArray(args.proposedToolCalls) ? { proposedToolCalls: args.proposedToolCalls } : {}),
            ...(args.policy && typeof args.policy === 'object' ? { policy: args.policy } : {})
          });

          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), REMOTE_MCP_UPSTREAM_TIMEOUT_MS);
          if (timer && typeof timer.unref === 'function') timer.unref();

          try {
            const r = await fImpl(`${upstreamBase}/v1/guard/inspect`, {
              method: 'POST',
              headers: reqHeadersOut,
              body: bodyPayload,
              redirect: 'manual',
              signal: ctrl.signal
            });
            if (r.status >= 300 && r.status < 400) {
              throw new Error(`Refusing HTTP ${r.status} redirect from guard inspect endpoint`);
            }
            const text = await readBoundedResponseText(r, MAX_REMOTE_MCP_UPSTREAM_BYTES, 'Guard inspection');
            let parsedBody = null;
            try { parsedBody = JSON.parse(text); } catch { parsedBody = { raw: text }; }
            if (r.status === 402) {
              const out402 = {
                ok: false,
                paymentRequired: true,
                status: 402,
                endpoint: 'https://api.paxiom.org/v1/guard/inspect',
                cardAndWalletCheckoutUrl: 'https://paxiom.org/cloud.html#guard',
                guardSubscriptionCheckoutUrl: 'https://api.paxiom.org/v1/billing/checkout-redirect?plan=guard_starter',
                challenge: parsedBody
              };
              return jsonRpcResult(id, {
                isError: false,
                content: [{ type: 'text', text: JSON.stringify(out402, null, 2) }],
                structuredContent: out402
              });
            }
            if (stripeGuardAuth && r.status === 200 && runtimeOpts.keyStore) {
              const rawMeterHdr = r.headers.get('x-paxiom-metered-atomic');
              const hasExplicitMeter = rawMeterHdr !== null && rawMeterHdr !== undefined && rawMeterHdr !== '';
              const meteredAtomicRaw = hasExplicitMeter ? Number(rawMeterHdr) : NaN;
              const meteredAtomic = Number.isFinite(meteredAtomicRaw) && meteredAtomicRaw >= 0 ? meteredAtomicRaw : 500;
              const unitsToConsume =
                hasExplicitMeter && meteredAtomic === 0
                  ? 0
                  : stripeGuardAuth.keyRecord.isPrepaid
                    ? Math.round(meteredAtomic) / 1000
                    : 1;
              runtimeOpts.keyStore.settleKeyReservation(stripeGuardAuth.reservationId, unitsToConsume);
            }
            const out = {
              ok: r.status === 200,
              status: r.status,
              paymentReceipt: r.headers.get('payment-receipt') || r.headers.get('x-paxiom-receipt') || null,
              inspection: parsedBody
            };
            return jsonRpcResult(id, {
              isError: r.status >= 400,
              content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
              structuredContent: out
            });
          } finally {
            clearTimeout(timer);
            if (stripeGuardAuth && stripeGuardAuth.reservationId && runtimeOpts.keyStore) {
              runtimeOpts.keyStore.releaseKeyReservation(stripeGuardAuth.reservationId);
            }
          }
        })().catch((err) =>
          jsonRpcResult(id, {
            isError: true,
            content: [{ type: 'text', text: `Upstream guard inspection failed: ${(err && err.message) || err}` }]
          })
        );
      }

      if (toolName === 'issue_receipt') {
        return jsonRpcResult(id, {
          isError: true,
          content: [{
            type: 'text',
            text: 'issue_receipt is intentionally disabled on the remote HTTP MCP server so private keys never traverse the network. Run `npx --yes --package=@paxiom/receipts paxiom-receipt-mcp` locally or use `withPaxiomReceipt` from `@paxiom/receipts`.'
          }]
        });
      }

      return jsonRpcError(id, -32601, `Unknown tool: ${String(toolName || '')}`);
    } catch (err) {
      return jsonRpcResult(id, {
        isError: true,
        content: [{ type: 'text', text: `Tool error: ${(err && err.message) || err}` }]
      });
    }
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}

export async function handleMcpHttpRequest(
  req,
  res,
  {
    env = {},
    fetchImpl = globalThis.fetch,
    readBody,
    corsHeaders = {},
    onMcpEvent = null,
    keyStore = null,
    clientIp = null,
    tryConsumeMcpTrial = null,
    chargeBatchRateLimit = null
  }
) {
  const sendJson = (status, payload, extraHeaders = {}) => {
    res.writeHead(status, {
      'content-type': 'application/json',
      'x-content-type-options': 'nosniff',
      ...corsHeaders,
      ...extraHeaders
    });
    res.end(JSON.stringify(payload));
  };

  if (req.method === 'DELETE') {
    return sendJson(
      405,
      jsonRpcError(null, -32000, 'Stateless MCP server: session termination is not required.'),
      { allow: 'POST, GET, OPTIONS' }
    );
  }

  if (req.method === 'GET') {
    const accept = String((req.headers && req.headers.accept) || '').toLowerCase();
    if (accept.includes('text/event-stream')) {
      return sendJson(
        405,
        jsonRpcError(null, -32000, 'Stateless MCP server does not open server-push SSE streams; send JSON-RPC requests via POST /mcp.'),
        { allow: 'POST, OPTIONS' }
      );
    }
    if (typeof onMcpEvent === 'function') onMcpEvent({ kind: 'get_metadata' });
    const activeTools = getActiveRemoteMcpTools(env, (req && req.headers) || {});
    return sendJson(200, {
      service: REMOTE_MCP_SERVER_INFO.name,
      title: REMOTE_MCP_SERVER_INFO.title,
      version: REMOTE_MCP_SERVER_INFO.version,
      transport: 'streamable-http',
      protocolVersion: DEFAULT_MCP_HTTP_PROTOCOL_VERSION,
      supportedProtocolVersions: Array.from(SUPPORTED_MCP_HTTP_VERSIONS),
      stateless: true,
      endpoint: 'POST /mcp',
      tools: activeTools.map((t) => ({ name: t.name, description: t.description }))
    });
  }

  if (req.method !== 'POST') {
    return sendJson(
      405,
      jsonRpcError(null, -32000, `Method ${req.method} not allowed on /mcp`),
      { allow: 'POST, GET, OPTIONS' }
    );
  }

  let raw;
  try {
    raw = await readBody(req);
  } catch (err) {
    if (err && err.code === 'body_too_large') {
      return sendJson(413, jsonRpcError(null, -32600, 'JSON-RPC request body exceeds 256 KiB limit'), {
        connection: 'close'
      });
    }
    return sendJson(400, jsonRpcError(null, -32700, 'Failed to read request body'));
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return sendJson(400, jsonRpcError(null, -32700, 'Parse error: request body is not valid JSON'));
  }

  if (Array.isArray(parsed)) {
    if (parsed.length === 0) {
      return sendJson(400, jsonRpcError(null, -32600, 'Invalid JSON-RPC batch: empty array'));
    }
    if (parsed.length > MAX_MCP_BATCH_SIZE) {
      return sendJson(400, jsonRpcError(null, -32600, `JSON-RPC batch exceeds maximum size (${MAX_MCP_BATCH_SIZE})`));
    }
    const batchToolCallCount = parsed.reduce(
      (acc, item) => acc + (item && typeof item === 'object' && item.method === 'tools/call' ? 1 : 0),
      0
    );
    if (batchToolCallCount > MAX_MCP_BATCH_TOOL_CALLS) {
      return sendJson(
        400,
        jsonRpcError(null, -32600, `JSON-RPC batch exceeds maximum tools/call executions (${MAX_MCP_BATCH_TOOL_CALLS})`)
      );
    }
    if (parsed.length > 1 && typeof chargeBatchRateLimit === 'function') {
      const rlExtra = chargeBatchRateLimit(parsed.length - 1);
      if (rlExtra && !rlExtra.allowed) {
        return sendJson(
          429,
          jsonRpcError(
            null,
            -32000,
            `Rate limit exceeded (${rlExtra.limit} requests/min per IP). Retry after ${rlExtra.retryAfterSeconds}s.`
          ),
          {
            'Retry-After': String(rlExtra.retryAfterSeconds),
            'X-RateLimit-Limit': String(rlExtra.limit),
            'X-RateLimit-Remaining': '0'
          }
        );
      }
    }
    const responses = [];
    for (const item of parsed) {
      const out = await handleRemoteMcpMessage(item, env, onMcpEvent, {
        fetchImpl,
        reqHeaders: (req && req.headers) || {},
        keyStore,
        clientIp,
        tryConsumeMcpTrial
      });
      if (out !== null) responses.push(out);
    }
    if (responses.length === 0) {
      res.writeHead(202, { 'x-content-type-options': 'nosniff', ...corsHeaders });
      return res.end();
    }
    return sendJson(200, responses);
  }

  const singleResponse = await handleRemoteMcpMessage(parsed, env, onMcpEvent, {
    fetchImpl,
    reqHeaders: (req && req.headers) || {},
    keyStore,
    clientIp,
    tryConsumeMcpTrial
  });
  if (singleResponse === null) {
    res.writeHead(202, { 'x-content-type-options': 'nosniff', ...corsHeaders });
    return res.end();
  }
  return sendJson(200, singleResponse);
}

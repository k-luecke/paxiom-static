// Copyright 2026 Driftbound Labs LLC (https://paxiom.org) - Apache-2.0
//
// Zero-dependency Turnkey Neocloud & GPU Broker x402 Seller Sidecar:
// Wraps any OpenAI-compatible vLLM or SGLang GPU node into a dual-mode Paxiom & x402 v2 endpoint:
//   1. Committed broker/enterprise leases (Authorization: Bearer <LEASE_KEY>) pass through at $0 x402 overhead.
//   2. Idle/spot capacity serves EIP-3009 Base USDC x402 v2 agent traffic with secp256k1 ecrecover verification,
//      replay protection, optional facilitator settlement, SSE streaming passthrough, honest hardwareMode labels,
//      zero model spoofing, and Ed25519 paxiom.receipt.v0 Payment-Receipt proofs.

import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import { Readable } from 'node:stream';

import {
  BASE_MAINNET_CHAIN_ID,
  CANONICAL_BASE_USDC,
  checksumAddress,
  computeTransferWithAuthorizationDigest,
  ecrecoverAddress
} from './eip3009-signer.mjs';
import {
  BASE_USDC_CHECKSUM,
  GUARD_VERSION,
  canonicalizeJcs,
  decodeBase64FlexibleJson,
  sha256HexPrefixed
} from './index.mjs';

export const SUPPORTED_NEOCLOUD_HARDWARE_MODES = Object.freeze([
  'gateway_tee_only',
  'gpu_tee_verified'
]);

const MAX_REPLAY_CACHE_ENTRIES = 100_000;

export function isBlockedMetadataHost(rawHost) {
  const host = String(rawHost || '').replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  if (!host) return true;
  if (
    host === '169.254.169.254' ||
    host === '169.254.170.2' ||
    host === 'fd00:ec2::254' ||
    host === 'metadata.google.internal' ||
    host === 'metadata' ||
    host === '100.100.100.200'
  ) {
    return true;
  }
  const ipVer = net.isIP(host);
  if (ipVer === 4) {
    const parts = host.split('.').map(Number);
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 0) return true;
  } else if (ipVer === 6) {
    if (
      host === '::' ||
      host.startsWith('fe80:') ||
      host.startsWith('fe90:') ||
      host.startsWith('fea0:') ||
      host.startsWith('feb0:') ||
      host === 'fd00:ec2::254' ||
      host.startsWith('::ffff:169.254.') ||
      host.startsWith('::ffff:0.') ||
      /^::ffff:a9fe:[0-9a-f]{1,4}$/.test(host) ||
      /^::ffff:0:[0-9a-f]{1,4}$/.test(host)
    ) {
      return true;
    }
  }
  return false;
}

function assertSafeUpstreamUrl(rawUrl, label = 'upstreamUrl', { requireHttpsNonLoopback = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    throw new Error(`neocloud_sidecar_invalid: malformed ${label}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`neocloud_sidecar_invalid: ${label} must use http:// or https://`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`neocloud_sidecar_invalid: ${label} must not embed credentials`);
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (isBlockedMetadataHost(host)) {
    throw new Error(`neocloud_sidecar_invalid: ${label} targets blocked metadata address`);
  }
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1';
  if (requireHttpsNonLoopback && parsed.protocol !== 'https:' && !isLoopback) {
    throw new Error(`neocloud_sidecar_invalid: non-loopback ${label} must use https://`);
  }
  return parsed.toString();
}

function constantTimeDigestMatch(candidate, allowedDigestBuffers) {
  const candDigest = crypto.createHash('sha256').update(String(candidate || ''), 'utf8').digest();
  let matched = false;
  for (const tokDigest of allowedDigestBuffers) {
    if (Buffer.isBuffer(tokDigest) && tokDigest.length === candDigest.length && crypto.timingSafeEqual(candDigest, tokDigest)) {
      matched = true;
    }
  }
  return matched;
}

export function inspectX402Eip3009Header(rawHeader) {
  const trimmed = String(rawHeader || '').trim();
  if (!trimmed) return { present: false, malformed: false };
  let decoded;
  try {
    decoded = decodeBase64FlexibleJson(trimmed);
  } catch {
    return { present: true, malformed: true };
  }
  if (!decoded || typeof decoded !== 'object') {
    return { present: true, malformed: true };
  }
  const x402Version = Number(decoded.x402Version || 2);
  const auth = decoded?.payload?.authorization || decoded?.authorization || null;
  const signature = decoded?.payload?.signature || decoded?.signature || null;
  const network = String(
    decoded?.accepted?.network || decoded?.network || 'eip155:8453'
  ).trim();
  const asset = String(
    decoded?.accepted?.asset || decoded?.asset || CANONICAL_BASE_USDC
  ).trim();
  const payToAddress = auth?.to ? String(auth.to).trim().toLowerCase() : '';
  const amountAtomic = auth?.value !== undefined ? String(auth.value) : null;
  const validAfter = auth?.validAfter !== undefined ? Number(auth.validAfter) : NaN;
  const validBefore = auth?.validBefore !== undefined ? Number(auth.validBefore) : NaN;

  return {
    present: true,
    malformed: !auth || !signature,
    x402Version,
    network,
    asset,
    payToAddress,
    amountAtomic,
    validAfter,
    validBefore,
    authorization: auth,
    signature,
    decodedPayload: decoded
  };
}

export function createNeocloudX402Sidecar({
  upstreamUrl = 'http://127.0.0.1:8000/v1/chat/completions',
  upstreamBearerKey = '',
  operatorEntity = 'neocloud-partner',
  regionZone = 'us-central',
  gridZone = '',
  country = 'US',
  gpuTeeAttested = false,
  gpuTeeEatToken = '',
  cudaGraphEnabled = true,
  hardwareMode = null,
  supportedModels = ['Qwen/Qwen3-32B'],
  payTo,
  pricePerCallAtomic = 5000n,
  askUsdPerMillionStu = null,
  autoListExchange = true,
  leaseBearerKeys = [],
  facilitatorUrl = null,
  facilitatorHeaders = {},
  receiptPrivateKeyPem = null,
  receiptKeyId = null,
  disclosureMode = 'full',
  publicOrigin = '',
  autoRegister = false,
  paxiomApiUrl = 'https://api.paxiom.org',
  attestationRefreshMs = 45 * 60 * 1000,
  fetchImpl = globalThis.fetch,
  maxBodyBytes = 2 * 1024 * 1024,
  upstreamTimeoutMs = 90_000
} = {}) {
  const cleanUpstreamUrl = assertSafeUpstreamUrl(upstreamUrl, 'upstreamUrl');
  const cleanFacilitatorUrl = facilitatorUrl && String(facilitatorUrl).trim().toLowerCase() !== 'none'
    ? assertSafeUpstreamUrl(facilitatorUrl, 'facilitatorUrl', { requireHttpsNonLoopback: true }).replace(/\/+$/, '')
    : null;
  const cleanPaxiomApiUrl = paxiomApiUrl
    ? assertSafeUpstreamUrl(paxiomApiUrl, 'paxiomApiUrl', { requireHttpsNonLoopback: true }).replace(/\/+$/, '')
    : 'https://api.paxiom.org';
  let cleanPublicOrigin = '';
  if (String(publicOrigin || '').trim()) {
    const parsedOriginUrl = new URL(assertSafeUpstreamUrl(publicOrigin, 'publicOrigin', { requireHttpsNonLoopback: true }));
    if (parsedOriginUrl.pathname !== '/' || parsedOriginUrl.search || parsedOriginUrl.hash) {
      throw new Error('neocloud_sidecar_invalid: publicOrigin must be a bare https://host[:port] origin');
    }
    cleanPublicOrigin = parsedOriginUrl.origin.toLowerCase();
  }

  const rawPayTo = String(payTo || '').trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(rawPayTo) || /^0x0{40}$/i.test(rawPayTo)) {
    throw new Error('neocloud_sidecar_invalid: valid non-zero Base payTo 0x address is required');
  }
  const cleanPayToLower = rawPayTo.toLowerCase();
  const cleanPayToChecksum = checksumAddress(rawPayTo);

  const priceAtomicBig = BigInt(String(pricePerCallAtomic));
  if (priceAtomicBig <= 0n) {
    throw new Error('neocloud_sidecar_invalid: pricePerCallAtomic must be > 0');
  }

  const resolvedZone = String(gridZone || regionZone || 'us-central').trim();
  const resolvedCountry = String(country || 'US').trim().toUpperCase();
  const resolvedHwMode = hardwareMode
    ? String(hardwareMode).trim()
    : (gpuTeeAttested ? 'gpu_tee_verified' : 'gateway_tee_only');
  if (!SUPPORTED_NEOCLOUD_HARDWARE_MODES.includes(resolvedHwMode)) {
    throw new Error(`neocloud_sidecar_invalid: unsupported hardwareMode "${resolvedHwMode}"`);
  }
  if (resolvedHwMode === 'gpu_tee_verified' && !gpuTeeAttested) {
    throw new Error('neocloud_sidecar_honesty_violation: gpu_tee_verified requires gpuTeeAttested=true');
  }

  let privateKeyObj;
  let publicKeyObj;
  if (receiptPrivateKeyPem) {
    privateKeyObj = crypto.createPrivateKey(receiptPrivateKeyPem);
    publicKeyObj = crypto.createPublicKey(privateKeyObj);
  } else {
    const kp = crypto.generateKeyPairSync('ed25519');
    privateKeyObj = kp.privateKey;
    publicKeyObj = kp.publicKey;
  }
  const publicKeyPem = publicKeyObj.export({ type: 'spki', format: 'pem' }).toString();
  const publicKeyBase64 = Buffer.from(publicKeyObj.export({ format: 'jwk' }).x, 'base64url').toString('base64');
  const eatNonceSha256 = crypto.createHash('sha256').update(publicKeyBase64, 'utf8').digest('hex');
  const resolvedKeyId = receiptKeyId || `neocloud-${eatNonceSha256.slice(0, 12)}`;
  const cleanGpuTeeEatToken = String(gpuTeeEatToken || '').replace(/[\r\n\0]/g, '').trim();

  const normalizedLeaseKeys = Array.isArray(leaseBearerKeys)
    ? leaseBearerKeys.map((k) => String(k || '').trim()).filter(Boolean)
    : [];
  const leaseKeyHashBuffers = normalizedLeaseKeys.map((k) =>
    crypto.createHash('sha256').update(k, 'utf8').digest()
  );
  normalizedLeaseKeys.length = 0;
  const upstreamBearerBuf = Buffer.from(String(upstreamBearerKey || '').trim(), 'utf8');
  upstreamBearerKey = '';
  const canaryTokenBuf = crypto.randomBytes(32);
  const canaryTokenDigestBuf = crypto.createHash('sha256').update(canaryTokenBuf.toString('hex'), 'utf8').digest();
  const parsedAskUsd = askUsdPerMillionStu !== null && askUsdPerMillionStu !== '' && Number.isFinite(Number(askUsdPerMillionStu)) && Number(askUsdPerMillionStu) > 0
    ? Number(Number(askUsdPerMillionStu).toFixed(4))
    : null;
  let sidecarZeroized = false;

  const sidecarDisclosureCeiling = ['zero_topology', 'facility_only', 'full'].includes(String(disclosureMode || '').toLowerCase())
    ? String(disclosureMode).toLowerCase()
    : 'full';

  const normalizedModels = Array.isArray(supportedModels) && supportedModels.length > 0
    ? supportedModels.map((m) => String(m || '').trim()).filter(Boolean)
    : ['Qwen/Qwen3-32B'];

  const usedNonces = new Set();
  const inFlightNonces = new Set();
  const stats = {
    totalSettledX402Calls: 0,
    totalLeaseBearerCalls: 0,
    totalChallengesIssued: 0,
    totalReplayBlocks: 0,
    totalInvalidSigBlocks: 0,
    totalSettledAtomic: 0n
  };
  const attestationState = {
    enabled: Boolean(autoRegister && cleanPublicOrigin),
    publicOrigin: cleanPublicOrigin || null,
    registered: false,
    tier: null,
    attestationToken: '',
    expiresAt: null,
    lastRenewedAt: null,
    lastError: null,
    exchangeListed: false,
    askId: null
  };

  async function renewPaxiomAttestation() {
    if (!cleanPublicOrigin || sidecarZeroized || !privateKeyObj) {
      return { ok: false, reason: 'public_origin_not_configured' };
    }
    const tsIso = new Date().toISOString();
    const canonicalProof = canonicalizeJcs({
      action: 'paxiom.attestation.renew.v0',
      origin: cleanPublicOrigin,
      payTo: cleanPayToChecksum,
      timestamp: tsIso
    });
    const proofSignature = crypto
      .sign(null, Buffer.from(canonicalProof, 'utf8'), privateKeyObj)
      .toString('base64');

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 10_000);
    if (timer && typeof timer.unref === 'function') timer.unref();
    try {
      const res = await fetchImpl(`${cleanPaxiomApiUrl}/v1/attestation/renew`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          'user-agent': `paxiom-neocloud-x402-sidecar/${GUARD_VERSION}`
        },
        redirect: 'error',
        signal: ctrl.signal,
        body: JSON.stringify({
          origin: cleanPublicOrigin,
          payTo: cleanPayToChecksum,
          keyId: resolvedKeyId,
          timestamp: tsIso,
          proofSignature,
          networks: ['eip155:8453'],
          autoListExchange: Boolean(autoListExchange),
          canaryBearerToken: canaryTokenBuf.toString('hex'),
          ...(parsedAskUsd !== null ? { askUsdPerMillionStu: parsedAskUsd } : {})
        })
      });
      const text = await res.text();
      let doc = {};
      try { doc = JSON.parse(text); } catch { /* ignore */ }
      if (res.status !== 200 || !doc.ok || !doc.attestationToken) {
        const reason = doc?.error?.code || `http_${res.status}`;
        attestationState.lastError = reason;
        return { ok: false, status: res.status, reason };
      }
      attestationState.registered = true;
      attestationState.attestationToken = String(doc.attestationToken);
      attestationState.tier = doc.tier || 'unverified';
      attestationState.expiresAt = doc.expiresAt || null;
      attestationState.lastRenewedAt = tsIso;
      attestationState.lastError = null;
      attestationState.exchangeListed = Boolean(doc?.exchangeListing?.ok);
      attestationState.askId = doc?.exchangeListing?.askId || null;
      return {
        ok: true,
        tier: attestationState.tier,
        expiresAt: attestationState.expiresAt,
        attestationToken: attestationState.attestationToken
      };
    } catch (err) {
      attestationState.lastError = String(err?.message || 'attestation_renew_failed');
      return { ok: false, reason: attestationState.lastError };
    } finally {
      clearTimeout(timer);
    }
  }

  function rememberUsedNonce(nonceKey) {
    if (usedNonces.size >= MAX_REPLAY_CACHE_ENTRIES) {
      const oldest = usedNonces.values().next().value;
      if (oldest !== undefined) usedNonces.delete(oldest);
    }
    usedNonces.add(nonceKey);
  }

  function signLegacySidecarReceipt(claims) {
    const payloadB64 = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
    const sigB64 = crypto.sign(null, Buffer.from(payloadB64, 'utf8'), privateKeyObj).toString('base64url');
    return `${payloadB64}.${sigB64}`;
  }

  function signPaxiomReceiptV0({
    resourceUrl,
    outputObj = null,
    statusCode = 200,
    settlementInfo,
    modelExecuted,
    effectiveDisclosure = sidecarDisclosureCeiling
  }) {
    const issuedAt = new Date().toISOString();
    const receiptId = `rcpt_nc_${crypto.randomBytes(8).toString('hex')}`;
    const delivery = {
      statusCode,
      contentType: outputObj ? 'application/json' : 'text/event-stream',
      ...(outputObj ? { outputHash: sha256HexPrefixed(Buffer.from(canonicalizeJcs(outputObj), 'utf8')) } : {})
    };
    const computeAttestation = effectiveDisclosure === 'zero_topology'
      ? {
          hardwareMode: resolvedHwMode,
          gpuTeeAttested: Boolean(gpuTeeAttested),
          disclosureMode: 'zero_topology',
          topologyBlinded: true
        }
      : effectiveDisclosure === 'facility_only'
        ? {
            operatorEntity,
            hardwareMode: resolvedHwMode,
            gpuTeeAttested: Boolean(gpuTeeAttested),
            disclosureMode: 'facility_only',
            routingBlinded: true
          }
        : {
            operatorEntity,
            regionZone: resolvedZone,
            gridZone: resolvedZone,
            country: resolvedCountry,
            hardwareMode: resolvedHwMode,
            gpuTeeAttested: Boolean(gpuTeeAttested),
            disclosureMode: 'full',
            modelExecuted
          };
    const unsigned = {
      receiptVersion: 'paxiom.receipt.v0',
      payload: {
        receiptId,
        issuedAt,
        issuer: {
          name: effectiveDisclosure === 'zero_topology' ? 'paxiom-neocloud-sidecar' : operatorEntity,
          uri: resourceUrl,
          keyId: resolvedKeyId
        },
        payment: {
          scheme: settlementInfo.mode === 'x402_eip3009' ? 'exact' : 'lease_bearer',
          network: 'eip155:8453',
          asset: BASE_USDC_CHECKSUM,
          payTo: cleanPayToChecksum,
          amountAtomic: settlementInfo.amountAtomic.toString(),
          ...(settlementInfo.payer ? { payer: settlementInfo.payer } : {}),
          ...(settlementInfo.txHash ? { settlement: { transactionHash: settlementInfo.txHash } } : {})
        },
        delivery,
        computeAttestation
      }
    };
    const sigValue = crypto.sign(
      null,
      Buffer.from(canonicalizeJcs(unsigned), 'utf8'),
      privateKeyObj
    ).toString('base64');
    const signedReceipt = {
      ...unsigned,
      signature: {
        algorithm: 'ed25519',
        keyId: resolvedKeyId,
        publicKey: publicKeyBase64,
        value: sigValue
      }
    };
    return Buffer.from(JSON.stringify(signedReceipt), 'utf8').toString('base64');
  }

  function buildPublicTopologyFields() {
    if (sidecarDisclosureCeiling === 'zero_topology') {
      return {
        operatorEntity: 'paxiom-neocloud-sidecar',
        disclosureMode: 'zero_topology',
        topologyBlinded: true
      };
    }
    if (sidecarDisclosureCeiling === 'facility_only') {
      return {
        operatorEntity,
        disclosureMode: 'facility_only',
        routingBlinded: true
      };
    }
    return {
      operatorEntity,
      regionZone: resolvedZone,
      gridZone: resolvedZone,
      country: resolvedCountry,
      disclosureMode: 'full'
    };
  }

  function build402Challenge(resourceUrl) {
    const descLabel = sidecarDisclosureCeiling === 'zero_topology'
      ? `Paxiom-compatible neocloud inference (${resolvedHwMode})`
      : sidecarDisclosureCeiling === 'facility_only'
        ? `Paxiom-compatible neocloud inference (${operatorEntity}, ${resolvedHwMode})`
        : `Paxiom-compatible neocloud inference (${operatorEntity}, ${resolvedZone}, ${resolvedHwMode})`;
    const extraFields = sidecarDisclosureCeiling === 'zero_topology'
      ? { hardwareMode: resolvedHwMode, disclosureMode: 'zero_topology' }
      : sidecarDisclosureCeiling === 'facility_only'
        ? { operatorEntity, hardwareMode: resolvedHwMode, disclosureMode: 'facility_only' }
        : {
            operatorEntity,
            regionZone: resolvedZone,
            gridZone: resolvedZone,
            hardwareMode: resolvedHwMode
          };
    return {
      x402Version: 2,
      error: 'Payment required',
      resource: {
        url: resourceUrl,
        description: descLabel,
        mimeType: 'application/json'
      },
      accepts: [
        {
          scheme: 'exact',
          network: 'eip155:8453',
          asset: BASE_USDC_CHECKSUM,
          payTo: cleanPayToChecksum,
          amount: priceAtomicBig.toString(),
          maxTimeoutSeconds: 180,
          extra: {
            name: 'USD Coin',
            version: '2',
            assetTransferMethod: 'eip3009',
            ...extraFields
          }
        }
      ]
    };
  }

  function buildManifest() {
    return {
      ok: true,
      schemaVersion: 'paxiom.neocloud.manifest.v1',
      sidecarVersion: GUARD_VERSION,
      ...buildPublicTopologyFields(),
      gpuTeeAttested: Boolean(gpuTeeAttested),
      hardwareMode: resolvedHwMode,
      cudaGraphEnabled: Boolean(cudaGraphEnabled),
      eatNonceSha256,
      ...(cleanGpuTeeEatToken && sidecarDisclosureCeiling !== 'zero_topology'
        ? { gpuTeeEatToken: cleanGpuTeeEatToken }
        : {}),
      supportedModels: [...normalizedModels],
      wireFormat: 'x402_openai',
      payment: {
        x402Version: 2,
        network: 'eip155:8453',
        asset: BASE_USDC_CHECKSUM,
        assetTransferMethod: 'eip3009',
        payTo: cleanPayToChecksum,
        pricePerCallAtomic: priceAtomicBig.toString()
      },
      ...(parsedAskUsd !== null ? { askUsdPerMillionStu: parsedAskUsd } : {}),
      receiptKeyId: resolvedKeyId,
      receiptPublicKeyBase64: publicKeyBase64,
      receiptPublicKeyPem: publicKeyPem
    };
  }

  function buildWellKnownKeys() {
    return {
      keys: [
        {
          keyId: resolvedKeyId,
          algorithm: 'ed25519',
          publicKeyBase64,
          publicKey: publicKeyBase64
        }
      ]
    };
  }

  async function verifyAndSettleX402Payment(rawPaymentHeader, nowSec = Math.floor(Date.now() / 1000)) {
    const inspected = inspectX402Eip3009Header(rawPaymentHeader);
    if (!inspected.present || inspected.malformed) {
      stats.totalInvalidSigBlocks += 1;
      return { ok: false, status: 402, reason: 'malformed_x402_payment_header' };
    }
    const netLower = inspected.network.toLowerCase();
    if (netLower !== 'eip155:8453' && netLower !== 'base') {
      stats.totalInvalidSigBlocks += 1;
      return { ok: false, status: 402, reason: `unsupported_network:${inspected.network}` };
    }
    if (inspected.asset.toLowerCase() !== CANONICAL_BASE_USDC) {
      stats.totalInvalidSigBlocks += 1;
      return { ok: false, status: 402, reason: 'non_canonical_base_usdc' };
    }
    if (inspected.payToAddress !== cleanPayToLower) {
      stats.totalInvalidSigBlocks += 1;
      return { ok: false, status: 402, reason: 'payto_mismatch' };
    }
    let amountBig;
    try {
      amountBig = BigInt(String(inspected.amountAtomic || '0'));
    } catch {
      stats.totalInvalidSigBlocks += 1;
      return { ok: false, status: 402, reason: 'invalid_amount_atomic' };
    }
    if (amountBig < priceAtomicBig) {
      stats.totalInvalidSigBlocks += 1;
      return { ok: false, status: 402, reason: `underpaid:${amountBig}<${priceAtomicBig}` };
    }
    if (Number.isFinite(inspected.validAfter) && nowSec < inspected.validAfter) {
      stats.totalInvalidSigBlocks += 1;
      return { ok: false, status: 402, reason: 'authorization_not_yet_valid' };
    }
    if (Number.isFinite(inspected.validBefore) && nowSec >= inspected.validBefore) {
      stats.totalInvalidSigBlocks += 1;
      return { ok: false, status: 402, reason: 'authorization_expired' };
    }

    const auth = inspected.authorization;
    const sig = inspected.signature;
    if (!auth?.from || !auth?.to || !auth?.nonce) {
      stats.totalInvalidSigBlocks += 1;
      return { ok: false, status: 402, reason: 'missing_eip3009_fields' };
    }

    let recovered;
    try {
      const digest = computeTransferWithAuthorizationDigest({
        from: auth.from,
        to: auth.to,
        value: auth.value,
        validAfter: auth.validAfter,
        validBefore: auth.validBefore,
        nonce: auth.nonce,
        chainId: BASE_MAINNET_CHAIN_ID,
        verifyingContract: CANONICAL_BASE_USDC
      });
      recovered = ecrecoverAddress(digest, sig).toLowerCase();
    } catch {
      stats.totalInvalidSigBlocks += 1;
      return { ok: false, status: 402, reason: 'eip3009_signature_recovery_failed' };
    }
    if (recovered !== String(auth.from).toLowerCase()) {
      stats.totalInvalidSigBlocks += 1;
      return { ok: false, status: 402, reason: 'eip3009_signer_mismatch' };
    }

    const nonceKey = `${recovered}:${String(auth.nonce).toLowerCase()}`;
    if (usedNonces.has(nonceKey) || inFlightNonces.has(nonceKey)) {
      stats.totalReplayBlocks += 1;
      return { ok: false, status: 409, reason: 'eip3009_nonce_replay' };
    }

    inFlightNonces.add(nonceKey);
    let settleTxHash = null;
    try {
      if (cleanFacilitatorUrl) {
        const settleCtrl = new AbortController();
        const settleTimer = setTimeout(() => settleCtrl.abort(), 15_000);
        if (settleTimer && typeof settleTimer.unref === 'function') settleTimer.unref();
        let fRes;
        try {
          fRes = await fetchImpl(`${cleanFacilitatorUrl}/settle`, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              ...facilitatorHeaders
            },
            redirect: 'error',
            signal: settleCtrl.signal,
            body: JSON.stringify({
              x402Version: inspected.x402Version,
              paymentPayload: inspected.decodedPayload,
              paymentRequirements: build402Challenge(cleanUpstreamUrl).accepts[0]
            })
          });
        } catch (err) {
          return { ok: false, status: 502, reason: err?.name === 'AbortError' ? 'facilitator_settle_timeout' : 'facilitator_unreachable' };
        } finally {
          clearTimeout(settleTimer);
        }
        const fJson = await fRes.json().catch(() => null);
        settleTxHash = String(fJson?.transaction || fJson?.txHash || fJson?.transactionHash || '').trim() || null;
        if (!fRes.ok || !fJson || fJson.success !== true || !settleTxHash) {
          return { ok: false, status: 402, reason: fJson?.errorReason || fJson?.error || `facilitator_http_${fRes.status}` };
        }
      }
      rememberUsedNonce(nonceKey);
    } finally {
      inFlightNonces.delete(nonceKey);
    }
    stats.totalSettledX402Calls += 1;
    stats.totalSettledAtomic += amountBig;
    return {
      ok: true,
      payer: checksumAddress(recovered),
      amountAtomic: amountBig,
      nonce: String(auth.nonce).toLowerCase(),
      txHash: settleTxHash
    };
  }

  function readBoundedBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      req.on('data', (chunk) => {
        total += chunk.length;
        if (total > maxBodyBytes) {
          reject(new Error('body_too_large'));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });
  }

  async function handleHttp(req, res) {
    if (sidecarZeroized || !privateKeyObj) {
      res.writeHead(503, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(JSON.stringify({ ok: false, error: 'sidecar_zeroized' }));
    }
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = String(req.method || 'GET').toUpperCase();

    if ((method === 'GET' || method === 'HEAD') && pathname === '/health') {
      const body = JSON.stringify({
        ok: true,
        sidecarVersion: GUARD_VERSION,
        ...buildPublicTopologyFields(),
        hardwareMode: resolvedHwMode,
        attestation: {
          enabled: attestationState.enabled,
          publicOrigin: attestationState.publicOrigin,
          registered: attestationState.registered,
          tier: attestationState.tier,
          expiresAt: attestationState.expiresAt,
          lastRenewedAt: attestationState.lastRenewedAt,
          lastError: attestationState.lastError
        },
        stats: {
          ...stats,
          totalSettledAtomic: stats.totalSettledAtomic.toString()
        }
      });
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(method === 'HEAD' ? '' : body);
    }

    if ((method === 'GET' || method === 'HEAD') && pathname === '/.well-known/paxiom-neocloud.json') {
      const body = JSON.stringify(buildManifest());
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(method === 'HEAD' ? '' : body);
    }

    if (
      (method === 'GET' || method === 'HEAD') &&
      (pathname === '/.well-known/x402-keys.json' || pathname === '/.well-known/paxiom-keys.json')
    ) {
      const body = JSON.stringify(buildWellKnownKeys());
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(method === 'HEAD' ? '' : body);
    }

    if ((method === 'GET' || method === 'HEAD') && (pathname === '/v1/models' || pathname === '/models')) {
      const modelOwner = sidecarDisclosureCeiling === 'zero_topology' ? 'paxiom-neocloud-sidecar' : operatorEntity;
      const body = JSON.stringify({
        object: 'list',
        data: normalizedModels.map((id) => ({
          id,
          object: 'model',
          owned_by: modelOwner,
          hardware_mode: resolvedHwMode
        }))
      });
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(method === 'HEAD' ? '' : body);
    }

    if (method !== 'POST' || (pathname !== '/v1/chat/completions' && pathname !== '/chat/completions')) {
      res.writeHead(404, { 'content-type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ ok: false, error: 'not_found' }));
    }

    let rawBody;
    try {
      rawBody = await readBoundedBody(req);
    } catch (err) {
      res.writeHead(err?.message === 'body_too_large' ? 413 : 400, { 'content-type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ ok: false, error: err?.message || 'body_read_error' }));
    }

    let parsedBody;
    try {
      parsedBody = JSON.parse(rawBody || '{}');
    } catch {
      res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
    }

    const rawAuth = String(req.headers.authorization || '').trim();
    const bearerCandidate = /^Bearer\s+/i.test(rawAuth) ? rawAuth.replace(/^Bearer\s+/i, '').trim() : '';
    const isLeaseAuthed =
      !sidecarZeroized &&
      Boolean(bearerCandidate) &&
      leaseKeyHashBuffers.length > 0 &&
      constantTimeDigestMatch(bearerCandidate, leaseKeyHashBuffers);
    const isBoundedEnclaveCanaryAuthed =
      !sidecarZeroized &&
      Boolean(bearerCandidate) &&
      !parsedBody.stream &&
      Number(parsedBody.max_tokens ?? 999) <= 96 &&
      JSON.stringify(parsedBody.messages || '').includes('PXMC_') &&
      constantTimeDigestMatch(bearerCandidate, [canaryTokenDigestBuf]);

    let settlementInfo;
    if (isLeaseAuthed || isBoundedEnclaveCanaryAuthed) {
      stats.totalLeaseBearerCalls += 1;
      settlementInfo = { mode: 'lease_bearer', payer: null, amountAtomic: 0n, nonce: null, txHash: null };
    } else {
      const rawPay = String(req.headers['payment-signature'] || req.headers['x-payment'] || '').trim();
      if (!rawPay) {
        stats.totalChallengesIssued += 1;
        const challenge = build402Challenge(urlObj.toString());
        const b64 = Buffer.from(JSON.stringify(challenge), 'utf8').toString('base64');
        res.writeHead(402, {
          'content-type': 'application/json; charset=utf-8',
          'payment-required': b64,
          'cache-control': 'no-store',
          ...(cleanGpuTeeEatToken && sidecarDisclosureCeiling !== 'zero_topology' ? { 'x-paxiom-gpu-tee-eat': cleanGpuTeeEatToken } : {}),
          ...(attestationState.attestationToken ? { 'x-paxiom-attestation': attestationState.attestationToken } : {})
        });
        return res.end(JSON.stringify(challenge));
      }
      const verified = await verifyAndSettleX402Payment(rawPay);
      if (!verified.ok) {
        res.writeHead(verified.status || 402, { 'content-type': 'application/json; charset=utf-8' });
        return res.end(JSON.stringify({
          ok: false,
          code: verified.reason,
          error: `x402 payment rejected: ${verified.reason}`
        }));
      }
      settlementInfo = { mode: 'x402_eip3009', ...verified };
    }

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), upstreamTimeoutMs);
    if (timer && typeof timer.unref === 'function') timer.unref();

    try {
      const upHeaders = {
        'content-type': 'application/json',
        accept: parsedBody.stream ? 'text/event-stream, application/json' : 'application/json',
        'user-agent': `paxiom-neocloud-x402-sidecar/${GUARD_VERSION}`
      };
      if (!sidecarZeroized && upstreamBearerBuf.length > 0) {
        upHeaders.authorization = `Bearer ${upstreamBearerBuf.toString('utf8')}`;
      }

      const upRes = await fetchImpl(cleanUpstreamUrl, {
        method: 'POST',
        headers: upHeaders,
        redirect: 'error',
        body: JSON.stringify(parsedBody),
        signal: ctrl.signal
      });
      const upContentType = String(upRes.headers?.get?.('content-type') || 'application/json');
      const isSse =
        Boolean(parsedBody.stream) &&
        upContentType.toLowerCase().includes('text/event-stream') &&
        Boolean(upRes.body);

      const paymentRespHeader = settlementInfo.mode === 'x402_eip3009'
        ? Buffer.from(JSON.stringify({
            success: true,
            network: 'eip155:8453',
            payer: settlementInfo.payer,
            payTo: cleanPayToChecksum,
            amountAtomic: settlementInfo.amountAtomic.toString(),
            transaction: settlementInfo.txHash
          }), 'utf8').toString('base64')
        : null;

      if (isSse && upRes.status === 200) {
        const requestedModel = String(parsedBody.model || normalizedModels[0] || 'unknown');
        const ncReceipt = signLegacySidecarReceipt({
          schema: 'paxiom.neocloud.receipt.v1',
          tsIso: new Date().toISOString(),
          ...buildPublicTopologyFields(),
          hardwareMode: resolvedHwMode,
          ...(sidecarDisclosureCeiling === 'full' ? { modelRequested: requestedModel } : {}),
          settlementMode: settlementInfo.mode,
          amountAtomic: settlementInfo.amountAtomic.toString()
        });
        const paxiomReceiptHdr = signPaxiomReceiptV0({
          resourceUrl: urlObj.toString(),
          outputObj: null,
          statusCode: 200,
          settlementInfo,
          modelExecuted: requestedModel
        });
        res.writeHead(200, {
          'content-type': 'text/event-stream; charset=utf-8',
          'cache-control': 'no-cache, no-store',
          'payment-receipt': paxiomReceiptHdr,
          'x-paxiom-neocloud-receipt': ncReceipt,
          'x-paxiom-hardware-mode': resolvedHwMode,
          ...(sidecarDisclosureCeiling === 'full' ? { 'x-paxiom-grid-zone': resolvedZone } : {}),
          ...(cleanGpuTeeEatToken && sidecarDisclosureCeiling !== 'zero_topology' ? { 'x-paxiom-gpu-tee-eat': cleanGpuTeeEatToken } : {}),
          ...(attestationState.attestationToken ? { 'x-paxiom-attestation': attestationState.attestationToken } : {}),
          ...(paymentRespHeader ? { 'payment-response': paymentRespHeader } : {})
        });
        const nodeStream = typeof upRes.body.getReader === 'function'
          ? Readable.fromWeb(upRes.body)
          : upRes.body;
        nodeStream.pipe(res);
        return;
      }

      const upText = await upRes.text();
      if (upRes.status !== 200) {
        res.writeHead(upRes.status || 502, { 'content-type': 'application/json; charset=utf-8' });
        return res.end(upText || JSON.stringify({ ok: false, error: `upstream_http_${upRes.status}` }));
      }

      let upJson;
      try {
        upJson = JSON.parse(upText);
      } catch {
        res.writeHead(502, { 'content-type': 'application/json; charset=utf-8' });
        return res.end(JSON.stringify({ ok: false, error: 'upstream_invalid_json' }));
      }

      // Zero model spoofing: preserve exact upstream model identifier verbatim
      const exactModel = String(upJson.model || parsedBody.model || normalizedModels[0] || 'unknown');
      const finalBodyObj = { ...upJson, model: exactModel };
      const finalBodyText = JSON.stringify(finalBodyObj);

      const ncReceipt = signLegacySidecarReceipt({
        schema: 'paxiom.neocloud.receipt.v1',
        tsIso: new Date().toISOString(),
        ...buildPublicTopologyFields(),
        hardwareMode: resolvedHwMode,
        ...(sidecarDisclosureCeiling === 'full' ? { modelExecuted: exactModel } : {}),
        settlementMode: settlementInfo.mode,
        amountAtomic: settlementInfo.amountAtomic.toString()
      });
      const paxiomReceiptHdr = signPaxiomReceiptV0({
        resourceUrl: urlObj.toString(),
        outputObj: finalBodyObj,
        statusCode: 200,
        settlementInfo,
        modelExecuted: exactModel
      });

      res.writeHead(200, {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        'payment-receipt': paxiomReceiptHdr,
        'x-paxiom-neocloud-receipt': ncReceipt,
        'x-paxiom-hardware-mode': resolvedHwMode,
        ...(sidecarDisclosureCeiling === 'full' ? { 'x-paxiom-grid-zone': resolvedZone } : {}),
        ...(cleanGpuTeeEatToken && sidecarDisclosureCeiling !== 'zero_topology' ? { 'x-paxiom-gpu-tee-eat': cleanGpuTeeEatToken } : {}),
        ...(attestationState.attestationToken ? { 'x-paxiom-attestation': attestationState.attestationToken } : {}),
        ...(paymentRespHeader ? { 'payment-response': paymentRespHeader } : {})
      });
      return res.end(finalBodyText);
    } catch (err) {
      res.writeHead(504, { 'content-type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ ok: false, error: `upstream_error:${String(err?.message || err)}` }));
    } finally {
      clearTimeout(timer);
    }
  }

  const server = http.createServer((req, res) => {
    handleHttp(req, res).catch((err) => {
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: String(err?.message || 'internal_sidecar_error') }));
      } else if (!res.writableEnded) {
        res.end();
      }
    });
  });

  function zeroizeRamSecrets() {
    for (const b of leaseKeyHashBuffers) {
      b.fill(0);
    }
    upstreamBearerBuf.fill(0);
    canaryTokenBuf.fill(0);
    canaryTokenDigestBuf.fill(0);
    usedNonces.clear();
    privateKeyObj = null;
    sidecarZeroized = true;
  }

  return {
    server,
    handleHttp,
    buildManifest,
    buildWellKnownKeys,
    renewPaxiomAttestation,
    getAttestationStatus: () => ({ ...attestationState }),
    zeroizeRamSecrets,
    isZeroized: () => sidecarZeroized,
    receiptKeyId: resolvedKeyId,
    receiptPublicKeyBase64: publicKeyBase64,
    getPublicKeyPem: () => publicKeyPem,
    getCanaryBearerTokenForEnclave: () => (sidecarZeroized ? '' : canaryTokenBuf.toString('hex')),
    getStats: () => ({ ...stats, totalSettledAtomic: stats.totalSettledAtomic.toString() })
  };
}

export async function startNeocloudX402Sidecar({
  host = '127.0.0.1',
  port = 8402,
  ...sidecarOptions
} = {}) {
  const sidecar = createNeocloudX402Sidecar(sidecarOptions);
  await new Promise((resolve, reject) => {
    sidecar.server.once('error', reject);
    sidecar.server.listen(Number(port), host, resolve);
  });
  let refreshTimer = null;
  if (sidecarOptions.autoRegister && sidecarOptions.publicOrigin) {
    const refreshMs = Math.max(60_000, Number(sidecarOptions.attestationRefreshMs) || 45 * 60 * 1000);
    sidecar.renewPaxiomAttestation().catch(() => {});
    refreshTimer = setInterval(() => {
      sidecar.renewPaxiomAttestation().catch(() => {});
    }, refreshMs);
    if (refreshTimer && typeof refreshTimer.unref === 'function') {
      refreshTimer.unref();
    }
  }
  const addr = sidecar.server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : Number(port);
  const displayHost = host === '0.0.0.0' || host === '::' ? '127.0.0.1' : host;
  const baseUrl = `http://${displayHost}:${actualPort}`;
  return {
    ...sidecar,
    host,
    port: actualPort,
    baseUrl,
    manifestUrl: `${baseUrl}/.well-known/paxiom-neocloud.json`,
    keysUrl: `${baseUrl}/.well-known/x402-keys.json`,
    openAiBaseUrl: `${baseUrl}/v1`,
    close: () =>
      new Promise((resolve) => {
        if (refreshTimer) {
          clearInterval(refreshTimer);
          refreshTimer = null;
        }
        sidecar.server.close(() => {
          sidecar.zeroizeRamSecrets();
          resolve();
        });
      })
  };
}

export const SUPPORTED_PRIVACY_PROFILES = Object.freeze([
  'gpu_tee_crown_jewel',
  'maximum_dark',
  'uki_zero_topology',
  'spv_covenant',
  'regulated_escrow',
  'full_audit'
]);
export const SUPPORTED_EXECUTION_POSTURES = Object.freeze([
  'standard_enclave',
  'zero_operator_uki',
  'sealed_blind_uki',
  'gpu_tee_verified'
]);
export const SUPPORTED_PERSISTENCE_MODES = Object.freeze([
  'ephemeral_ram',
  'commitments_only',
  'sealed_journal'
]);
export const SUPPORTED_DISCLOSURE_MODES = Object.freeze([
  'zero_topology',
  'facility_only',
  'full'
]);
export const SUPPORTED_BLIND_ROUTING_MODES = Object.freeze([
  'off',
  'auto',
  'surrogate_anywhere',
  'shatter_multi_provider',
  'require_gpu_tee'
]);

export function buildConsumerPrivacyPostureHeaders({
  privacyProfile = '',
  executionPosture = '',
  persistenceMode = '',
  disclosureMode = '',
  blindRouting = ''
} = {}) {
  const out = {};
  const prof = String(privacyProfile || '').trim().toLowerCase();
  if (prof) {
    if (!SUPPORTED_PRIVACY_PROFILES.includes(prof) && prof !== 'zero_exposure') {
      throw new Error(`Unsupported privacyProfile "${prof}". Supported: ${SUPPORTED_PRIVACY_PROFILES.join(', ')}`);
    }
    out['x-paxiom-privacy-profile'] = prof;
  }
  const exec = String(executionPosture || '').trim().toLowerCase();
  if (exec) {
    if (!SUPPORTED_EXECUTION_POSTURES.includes(exec)) {
      throw new Error(`Unsupported executionPosture "${exec}". Supported: ${SUPPORTED_EXECUTION_POSTURES.join(', ')}`);
    }
    out['x-paxiom-execution-posture'] = exec;
  }
  const persist = String(persistenceMode || '').trim().toLowerCase();
  if (persist) {
    if (!SUPPORTED_PERSISTENCE_MODES.includes(persist)) {
      throw new Error(`Unsupported persistenceMode "${persist}". Supported: ${SUPPORTED_PERSISTENCE_MODES.join(', ')}`);
    }
    out['x-paxiom-persistence-mode'] = persist;
  }
  const disc = String(disclosureMode || '').trim().toLowerCase();
  if (disc) {
    if (!SUPPORTED_DISCLOSURE_MODES.includes(disc)) {
      throw new Error(`Unsupported disclosureMode "${disc}". Supported: ${SUPPORTED_DISCLOSURE_MODES.join(', ')}`);
    }
    out['x-paxiom-disclosure-mode'] = disc;
  }
  const blind = String(blindRouting || '').trim().toLowerCase();
  if (blind) {
    if (!SUPPORTED_BLIND_ROUTING_MODES.includes(blind)) {
      throw new Error(`Unsupported blindRouting "${blind}". Supported: ${SUPPORTED_BLIND_ROUTING_MODES.join(', ')}`);
    }
    out['x-paxiom-blind-routing'] = blind;
  }
  return out;
}

function decodeB64UrlBuf(b64u) {
  const norm = String(b64u || '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = norm.length % 4 === 0 ? '' : '='.repeat(4 - (norm.length % 4));
  return Buffer.from(norm + pad, 'base64');
}

/**
 * Offline Cryptographic NVIDIA NRAs / SPDM GPU-TEE EAT Verifier (ES384, ES256, EdDSA).
 * Enforces Hopper CC-On / Blackwell TEE-IO hardware mode, rejects 'devtools' debug mode,
 * verifies secure boot & RIM measurements, and enforces eat_nonce binding to prevent quote replay.
 */
export function verifyGpuTeeAttestationBundle({
  eatJwt = '',
  trustedIssuerPublicKeys = [],
  expectedNonceSha256 = null,
  nowMs = Date.now(),
  maxAgeSec = 3600
} = {}) {
  const token = String(eatJwt || '').trim();
  if (!token) return { valid: false, reason: 'missing_gpu_tee_eat_token' };
  const parts = token.split('.');
  if (parts.length !== 3) return { valid: false, reason: 'malformed_gpu_tee_jwt' };
  let header;
  let claims;
  try {
    header = JSON.parse(decodeB64UrlBuf(parts[0]).toString('utf8'));
    claims = JSON.parse(decodeB64UrlBuf(parts[1]).toString('utf8'));
  } catch {
    return { valid: false, reason: 'invalid_gpu_tee_jwt_json' };
  }
  const alg = String(header?.alg || '').trim().toUpperCase();
  if (alg !== 'ES384' && alg !== 'ES256' && alg !== 'EDDSA') {
    return { valid: false, reason: `unsupported_gpu_tee_jwt_alg:${alg || 'none'}` };
  }
  const keys = Array.isArray(trustedIssuerPublicKeys) ? trustedIssuerPublicKeys.filter(Boolean) : [];
  if (keys.length === 0) return { valid: false, reason: 'no_trusted_gpu_attestation_keys_configured' };

  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8');
  const sigBuf = decodeB64UrlBuf(parts[2]);
  let sigOk = false;
  for (const rawKey of keys) {
    try {
      const pubObj = typeof rawKey === 'string'
        ? crypto.createPublicKey(rawKey)
        : (rawKey && typeof rawKey === 'object' && rawKey.kty
            ? crypto.createPublicKey({ key: rawKey, format: 'jwk' })
            : rawKey);
      if (alg === 'EDDSA') {
        if (crypto.verify(null, signingInput, pubObj, sigBuf)) { sigOk = true; break; }
      } else if (
        crypto.verify(alg === 'ES384' ? 'sha384' : 'sha256', signingInput, { key: pubObj, dsaEncoding: 'ieee-p1363' }, sigBuf)
      ) {
        sigOk = true;
        break;
      }
    } catch {
      // try next key
    }
  }
  if (!sigOk) return { valid: false, reason: 'invalid_gpu_tee_eat_signature' };

  const nowSec = Math.floor(nowMs / 1000);
  const exp = Number(claims?.exp);
  const iat = Number(claims?.iat);
  if (!Number.isFinite(exp) || !Number.isFinite(iat)) return { valid: false, reason: 'missing_gpu_tee_eat_timestamps' };
  if (nowSec > exp + 30) return { valid: false, reason: 'gpu_tee_eat_expired' };
  if (iat > nowSec + 60 || (nowSec - iat) > maxAgeSec) return { valid: false, reason: 'gpu_tee_eat_stale_or_future_iat' };

  const ccMode = String(claims['x-nv-gpu-cc-mode'] || claims.cc_mode || '').trim().toLowerCase();
  if (ccMode === 'devtools') return { valid: false, reason: 'gpu_tee_devtools_mode_rejected' };
  if (ccMode !== 'on' && ccMode !== 'tee-io') return { valid: false, reason: `gpu_tee_cc_not_enabled:${ccMode || 'off'}` };

  const dbgStat = String(claims['x-nv-gpu-dbgstat'] || claims.dbgstat || '').trim().toLowerCase();
  if (dbgStat !== 'disabled-since-boot' && dbgStat !== 'disabled') {
    return { valid: false, reason: `gpu_tee_debug_facilities_enabled:${dbgStat || 'unknown'}` };
  }
  if ((claims['x-nv-gpu-secboot'] ?? claims.secboot) !== true) {
    return { valid: false, reason: 'gpu_tee_secure_boot_disabled' };
  }
  const measRes = String(claims['x-nv-gpu-measres'] || claims.measres || '').trim().toLowerCase();
  if (
    measRes !== 'success' ||
    (claims['x-nv-gpu-driver-rim-fetched'] ?? true) !== true ||
    (claims['x-nv-gpu-vbios-rim-fetched'] ?? true) !== true
  ) {
    return { valid: false, reason: 'gpu_tee_rim_measurement_failed' };
  }
  const arch = String(claims['x-nv-gpu-arch-check'] || claims['x-nv-gpu-arch'] || claims.arch || '').trim().toUpperCase();
  if (arch !== 'HOPPER' && arch !== 'BLACKWELL') {
    return { valid: false, reason: `gpu_tee_unsupported_arch:${arch || 'UNKNOWN'}` };
  }
  if (expectedNonceSha256) {
    const eatNonce = String(claims.eat_nonce || claims['x-nv-eat-nonce'] || '').trim().toLowerCase();
    if (eatNonce !== String(expectedNonceSha256).trim().toLowerCase()) {
      return { valid: false, reason: 'gpu_tee_eat_nonce_mismatch' };
    }
  }
  return {
    valid: true,
    hardwareMode: 'gpu_tee_verified',
    arch,
    ccMode,
    cudaGraphEnabled: (claims['x-paxiom-vllm-cuda-graphs'] ?? true) !== false,
    issuedAtSec: iat,
    expiresAtSec: exp
  };
}

/**
 * Standardized Token Unit (STU) Normalizer (paxiom.stu.v1):
 * Weights uncached input (1.0x), warm KV-prefix cached input (0.25x), and output (3.0x).
 */
export function computeStandardizedTokenUnits({
  promptTokens = 0,
  completionTokens = 0,
  prefixWarmHit = false,
  cachedPromptShare = 0.75
} = {}) {
  const pTok = Math.max(0, Math.floor(Number(promptTokens) || 0));
  const cTok = Math.max(0, Math.floor(Number(completionTokens) || 0));
  const cachedInputTokens = prefixWarmHit ? Math.floor(pTok * cachedPromptShare) : 0;
  const uncachedInputTokens = Math.max(0, pTok - cachedInputTokens);
  const stuExact = uncachedInputTokens + (cachedInputTokens * 0.25) + (cTok * 3.0);
  return {
    scheme: 'paxiom.stu.v1',
    uncachedInputTokens,
    cachedInputTokens,
    outputTokens: cTok,
    standardizedTokenUnits: Number(stuExact.toFixed(2))
  };
}

function sha256RawHex(input) {
  return crypto.createHash('sha256').update(String(input ?? ''), 'utf8').digest('hex');
}

export function computeBrokerBinaryMerkleRoot(hexHashes) {
  if (!Array.isArray(hexHashes) || hexHashes.length === 0) {
    return sha256RawHex('paxiom.merkle.empty.v1');
  }
  let level = hexHashes.map((h) => sha256RawHex(`leaf:${String(h || '')}`));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(sha256RawHex(`node:${left}:${right}`));
    }
    level = next;
  }
  return level[0];
}

function canonicalizeBrokerUsagePayload(ev) {
  return JSON.stringify({
    seq: ev.seq,
    tsIso: ev.tsIso,
    brokerId: ev.brokerId,
    leaseId: ev.leaseId,
    tenantId: ev.tenantId,
    legId: ev.legId,
    modelExecuted: ev.modelExecuted,
    hardwareMode: ev.hardwareMode,
    weightProvenance: ev.weightProvenance,
    gridZone: ev.gridZone,
    lmpUsdMwh: ev.lmpUsdMwh,
    rawPromptTokEst: ev.rawPromptTokEst,
    compactedPromptTok: ev.compactedPromptTok,
    completionTok: ev.completionTok,
    loopCutoffSavedTokEst: ev.loopCutoffSavedTokEst,
    hijacksBlocked: ev.hijacksBlocked,
    failovers: ev.failovers,
    latencyMs: ev.latencyMs,
    receiptSha256: ev.receiptSha256
  });
}

function computeBrokerCovenantLeafV2(cov) {
  const canonical = JSON.stringify({
    seq: cov.seq,
    tsIso: cov.tsIso,
    brokerId: cov.brokerId,
    leaseId: cov.leaseId,
    tenantBlindTag: cov.tenantBlindTag,
    rawPromptTokEst: cov.rawPromptTokEst,
    compactedPromptTok: cov.compactedPromptTok,
    completionTok: cov.completionTok,
    loopCutoffSavedTokEst: cov.loopCutoffSavedTokEst,
    hijacksBlocked: cov.hijacksBlocked,
    failovers: cov.failovers,
    latencyMs: cov.latencyMs,
    receiptSha256: cov.receiptSha256
  });
  return sha256RawHex(`paxiom.leaf.covenant.v2:${canonical}`);
}

function computeBrokerAttributeLeafV2(kind, saltHex, claim) {
  let canonical;
  if (kind === 'tenant') {
    canonical = JSON.stringify({ tenantId: claim.tenantId });
  } else if (kind === 'facility') {
    canonical = JSON.stringify({
      legId: claim.legId,
      hardwareMode: claim.hardwareMode,
      weightProvenance: claim.weightProvenance
    });
  } else if (kind === 'routing') {
    canonical = JSON.stringify({
      gridZone: claim.gridZone,
      lmpUsdMwh: claim.lmpUsdMwh,
      modelExecuted: claim.modelExecuted
    });
  } else {
    throw new Error(`unsupported_leaf_kind:${kind}`);
  }
  return sha256RawHex(`paxiom.leaf.${kind}.v2:${saltHex}:${canonical}`);
}

/**
 * Zero-trust offline verifier for `GET /v1/partner/rollup?includeWitness=true`
 * (`paxiom.interval-witness.v2` selective-disclosure 4-leaf salted Merkle trees & legacy `v1`, DOI: 10.5281/zenodo.25503228).
 */
export function verifyBrokerIntervalWitnessOffline(rollupOrWitness) {
  if (!rollupOrWitness || typeof rollupOrWitness !== 'object') {
    return { valid: false, reason: 'missing_witness' };
  }
  const isRollupEnvelope = Boolean(rollupOrWitness.checkpointWitness && typeof rollupOrWitness.checkpointWitness === 'object');
  const witness = isRollupEnvelope ? rollupOrWitness.checkpointWitness : rollupOrWitness;
  if (!Array.isArray(witness.entries)) {
    return { valid: false, reason: 'missing_witness_entries_pass_includeWitness_true' };
  }
  const entries = witness.entries;
  let runningRoot = String(witness.startRoot || '');
  if (!/^[0-9a-f]{64}$/.test(runningRoot)) {
    return { valid: false, reason: 'invalid_start_root' };
  }
  const isV2 = witness.scheme === 'paxiom.interval-witness.v2' ||
    (entries.length > 0 && Number(entries[0]?.witnessVersion) === 2);

  const receiptHashes = [];
  const uniqueTenants = new Set();
  const disclosedCounts = { tenant: 0, facility: 0, routing: 0 };

  for (let i = 0; i < entries.length; i += 1) {
    const ev = entries[i];
    if (!ev || typeof ev !== 'object') {
      return { valid: false, reason: `malformed_entry_at_index_${i}` };
    }
    if (ev.prevRoot !== runningRoot) {
      return { valid: false, reason: `chain_break_at_index_${i}` };
    }
    let expectedEntryHash;
    if (isV2 || Number(ev.witnessVersion) === 2) {
      const cov = ev.covenant;
      const lh = ev.leafHashes;
      if (!cov || typeof cov !== 'object' || !lh || typeof lh !== 'object') {
        return { valid: false, reason: `missing_v2_covenant_or_leaves_at_index_${i}` };
      }
      if (lh.covenant !== computeBrokerCovenantLeafV2(cov)) {
        return { valid: false, reason: `covenant_leaf_mismatch_at_index_${i}` };
      }
      if (ev.receiptSha256 !== undefined && ev.receiptSha256 !== cov.receiptSha256) {
        return { valid: false, reason: `top_level_receipt_hash_mismatch_at_index_${i}` };
      }
      for (const kind of ['tenant', 'facility', 'routing']) {
        if (!/^[0-9a-f]{64}$/.test(String(lh[kind] || ''))) {
          return { valid: false, reason: `invalid_${kind}_leaf_hash_at_index_${i}` };
        }
        const disc = ev.disclosed && ev.disclosed[kind];
        if (disc) {
          const expectedLeaf = computeBrokerAttributeLeafV2(kind, String(disc.salt || ''), disc.claim || {});
          if (lh[kind] !== expectedLeaf) {
            return { valid: false, reason: `disclosed_${kind}_hash_mismatch_at_index_${i}` };
          }
          if (kind === 'tenant' && ev.tenantId !== undefined && ev.tenantId !== disc.claim.tenantId) {
            return { valid: false, reason: `top_level_tenant_mismatch_at_index_${i}` };
          }
          if (kind === 'facility') {
            if (ev.legId !== undefined && ev.legId !== disc.claim.legId) {
              return { valid: false, reason: `top_level_leg_mismatch_at_index_${i}` };
            }
            if (ev.hardwareMode !== undefined && ev.hardwareMode !== disc.claim.hardwareMode) {
              return { valid: false, reason: `top_level_hardware_mode_mismatch_at_index_${i}` };
            }
          }
          if (kind === 'routing') {
            if (ev.gridZone !== undefined && ev.gridZone !== disc.claim.gridZone) {
              return { valid: false, reason: `top_level_grid_zone_mismatch_at_index_${i}` };
            }
            if (ev.lmpUsdMwh !== undefined && ev.lmpUsdMwh !== disc.claim.lmpUsdMwh) {
              return { valid: false, reason: `top_level_power_price_mismatch_at_index_${i}` };
            }
            if (ev.modelExecuted !== undefined && ev.modelExecuted !== disc.claim.modelExecuted) {
              return { valid: false, reason: `top_level_model_mismatch_at_index_${i}` };
            }
          }
          disclosedCounts[kind] += 1;
        }
      }
      expectedEntryHash = computeBrokerBinaryMerkleRoot([lh.covenant, lh.tenant, lh.facility, lh.routing]);
      if (cov.tenantBlindTag) uniqueTenants.add(String(cov.tenantBlindTag));
      receiptHashes.push(String(cov.receiptSha256 || ''));
    } else {
      expectedEntryHash = sha256RawHex(canonicalizeBrokerUsagePayload(ev));
      if (ev.tenantId) uniqueTenants.add(String(ev.tenantId));
      receiptHashes.push(String(ev.receiptSha256 || ''));
    }
    if (ev.entryHash !== expectedEntryHash) {
      return { valid: false, reason: `entry_hash_mismatch_at_index_${i}` };
    }
    const expectedNextRoot = sha256RawHex(`${runningRoot}:${expectedEntryHash}`);
    if (ev.stateRoot !== expectedNextRoot) {
      return { valid: false, reason: `state_root_mismatch_at_index_${i}` };
    }
    runningRoot = expectedNextRoot;
    // receiptHashes already pushed above
  }
  if (runningRoot !== witness.endRoot) {
    return { valid: false, reason: 'end_root_mismatch' };
  }
  const expectedMerkle = computeBrokerBinaryMerkleRoot(receiptHashes);
  if (expectedMerkle !== witness.receiptMerkleRoot) {
    return { valid: false, reason: 'receipt_merkle_root_mismatch' };
  }
  const firstCov = entries[0]?.covenant || entries[0] || {};
  return {
    valid: true,
    scheme: witness.scheme || (isV2 ? 'paxiom.interval-witness.v2' : 'paxiom.interval-witness.v1'),
    disclosureMode: (isRollupEnvelope ? rollupOrWitness.disclosureMode : null) || witness.disclosureMode || (isV2 ? 'zero_topology' : 'full'),
    doi: '10.5281/zenodo.25503228',
    brokerId: (isRollupEnvelope ? rollupOrWitness.brokerId : null) || firstCov.brokerId || null,
    leaseId: (isRollupEnvelope ? rollupOrWitness.leaseId : null) || firstCov.leaseId || null,
    singleLeaseContiguous: Boolean(witness.singleLeaseContiguous),
    verifiedEntries: entries.length,
    uniqueTenantCount: uniqueTenants.size,
    ...(isV2 ? { disclosedLeafCounts: disclosedCounts } : {}),
    startRoot: witness.startRoot,
    endRoot: witness.endRoot,
    receiptMerkleRoot: witness.receiptMerkleRoot,
    ...(isRollupEnvelope && rollupOrWitness.metrics ? { metrics: rollupOrWitness.metrics } : {})
  };
}

export async function fetchAndVerifyBrokerRollup(rollupUrl, {
  rollupKey = '',
  disclosure = '',
  fetchImpl = globalThis.fetch
} = {}) {
  const safeUrl = assertSafeUpstreamUrl(rollupUrl, 'rollupUrl', { requireHttpsNonLoopback: true });
  const urlObj = new URL(safeUrl);
  if (!urlObj.searchParams.get('includeWitness')) {
    urlObj.searchParams.set('includeWitness', 'true');
  }
  if (disclosure) {
    const cleanDisc = String(disclosure).trim().toLowerCase();
    if (!SUPPORTED_DISCLOSURE_MODES.includes(cleanDisc)) {
      throw new Error(`Unsupported disclosure mode "${disclosure}". Supported: ${SUPPORTED_DISCLOSURE_MODES.join(', ')}`);
    }
    urlObj.searchParams.set('disclosure', cleanDisc);
  }
  urlObj.searchParams.set('format', 'json');
  const cleanKey = String(rollupKey || process.env.PAXIOM_ROLLUP_KEY || '').trim();
  const res = await fetchImpl(urlObj.toString(), {
    method: 'GET',
    headers: {
      accept: 'application/json',
      'user-agent': `paxiom-x402-guard/${GUARD_VERSION}`,
      ...(cleanKey ? { authorization: `Bearer ${cleanKey}` } : {})
    },
    redirect: 'error'
  });
  const text = await res.text();
  if (res.status !== 200) {
    throw new Error(`Partner rollup endpoint returned HTTP ${res.status}: ${text.slice(0, 260)}`);
  }
  const rollup = JSON.parse(text);
  const verification = verifyBrokerIntervalWitnessOffline(rollup);
  return {
    ...verification,
    rollup
  };
}

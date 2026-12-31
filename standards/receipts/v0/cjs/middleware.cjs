'use strict';
// Auto-generated from src/middleware.mjs by scripts/build-cjs.mjs — do not edit directly.
const { findCanonicalEvmToken } = require('./proofs.cjs');
const crypto = require('node:crypto');
const { issueReceipt, normalizeEd25519PrivateKey, normalizeTransactionId } = require('./issue.cjs');
const { sha256Hex } = require('./hash.cjs');
const { encodeAttestationHeader } = require('./attestation.cjs');
const { ATTESTATION_HEADER_NAME, injectAttestationInto402Challenge, createAutoAttestationClient } = require('./web.cjs');

const STANDARD_RECEIPT_HEADER_NAME = 'payment-receipt';
const RECEIPT_HEADER_NAME = 'x-paxiom-receipt';


const MAX_CAPTURE_BYTES = 256 * 1024;
const DEC_UINT_RE = /^[0-9]+$/;

function extractHeader(headers, name) {
  if (!headers) return undefined;
  if (typeof headers.get === 'function') return headers.get(name) ?? undefined;
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return Array.isArray(v) ? v[0] : v;
  }
  return undefined;
}

function decodeBase64Json(headerVal) {
  if (!headerVal || typeof headerVal !== 'string') return null;
  const trimmed = headerVal.trim();
  if (!trimmed) return null;
  for (const enc of ['base64', 'base64url']) {
    try {
      const parsed = JSON.parse(Buffer.from(trimmed, enc).toString('utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
    } catch {
      // try next encoding
    }
  }
  return null;
}

function normalizeCaip2Network(rawNet) {
  if (!rawNet || typeof rawNet !== 'string') return null;
  const trimmed = rawNet.trim();
  const lower = trimmed.toLowerCase();
  if (lower === 'base') return 'eip155:8453';
  if (lower === 'base-sepolia') return 'eip155:84532';
  if (lower === 'arc' || lower === 'arc-mainnet') return 'eip155:5042';
  if (lower === 'arc-testnet') return 'eip155:5042002';
  if (lower === 'tempo' || lower === 'tempo-mainnet') return 'eip155:4217';
  if (lower === 'tempo-moderato' || lower === 'moderato' || lower === 'tempo-testnet') return 'eip155:42431';
  if (lower === 'solana' || lower === 'solana-mainnet') return 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
  if (lower === 'solana-devnet') return 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1';
  return trimmed;
}

function formatTokenDisplay(atomicStr, decimals = 6) {
  if (!DEC_UINT_RE.test(atomicStr)) return '0';
  const d = Number.isInteger(decimals) && decimals >= 0 && decimals <= 36 ? decimals : 6;
  const n = BigInt(atomicStr);
  if (d === 0) return n.toString();
  const scale = 10n ** BigInt(d);
  const whole = n / scale;
  const frac = (n % scale).toString().padStart(d, '0').replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole.toString();
}

/**
 * Parse x402 v1 / v2 HTTP headers (`PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`, `PAYMENT-REQUIRED`)
 * into normalized CAIP-2 payment & settlement fields (`network`, `scheme`, `asset`,
 * `amountAtomic`, `payer`, `payTo`, `transactionHash`).
 */
function parseX402Headers(arg1 = {}, responseHeaders = null) {
  let paymentSignature = '';
  let paymentResponse = '';
  let paymentRequired = '';
  if (
    responseHeaders !== null ||
    typeof arg1?.get === 'function' ||
    (arg1 && typeof arg1 === 'object' && !Object.hasOwn(arg1, 'paymentSignature') && !Object.hasOwn(arg1, 'paymentResponse') && !Object.hasOwn(arg1, 'paymentRequired'))
  ) {
    paymentSignature = extractHeader(arg1, 'payment-signature') || extractHeader(arg1, 'x-payment') || '';
    paymentRequired = extractHeader(arg1, 'payment-required') || extractHeader(responseHeaders, 'payment-required') || '';
    paymentResponse = extractHeader(responseHeaders, 'payment-response') || extractHeader(responseHeaders, 'x-payment-response') || extractHeader(arg1, 'payment-response') || '';
  } else if (arg1 && typeof arg1 === 'object') {
    paymentSignature = arg1.paymentSignature || '';
    paymentResponse = arg1.paymentResponse || '';
    paymentRequired = arg1.paymentRequired || '';
  }
  const sigObj = decodeBase64Json(paymentSignature);
  const resObj = decodeBase64Json(paymentResponse);
  const reqObj = decodeBase64Json(paymentRequired);

  const accepted = (sigObj && typeof sigObj.accepted === 'object' && sigObj.accepted) ||
    (reqObj && Array.isArray(reqObj.accepts) && reqObj.accepts[0]) ||
    null;
  const auth = (sigObj && sigObj.payload && typeof sigObj.payload.authorization === 'object' && sigObj.payload.authorization) || null;

  let txHash = null;
  if (resObj) {
    const rawTx = resObj.transaction || resObj.txHash || resObj.transactionHash || null;
    if (typeof rawTx === 'string' && rawTx.trim()) {
      try {
        txHash = normalizeTransactionId(rawTx.trim());
      } catch {
        txHash = null;
      }
    }
  }

  const rawNetwork = (resObj && (resObj.network || resObj.networkId)) ||
    (accepted && accepted.network) ||
    (sigObj && sigObj.network) ||
    null;
  const network = normalizeCaip2Network(rawNetwork);

  const scheme = (accepted && accepted.scheme) || (sigObj && sigObj.scheme) || null;
  const asset = (accepted && accepted.asset) || null;
  const rawAmount = (accepted && (accepted.amount ?? accepted.maxAmountRequired)) ??
    (auth && auth.value) ??
    null;
  const amountAtomic = rawAmount !== null && rawAmount !== undefined && DEC_UINT_RE.test(String(rawAmount))
    ? String(rawAmount)
    : null;

  const payTo = (accepted && accepted.payTo) || (auth && auth.to) || null;
  const payer = (resObj && resObj.payer) || (auth && auth.from) || null;
  const settlementFailed = Boolean(resObj && (resObj.success === false || Boolean(resObj.errorReason)));

  return {
    txHash,
    transactionHash: txHash,
    settlementFailed,
    network,
    scheme: typeof scheme === 'string' && scheme ? scheme : null,
    asset: typeof asset === 'string' && asset ? asset : null,
    amountAtomic,
    amountDisplay: amountAtomic ? formatTokenDisplay(amountAtomic, (network && asset && findCanonicalEvmToken(network, asset)?.decimals) ?? 6) : null,
    payer: typeof payer === 'string' && payer ? payer : null,
    payTo: typeof payTo === 'string' && payTo ? payTo : null
  };
}

/**
 * Decode an upstream Machine Payments Protocol (`mpp.dev` / `draft-httpauth-payment`)
 * `Payment-Receipt` header (`{ method, reference, status, timestamp }`) without confusing
 * it with a Paxiom `paxiom.receipt.v0` receipt.
 */
function decodeMppReceiptHeader(rawHeader) {
  const parsed = decodeBase64Json(rawHeader);
  if (!parsed || parsed.receiptVersion) return null;
  if (
    typeof parsed.status === 'string' &&
    (typeof parsed.method === 'string' || typeof parsed.reference === 'string')
  ) {
    return parsed;
  }
  return null;
}

/**
 * Parse Machine Payments Protocol (`MPP`) request (`Authorization: Payment ...`) and
 * response (`Payment-Receipt` from `mppx`) headers for collision-free Paxiom receipt binding.
 */
function parseMppHeaders(requestHeaders = null, responseHeaders = null) {
  const authHeader = extractHeader(requestHeaders, 'authorization')
    || extractHeader(requestHeaders, 'payment-authorization')
    || '';
  let mppCredentialRaw = '';
  if (typeof authHeader === 'string' && /^payment\s+/i.test(authHeader.trim())) {
    mppCredentialRaw = authHeader.trim().replace(/^payment\s+/i, '').trim();
  } else if (extractHeader(requestHeaders, 'payment-authorization')) {
    mppCredentialRaw = String(extractHeader(requestHeaders, 'payment-authorization')).trim();
  }
  const upstreamReceiptRaw = String(extractHeader(responseHeaders, STANDARD_RECEIPT_HEADER_NAME) || '').trim();
  const mppReceipt = upstreamReceiptRaw ? decodeMppReceiptHeader(upstreamReceiptRaw) : null;
  if (!mppReceipt && !mppCredentialRaw) {
    return { isMpp: false, hasUpstreamMppReceipt: false };
  }
  const method = String((mppReceipt && mppReceipt.method) || 'mpp').trim().toLowerCase();
  const reference = mppReceipt && typeof mppReceipt.reference === 'string' ? mppReceipt.reference.trim() : '';
  let txHash = null;
  if (reference) {
    try {
      txHash = normalizeTransactionId(reference);
    } catch {
      txHash = null;
    }
  }
  const network = method === 'tempo'
    ? 'eip155:4217'
    : (method === 'stripe' ? 'stripe' : (normalizeCaip2Network(method) || 'eip155:4217'));
  const asset = (mppReceipt && typeof mppReceipt.fundingCurrency === 'string' && mppReceipt.fundingCurrency.trim())
    ? mppReceipt.fundingCurrency.trim()
    : (method === 'stripe' ? 'USD' : 'USDC');
  const settlementFailed = Boolean(mppReceipt && String(mppReceipt.status).toLowerCase() === 'failed');
  const evidence = mppReceipt
    ? [
        {
          type: 'attestation',
          status: 'provided',
          hash: sha256Hex(Buffer.from(upstreamReceiptRaw, 'utf8')),
          uri: reference ? `urn:mpp:${method}:${reference}` : `urn:mpp:${method}`
        }
      ]
    : null;

  return {
    isMpp: true,
    hasUpstreamMppReceipt: Boolean(mppReceipt),
    mppReceipt,
    upstreamReceiptRaw,
    mppCredentialRaw,
    method,
    reference: reference || null,
    txHash,
    network,
    scheme: 'mpp',
    asset,
    settlementFailed,
    evidence
  };
}

function isJsonContentType(ct) {
  return !ct || ct === 'application/json' || ct.endsWith('+json');
}

function appendExposeHeaders(existing, headerNames) {
  const cur = existing ? String(existing) : '';
  const parts = cur ? cur.split(',').map((s) => s.trim()).filter(Boolean) : [];
  const lowerSet = new Set(parts.map((s) => s.toLowerCase()));
  for (const h of headerNames) {
    if (!lowerSet.has(h.toLowerCase())) {
      parts.push(h);
      lowerSet.add(h.toLowerCase());
    }
  }
  return parts.join(', ');
}

function tryCoerceAttestationToken(val) {
  if (val === null || val === undefined) return null;
  if (typeof val === 'string') {
    const trimmed = val.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (typeof val === 'object' && !Array.isArray(val)) {
    try {
      return encodeAttestationHeader(val);
    } catch {
      return null;
    }
  }
  return null;
}

function appendMppAttestationParam(wwwAuthValue, tokenStr) {
  const trimmed = wwwAuthValue.trim();
  if (!/^payment(?:\s|$)/i.test(trimmed)) return wwwAuthValue;
  if (/\bpaxiom_attestation\s*=/i.test(trimmed)) return wwwAuthValue;
  if (/^payment$/i.test(trimmed)) {
    return `${trimmed} paxiom_attestation="${tokenStr}"`;
  }
  return `${trimmed}, paxiom_attestation="${tokenStr}"`;
}

function inferPayToFromRawHeaders(rawPayReq, rawWwwAuth) {
  if (typeof rawPayReq === 'string' && rawPayReq.trim()) {
    const decoded = decodeBase64Json(rawPayReq);
    if (decoded) {
      const first = Array.isArray(decoded.accepts) && decoded.accepts.length > 0 ? decoded.accepts[0] : decoded;
      const cand = first && (first.payTo || first.receiver);
      if (typeof cand === 'string' && cand.trim()) return cand.trim();
    }
  }
  if (typeof rawWwwAuth === 'string' && /^payment\s+/i.test(rawWwwAuth.trim())) {
    const m = /\brealm\s*=\s*"([^"]+)"/i.exec(rawWwwAuth);
    if (m && m[1].trim()) return m[1].trim();
  }
  return null;
}

function buildNodeAutoAttestationClient({
  autoAttest,
  fallbackOrigin,
  fallbackPayTo,
  fallbackKeyId,
  fallbackPrivateKey,
  defaultEagerRefresh = false
}) {
  if (!autoAttest) return null;
  if (typeof autoAttest === 'object' && typeof autoAttest.getToken === 'function') {
    return autoAttest;
  }
  const autoOpts = typeof autoAttest === 'object' ? autoAttest : {};
  if (autoOpts.enabled === false) return null;
  const effectiveOrigin = autoOpts.origin || fallbackOrigin || null;
  const effectivePayTo = autoOpts.payTo || fallbackPayTo || null;
  if (!effectiveOrigin || !effectivePayTo) return null;

  let signRenewalProof = autoOpts.signRenewalProof;
  const keyToUse = autoOpts.privateKey || fallbackPrivateKey;
  if (typeof signRenewalProof !== 'function' && keyToUse) {
    try {
      const privObj = normalizeEd25519PrivateKey(keyToUse);
      signRenewalProof = (canonicalPayload) =>
        crypto.sign(null, Buffer.from(canonicalPayload, 'utf8'), privObj).toString('base64');
    } catch {
      // fall through to WebCrypto privateKey handling if non-Node key type
    }
  }

  try {
    return createAutoAttestationClient({
      ...autoOpts,
      origin: effectiveOrigin,
      payTo: String(effectivePayTo),
      keyId: autoOpts.keyId || fallbackKeyId,
      privateKey: keyToUse,
      ...(typeof signRenewalProof === 'function' ? { signRenewalProof } : {}),
      eagerRefresh: autoOpts.eagerRefresh !== undefined ? Boolean(autoOpts.eagerRefresh) : defaultEagerRefresh
    });
  } catch {
    return null;
  }
}

/**
 * Wrap a Web Standard `(request: Request) => Promise<Response>` handler (Hono,
 * Cloudflare Workers, Next.js App Router, Bun, Node fetch adapters) so every 2xx
 * response (JSON via `jcs-sha256` or non-JSON text/binary via `raw-sha256`, up to 256 KiB)
 * emits signed `Payment-Receipt` and `X-Paxiom-Receipt` headers.
 */
function withPaxiomReceipt(handler, options = {}) {
  const {
    privateKey: rawPrivateKey,
    privateKeyPem,
    issuer,
    serviceName,
    paymentDefaults = {},
    resolvePayment,
    onReceipt,
    attestation,
    autoAttest
  } = options;
  const privateKey = rawPrivateKey || privateKeyPem;
  if (!privateKey) throw new TypeError('withPaxiomReceipt requires options.privateKey');
  if (!issuer || !issuer.name || !issuer.keyId) {
    throw new TypeError('withPaxiomReceipt requires options.issuer { name, keyId }');
  }

  let autoClient =
    autoAttest && typeof autoAttest === 'object' && typeof autoAttest.getToken === 'function'
      ? autoAttest
      : null;

  return async function paxiomWrappedFetchHandler(request, ...rest) {
    const clonedReq = request.clone();
    const rawReqBytes = new Uint8Array(await clonedReq.arrayBuffer());
    const response = await handler(request, ...rest);

    if (response && response.status === 402) {
      let attToken = null;
      if (typeof attestation === 'function') {
        try {
          attToken = tryCoerceAttestationToken(await attestation({ request, response }));
        } catch {
          attToken = null;
        }
      } else if (attestation !== undefined && attestation !== null) {
        attToken = tryCoerceAttestationToken(attestation);
      }
      if (!attToken && autoAttest) {
        if (!autoClient) {
          let reqOrigin = issuer.uri || null;
          if (!reqOrigin && request && request.url) {
            try {
              reqOrigin = new URL(request.url).origin;
            } catch {
              reqOrigin = null;
            }
          }
          const inferredPayTo =
            issuer.payTo ||
            paymentDefaults.payTo ||
            inferPayToFromRawHeaders(
              response.headers.get('payment-required'),
              response.headers.get('www-authenticate')
            );
          autoClient = buildNodeAutoAttestationClient({
            autoAttest,
            fallbackOrigin: reqOrigin,
            fallbackPayTo: inferredPayTo,
            fallbackKeyId: issuer.keyId,
            fallbackPrivateKey: privateKey,
            defaultEagerRefresh: false
          });
        }
        if (autoClient) {
          attToken = autoClient.getToken();
          if (!attToken && typeof autoClient.refreshNow === 'function') {
            attToken = await autoClient.refreshNow();
          }
        }
      }
      if (!attToken) {
        return response;
      }

      const headers402 = new Headers(response.headers);
      headers402.set('X-Paxiom-Attestation', attToken);

      const rawPayReq = headers402.get('payment-required');
      if (rawPayReq) {
        const decodedChallenge = decodeBase64Json(rawPayReq);
        if (decodedChallenge) {
          const badgedChallenge = injectAttestationInto402Challenge(decodedChallenge, attToken);
          headers402.set(
            'Payment-Required',
            Buffer.from(JSON.stringify(badgedChallenge), 'utf8').toString('base64')
          );
        }
      }

      const rawWwwAuth = headers402.get('www-authenticate');
      if (rawWwwAuth && /^payment(?:\s|$)/i.test(rawWwwAuth.trim())) {
        headers402.set('WWW-Authenticate', appendMppAttestationParam(rawWwwAuth, attToken));
      }

      headers402.set(
        'access-control-expose-headers',
        appendExposeHeaders(headers402.get('access-control-expose-headers'), [
          'X-Paxiom-Attestation',
          ...(headers402.has('payment-required') ? ['Payment-Required'] : [])
        ])
      );

      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: headers402
      });
    }

    if (!response || response.status < 200 || response.status >= 300) {
      return response;
    }
    if (rawReqBytes.byteLength > MAX_CAPTURE_BYTES) {
      return response;
    }

    const rawResBytes = new Uint8Array(await response.clone().arrayBuffer());
    if (rawResBytes.byteLength > MAX_CAPTURE_BYTES) {
      return response;
    }

    const contentType = (response.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
    const jsonMode = isJsonContentType(contentType);
    let outputForIssue;
    let canonicalization;
    if (jsonMode) {
      try {
        outputForIssue = JSON.parse(Buffer.from(rawResBytes).toString('utf8'));
        canonicalization = 'jcs-sha256';
      } catch {
        if (!contentType) {
          outputForIssue = Buffer.from(rawResBytes);
          canonicalization = 'raw-sha256';
        } else {
          return response;
        }
      }
    } else {
      outputForIssue = Buffer.from(rawResBytes);
      canonicalization = 'raw-sha256';
    }

    const paymentSigHeader = extractHeader(request.headers, 'payment-signature')
      || extractHeader(request.headers, 'x-payment')
      || '';
    const paymentResHeader = extractHeader(response.headers, 'payment-response')
      || extractHeader(response.headers, 'x-payment-response')
      || '';
    const paymentReqHeader = extractHeader(response.headers, 'payment-required') || '';
    const parsedX402 = parseX402Headers({
      paymentSignature: paymentSigHeader,
      paymentResponse: paymentResHeader,
      paymentRequired: paymentReqHeader
    });
    const parsedMpp = parseMppHeaders(request.headers, response.headers);
    const useMpp = Boolean(parsedMpp.isMpp && !paymentSigHeader && !paymentResHeader);
    const txHash = useMpp ? parsedMpp.txHash : parsedX402.txHash;

    const dynamicPayment = typeof resolvePayment === 'function'
      ? await resolvePayment({ request, response, txHash, parsedX402, parsedMpp })
      : {};

    const effectivePayloadToken = paymentSigHeader || (useMpp && parsedMpp.mppCredentialRaw ? parsedMpp.mppCredentialRaw : 'none');
    const payment = {
      scheme: (useMpp ? parsedMpp.scheme : parsedX402.scheme) || 'x402',
      network: (useMpp ? parsedMpp.network : parsedX402.network) || 'eip155:8453',
      asset: (useMpp ? parsedMpp.asset : parsedX402.asset) || 'USDC',
      amountAtomic: parsedX402.amountAtomic || '0',
      amountDisplay: parsedX402.amountDisplay || '0',
      ...(parsedX402.payer ? { payer: parsedX402.payer } : {}),
      ...(parsedX402.payTo ? { payTo: parsedX402.payTo } : {}),
      ...(paymentReqHeader ? { paymentRequirements: paymentReqHeader } : {}),
      paymentPayload: effectivePayloadToken,
      ...paymentDefaults,
      ...dynamicPayment,
      settlement: {
        status: (useMpp ? parsedMpp.settlementFailed : parsedX402.settlementFailed)
          ? 'failed'
          : (txHash
            ? 'claimed_not_checked'
            : ((paymentSigHeader || (useMpp && (parsedMpp.hasUpstreamMppReceipt || parsedMpp.mppCredentialRaw)))
              ? 'verify_only'
              : 'not_required')),
        transactionHash: txHash,
        checkedByVerifier: false,
        ...(paymentDefaults.settlement || {}),
        ...(dynamicPayment && dynamicPayment.settlement ? dynamicPayment.settlement : {})
      }
    };

    const { receipt, receiptHeader } = issueReceipt({
      privateKey,
      issuer,
      service: {
        name: serviceName || issuer.name,
        resource: request.url,
        method: request.method
      },
      request: {
        method: request.method,
        resource: request.url,
        body: rawReqBytes.length > 0 ? Buffer.from(rawReqBytes) : ''
      },
      payment,
      output: outputForIssue,
      mimeType: contentType || (canonicalization === 'jcs-sha256' ? 'application/json' : 'application/octet-stream'),
      canonicalization,
      statusCode: response.status,
      ...(parsedMpp.evidence ? { evidence: parsedMpp.evidence } : {})
    });

    if (typeof onReceipt === 'function') {
      Promise.resolve(onReceipt(receipt)).catch(() => {});
    }

    const headers = new Headers(response.headers);
    if (!parsedMpp.hasUpstreamMppReceipt) {
      headers.set(STANDARD_RECEIPT_HEADER_NAME, receiptHeader);
    }
    headers.set(RECEIPT_HEADER_NAME, receiptHeader);
    headers.set(
      'access-control-expose-headers',
      appendExposeHeaders(headers.get('access-control-expose-headers'), [
        'Payment-Receipt',
        'X-Paxiom-Receipt'
      ])
    );

    return new Response(rawResBytes, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  };
}

const SAFE_HOST_RE = /^(?:[A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])(?::\d{1,5})?$/;

function resolveSafeOrigin(baseUrl, req) {
  if (baseUrl) return String(baseUrl).replace(/\/+$/, '');
  const rawHost = req && req.headers && typeof req.headers.host === 'string' ? req.headers.host.trim() : '';
  if (rawHost && SAFE_HOST_RE.test(rawHost)) {
    const scheme = req && req.socket && req.socket.encrypted ? 'https' : 'http';
    return `${scheme}://${rawHost}`;
  }
  return 'http://localhost';
}

/**
 * Node `http` / Express / Connect middleware `(req, res, next)` that signs 2xx
 * JSON (`jcs-sha256`) and non-JSON (`raw-sha256`) responses and attaches both
 * `Payment-Receipt` and `X-Paxiom-Receipt`.
 */
function createReceiptMiddleware(options = {}) {
  const {
    privateKey: rawPrivateKey,
    privateKeyPem,
    issuer,
    serviceName,
    baseUrl = '',
    paymentDefaults = {},
    resolvePayment,
    onReceipt,
    attestation,
    autoAttest
  } = options;
  const privateKey = rawPrivateKey || privateKeyPem;
  if (!privateKey) throw new TypeError('createReceiptMiddleware requires options.privateKey');
  if (!issuer || !issuer.name || !issuer.keyId) {
    throw new TypeError('createReceiptMiddleware requires options.issuer { name, keyId }');
  }
  if (typeof resolvePayment === 'function' && resolvePayment.constructor && resolvePayment.constructor.name === 'AsyncFunction') {
    throw new TypeError(
      'createReceiptMiddleware requires a synchronous resolvePayment callback (use withPaxiomReceipt for async callbacks, or pre-populate req.paxiomPayment / res.locals.paxiomPayment before res.end)'
    );
  }

  let autoClient = autoAttest
    ? buildNodeAutoAttestationClient({
        autoAttest,
        fallbackOrigin: issuer.uri || baseUrl || null,
        fallbackPayTo: issuer.payTo || paymentDefaults.payTo || null,
        fallbackKeyId: issuer.keyId,
        fallbackPrivateKey: privateKey,
        defaultEagerRefresh: true
      })
    : null;

  return function paxiomReceiptMiddleware(req, res, next) {
    const reqChunks = [];
    let capturedBytes = 0;
    let reqCapped = false;
    let badged402 = false;

    const apply402BadgeToNodeRes = () => {
      if (badged402 || res.headersSent) return;
      let attToken = null;
      if (typeof attestation === 'function') {
        try {
          const val = attestation({ req, res });
          if (!val || typeof val.then !== 'function') {
            attToken = tryCoerceAttestationToken(val);
          }
        } catch {
          attToken = null;
        }
      } else if (attestation !== undefined && attestation !== null) {
        attToken = tryCoerceAttestationToken(attestation);
      }

      if (!attToken && autoAttest) {
        if (!autoClient) {
          const inferredPayTo =
            issuer.payTo ||
            paymentDefaults.payTo ||
            inferPayToFromRawHeaders(
              String(res.getHeader('payment-required') || ''),
              String(res.getHeader('www-authenticate') || '')
            );
          autoClient = buildNodeAutoAttestationClient({
            autoAttest,
            fallbackOrigin: issuer.uri || resolveSafeOrigin(baseUrl, req),
            fallbackPayTo: inferredPayTo,
            fallbackKeyId: issuer.keyId,
            fallbackPrivateKey: privateKey,
            defaultEagerRefresh: true
          });
        }
        if (autoClient) {
          attToken = autoClient.getToken();
          if (!attToken && typeof autoClient.refreshNow === 'function') {
            void autoClient.refreshNow();
          }
        }
      }

      if (!attToken) return;
      badged402 = true;
      res.setHeader('X-Paxiom-Attestation', attToken);

      const rawPayReq = res.getHeader('payment-required');
      if (typeof rawPayReq === 'string' && rawPayReq.trim()) {
        const decodedChallenge = decodeBase64Json(rawPayReq);
        if (decodedChallenge) {
          const badgedChallenge = injectAttestationInto402Challenge(decodedChallenge, attToken);
          res.setHeader(
            'Payment-Required',
            Buffer.from(JSON.stringify(badgedChallenge), 'utf8').toString('base64')
          );
        }
      }

      const rawWwwAuth = res.getHeader('www-authenticate');
      if (typeof rawWwwAuth === 'string' && /^payment(?:\s|$)/i.test(rawWwwAuth.trim())) {
        res.setHeader('WWW-Authenticate', appendMppAttestationParam(rawWwwAuth, attToken));
      }

      res.setHeader(
        'Access-Control-Expose-Headers',
        appendExposeHeaders(res.getHeader('access-control-expose-headers'), [
          'X-Paxiom-Attestation',
          ...(res.getHeader('payment-required') ? ['Payment-Required'] : [])
        ])
      );
    };

    if (typeof res.writeHead === 'function') {
      const origWriteHead = res.writeHead.bind(res);
      res.writeHead = function wrappedWriteHead(statusCode, arg2, arg3) {
        if (Number(statusCode) === 402 && !res.headersSent && !badged402) {
          try {
            if (arg2 && typeof arg2 === 'object' && !Array.isArray(arg2)) {
              for (const [k, v] of Object.entries(arg2)) {
                if (v !== undefined) res.setHeader(k, v);
              }
              apply402BadgeToNodeRes();
              return origWriteHead(statusCode);
            }
            if (typeof arg2 === 'string' && arg3 && typeof arg3 === 'object' && !Array.isArray(arg3)) {
              for (const [k, v] of Object.entries(arg3)) {
                if (v !== undefined) res.setHeader(k, v);
              }
              apply402BadgeToNodeRes();
              return origWriteHead(statusCode, arg2);
            }
            apply402BadgeToNodeRes();
          } catch {
            // Fall through to origWriteHead cleanly
          }
        }
        return origWriteHead(statusCode, arg2, arg3);
      };
    }

    if (req.body !== undefined && typeof req.body === 'object' && req.body !== null) {
      const serialized = Buffer.from(JSON.stringify(req.body), 'utf8');
      if (serialized.length > MAX_CAPTURE_BYTES) {
        reqCapped = true;
      } else {
        reqChunks.push(serialized);
        capturedBytes = serialized.length;
      }
    } else if (typeof req.on === 'function') {
      req.on('data', (c) => {
        if (reqCapped) return;
        const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
        if (capturedBytes + buf.length > MAX_CAPTURE_BYTES) {
          reqCapped = true;
          reqChunks.length = 0;
          return;
        }
        reqChunks.push(buf);
        capturedBytes += buf.length;
      });
    }

    const origEnd = res.end.bind(res);
    const resChunks = [];
    let resBytes = 0;
    let resCapped = false;
    const origWrite = res.write.bind(res);

    res.write = function wrappedWrite(chunk, encoding, cb) {
      if (chunk && !resCapped) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding);
        if (resBytes + buf.length > MAX_CAPTURE_BYTES) {
          resCapped = true;
          resChunks.length = 0;
        } else {
          resChunks.push(buf);
          resBytes += buf.length;
        }
      }
      return origWrite(chunk, encoding, cb);
    };

    res.end = function wrappedEnd(chunk, encoding, cb) {
      if (chunk && typeof chunk !== 'function' && !resCapped) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding);
        if (resBytes + buf.length > MAX_CAPTURE_BYTES) {
          resCapped = true;
          resChunks.length = 0;
        } else {
          resChunks.push(buf);
          resBytes += buf.length;
        }
      }
      try {
        const status = res.statusCode || 200;
        if (!res.headersSent && status === 402 && !badged402) {
          apply402BadgeToNodeRes();
        } else if (!reqCapped && !resCapped) {
          const ctHeader = String(res.getHeader('content-type') || '').split(';')[0].trim().toLowerCase();
          if (!res.headersSent && status >= 200 && status < 300) {
            const fullBuf = Buffer.concat(resChunks);
            const jsonMode = isJsonContentType(ctHeader);
            let outputForIssue;
            let canonicalization;
            let skipSign = false;
            if (jsonMode) {
              try {
                outputForIssue = JSON.parse(fullBuf.toString('utf8'));
                canonicalization = 'jcs-sha256';
              } catch {
                if (!ctHeader) {
                  outputForIssue = fullBuf;
                  canonicalization = 'raw-sha256';
                } else {
                  skipSign = true;
                }
              }
            } else {
              outputForIssue = fullBuf;
              canonicalization = 'raw-sha256';
            }

            if (!skipSign) {
              const origin = resolveSafeOrigin(baseUrl, req);
              const rawPath = String(req.originalUrl || req.url || '/');
              const safePath = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
              const resource = `${origin}${safePath}`;
              const paymentSigHeader = extractHeader(req.headers, 'payment-signature')
                || extractHeader(req.headers, 'x-payment')
                || '';
              const paymentResHeader = String(res.getHeader('payment-response') || res.getHeader('x-payment-response') || '');
              const paymentReqHeader = String(res.getHeader('payment-required') || '');
              const parsedX402 = parseX402Headers({
                paymentSignature: paymentSigHeader,
                paymentResponse: paymentResHeader,
                paymentRequired: paymentReqHeader
              });
              const existingPayReceiptHdr = String(res.getHeader('payment-receipt') || '');
              const parsedMpp = parseMppHeaders(req.headers, { 'payment-receipt': existingPayReceiptHdr });
              const useMpp = Boolean(parsedMpp.isMpp && !paymentSigHeader && !paymentResHeader);
              const txHash = useMpp ? parsedMpp.txHash : parsedX402.txHash;
              const preResolved = (req && req.paxiomPayment) || (res && res.locals && res.locals.paxiomPayment) || null;
              const dynamicPayment = typeof resolvePayment === 'function'
                ? resolvePayment({ req, res, txHash, parsedX402, parsedMpp })
                : (preResolved || {});

              if (dynamicPayment && typeof dynamicPayment.then === 'function') {
                return origEnd(chunk, encoding, cb);
              }

              const effectivePayloadToken = paymentSigHeader || (useMpp && parsedMpp.mppCredentialRaw ? parsedMpp.mppCredentialRaw : 'none');
              const { receipt, receiptHeader } = issueReceipt({
                privateKey,
                issuer,
                service: {
                  name: serviceName || issuer.name,
                  resource,
                  method: req.method || 'GET'
                },
                request: {
                  method: req.method || 'GET',
                  resource,
                  body: reqChunks.length > 0 ? Buffer.concat(reqChunks) : ''
                },
                payment: {
                  scheme: (useMpp ? parsedMpp.scheme : parsedX402.scheme) || 'x402',
                  network: (useMpp ? parsedMpp.network : parsedX402.network) || 'eip155:8453',
                  asset: (useMpp ? parsedMpp.asset : parsedX402.asset) || 'USDC',
                  amountAtomic: parsedX402.amountAtomic || '0',
                  amountDisplay: parsedX402.amountDisplay || '0',
                  ...(parsedX402.payer ? { payer: parsedX402.payer } : {}),
                  ...(parsedX402.payTo ? { payTo: parsedX402.payTo } : {}),
                  ...(paymentReqHeader ? { paymentRequirements: paymentReqHeader } : {}),
                  paymentPayload: effectivePayloadToken,
                  ...paymentDefaults,
                  ...(dynamicPayment || {}),
                  settlement: {
                    status: (useMpp ? parsedMpp.settlementFailed : parsedX402.settlementFailed)
                      ? 'failed'
                      : (txHash
                        ? 'claimed_not_checked'
                        : ((paymentSigHeader || (useMpp && (parsedMpp.hasUpstreamMppReceipt || parsedMpp.mppCredentialRaw)))
                          ? 'verify_only'
                          : 'not_required')),
                    transactionHash: txHash,
                    checkedByVerifier: false,
                    ...(paymentDefaults.settlement || {}),
                    ...(dynamicPayment && dynamicPayment.settlement ? dynamicPayment.settlement : {})
                  }
                },
                output: outputForIssue,
                mimeType: ctHeader || (canonicalization === 'jcs-sha256' ? 'application/json' : 'application/octet-stream'),
                canonicalization,
                statusCode: status,
                ...(parsedMpp.evidence ? { evidence: parsedMpp.evidence } : {})
              });
              if (!parsedMpp.hasUpstreamMppReceipt) {
                res.setHeader('Payment-Receipt', receiptHeader);
              }
              res.setHeader('X-Paxiom-Receipt', receiptHeader);
              res.setHeader(
                'Access-Control-Expose-Headers',
                appendExposeHeaders(res.getHeader('access-control-expose-headers'), [
                  'Payment-Receipt',
                  'X-Paxiom-Receipt'
                ])
              );
              if (typeof onReceipt === 'function') {
                Promise.resolve(onReceipt(receipt)).catch(() => {});
              }
            }
          }
        }
      } catch {
        // Never fail the caller's response if headers were already flushed.
      }
      return origEnd(chunk, encoding, cb);
    };

    if (typeof next === 'function') next();
  };
}

exports.ATTESTATION_HEADER_NAME = ATTESTATION_HEADER_NAME;
exports.STANDARD_RECEIPT_HEADER_NAME = STANDARD_RECEIPT_HEADER_NAME;
exports.RECEIPT_HEADER_NAME = RECEIPT_HEADER_NAME;
exports.parseX402Headers = parseX402Headers;
exports.decodeMppReceiptHeader = decodeMppReceiptHeader;
exports.parseMppHeaders = parseMppHeaders;
exports.withPaxiomReceipt = withPaxiomReceipt;
exports.createReceiptMiddleware = createReceiptMiddleware;

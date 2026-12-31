'use strict';
// Auto-generated from src/client.mjs by scripts/build-cjs.mjs — do not edit directly.
const { verifyReceipt } = require('./verify.cjs');
const { decodeReceiptHeader } = require('./issue.cjs');
const { sha256Hex } = require('./hash.cjs');
const { RECEIPT_HEADER_NAME, STANDARD_RECEIPT_HEADER_NAME, decodeMppReceiptHeader } = require('./middleware.cjs');

const DEFAULT_PAXIOM_API_URL = 'https://api.paxiom.org';
const PAXIOM_LIVE_VERIFIER_PUBLIC_KEY = 'hsRfDKd2AWxv0KwTs3gsDLMY7nPtVGky1Tc6NWgSxIY=';
const PAXIOM_TRUSTED_VERIFIER_PUBLIC_KEYS = Object.freeze([PAXIOM_LIVE_VERIFIER_PUBLIC_KEY]);
const PAXIOM_TRUSTED_PUBLIC_KEYS = PAXIOM_TRUSTED_VERIFIER_PUBLIC_KEYS;

const DEFAULT_CLIENT_TIMEOUT_MS = 15000;
const MAX_CLIENT_RESPONSE_BYTES = 1024 * 1024; // 1 MiB safety cap
const MAX_KEYS_RESPONSE_BYTES = 64 * 1024; // 64 KiB cap for /.well-known key manifests
const ALLOWED_PREFLIGHT_METHODS = new Set(['POST', 'GET', 'HEAD']);
const DEC_UINT_RE = /^[0-9]+$/;
const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const STRICT_BASE64_32_RE = /^[A-Za-z0-9+/]{43}=$/;

function isLoopbackHttpHost(hostname) {
  const bare = String(hostname || '').replace(/^\[|\]$/g, '').toLowerCase();
  return bare === '127.0.0.1' || bare === 'localhost' || bare === '::1';
}

function resolveSafeApiOrigin(rawBaseUrl = DEFAULT_PAXIOM_API_URL) {
  if (typeof rawBaseUrl !== 'string' || !rawBaseUrl.trim()) {
    throw new TypeError('baseUrl must be a non-empty URL string');
  }
  let parsed;
  try {
    parsed = new URL(rawBaseUrl.trim());
  } catch {
    throw new TypeError(`Invalid baseUrl: ${rawBaseUrl}`);
  }
  if (parsed.username || parsed.password) {
    throw new TypeError('baseUrl must not contain embedded credentials');
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHttpHost(parsed.hostname))) {
    throw new TypeError('baseUrl must use https:// (plaintext http:// is permitted only on loopback for local tests)');
  }
  return parsed.origin;
}

function extractHeaderValue(responseOrHeaders, headerName) {
  if (!responseOrHeaders || typeof responseOrHeaders !== 'object') return undefined;
  const targetHeaders = (
    Object.hasOwn(responseOrHeaders, 'headers') ||
    typeof responseOrHeaders.headers === 'object'
  ) && responseOrHeaders.headers
    ? responseOrHeaders.headers
    : responseOrHeaders;

  if (typeof targetHeaders.get === 'function') {
    const val = targetHeaders.get(headerName);
    return val === null || val === undefined ? undefined : String(val);
  }
  const lower = headerName.toLowerCase();
  for (const [k, v] of Object.entries(targetHeaders)) {
    if (k.toLowerCase() === lower && v !== undefined && v !== null) {
      return Array.isArray(v) ? String(v[0]) : String(v);
    }
  }
  return undefined;
}

function decodeBase64JsonObject(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  for (const enc of ['base64', 'base64url']) {
    try {
      const parsed = JSON.parse(Buffer.from(trimmed, enc).toString('utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed;
      }
    } catch {
      // try next encoding
    }
  }
  return null;
}

async function readBoundedFetchResponse(fetchImpl, url, init, {
  timeoutMs = DEFAULT_CLIENT_TIMEOUT_MS,
  maxBytes = MAX_CLIENT_RESPONSE_BYTES
} = {}) {
  if (typeof fetchImpl !== 'function') {
    throw new TypeError('No fetch implementation available; pass options.fetch or run on Node >= 18');
  }
  const effectiveTimeout = Number(timeoutMs) > 0 ? Number(timeoutMs) : DEFAULT_CLIENT_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), effectiveTimeout);
  try {
    const res = await fetchImpl(url, {
      ...init,
      redirect: 'manual',
      signal: controller.signal
    });

    if (res.status >= 300 && res.status < 400) {
      throw new Error(`Refusing HTTP ${res.status} redirect from endpoint`);
    }

    let bodyBuf = Buffer.alloc(0);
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
          throw new Error(`Response exceeded ${maxBytes} bytes`);
        }
        chunks.push(buf);
      }
      bodyBuf = Buffer.concat(chunks);
    } else if (typeof res.text === 'function') {
      const txt = await res.text();
      bodyBuf = Buffer.from(txt, 'utf8');
      if (bodyBuf.length > maxBytes) {
        throw new Error(`Response exceeded ${maxBytes} bytes`);
      }
    }

    return {
      response: res,
      status: Number(res.status) || 0,
      bodyText: bodyBuf.toString('utf8')
    };
  } finally {
    clearTimeout(timer);
  }
}

function buildJsonHeaders({ apiKey, paymentHeader } = {}) {
  const headers = {
    accept: 'application/json',
    'content-type': 'application/json'
  };
  if (apiKey !== undefined && apiKey !== null && String(apiKey).trim() !== '') {
    headers['x-api-key'] = String(apiKey).trim();
  }
  if (paymentHeader !== undefined && paymentHeader !== null && String(paymentHeader).trim() !== '') {
    headers['payment-signature'] = String(paymentHeader).trim();
  }
  return headers;
}

function extractDidWebEd25519Keys(parsed) {
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.verificationMethod)) {
    return [];
  }
  const out = [];
  for (const vm of parsed.verificationMethod) {
    if (!vm || typeof vm !== 'object' || !vm.publicKeyJwk || typeof vm.publicKeyJwk !== 'object') {
      continue;
    }
    const jwk = vm.publicKeyJwk;
    if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string') {
      continue;
    }
    const xTrim = jwk.x.trim();
    if (!/^[A-Za-z0-9_-]{43}$/.test(xTrim)) continue;
    const raw = Buffer.from(xTrim, 'base64url');
    if (raw.length !== 32 || raw.toString('base64url') !== xTrim) continue;
    const publicKey = raw.toString('base64');
    if (!STRICT_BASE64_32_RE.test(publicKey)) continue;
    let keyId = typeof jwk.kid === 'string' && jwk.kid.trim() ? jwk.kid.trim() : '';
    if (!keyId && typeof vm.id === 'string') {
      const hashIdx = vm.id.indexOf('#');
      keyId = hashIdx >= 0 ? vm.id.slice(hashIdx + 1) : vm.id;
    }
    out.push({
      keyId: keyId || 'did-web-ed25519',
      algorithm: 'ed25519',
      publicKey
    });
  }
  return out;
}

/**
 * Discover authorized Ed25519 receipt signing keys for a seller origin via
 * `/.well-known/x402-keys.json`, W3C `did:web` (`/.well-known/did.json` per x402
 * `offer-receipt` §4.5.1), or fallback `/.well-known/paxiom-keys.json`.
 */
async function discoverIssuerKeys(originOrResourceUrl, options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const origin = resolveSafeApiOrigin(originOrResourceUrl);
  const fetchImpl = opts.fetch || opts.fetchImpl || globalThis.fetch;
  const paths = ['/.well-known/x402-keys.json', '/.well-known/did.json', '/.well-known/paxiom-keys.json'];

  for (const path of paths) {
    const url = `${origin}${path}`;
    const { status, bodyText } = await readBoundedFetchResponse(
      fetchImpl,
      url,
      { method: 'GET', headers: { accept: 'application/json' } },
      { timeoutMs: opts.timeoutMs, maxBytes: MAX_KEYS_RESPONSE_BYTES }
    );
    if (status === 404) continue;
    if (status < 200 || status >= 300) {
      return { ok: false, status, origin, keysUrl: url, keys: [], publicKeys: [] };
    }
    let parsed;
    try {
      parsed = JSON.parse(bodyText);
    } catch {
      return { ok: false, status, origin, keysUrl: url, keys: [], publicKeys: [] };
    }
    const rawKeys = parsed && Array.isArray(parsed.keys) ? parsed.keys : [];
    const manifestKeys = rawKeys.filter(
      (k) => k && typeof k === 'object' &&
        (k.algorithm === undefined || k.algorithm === 'ed25519') &&
        typeof k.publicKey === 'string' &&
        STRICT_BASE64_32_RE.test(k.publicKey) &&
        Buffer.from(k.publicKey, 'base64').length === 32
    );
    const validKeys = manifestKeys.length > 0 ? manifestKeys : extractDidWebEd25519Keys(parsed);
    if (path === '/.well-known/did.json' && validKeys.length === 0) {
      continue;
    }
    const issuerVal = parsed && typeof parsed.issuer === 'string'
      ? parsed.issuer
      : (parsed && typeof parsed.id === 'string' ? parsed.id : null);
    return {
      ok: validKeys.length > 0,
      status,
      origin,
      keysUrl: url,
      issuer: issuerVal,
      payTo: parsed && typeof parsed.payTo === 'string' ? parsed.payTo : null,
      keys: validKeys,
      publicKeys: validKeys.map((k) => k.publicKey)
    };
  }
  return { ok: false, status: 404, origin, keysUrl: null, keys: [], publicKeys: [] };
}

/**
 * Inspect a Fetch `Response`, Node `IncomingMessage`, or headers object for a
 * `Payment-Receipt` (or `X-Paxiom-Receipt`) header and verify it deterministically offline.
 * Never throws.
 */
function verifyResponseReceipt(responseOrHeaders, options = {}) {
  const stdHeader = extractHeaderValue(responseOrHeaders, STANDARD_RECEIPT_HEADER_NAME);
  const paxHeader = extractHeaderValue(responseOrHeaders, RECEIPT_HEADER_NAME);
  const cleanStd = stdHeader && stdHeader.trim() ? stdHeader.trim() : '';
  const cleanPax = paxHeader && paxHeader.trim() ? paxHeader.trim() : '';

  if (!cleanStd && !cleanPax) {
    return {
      present: false,
      valid: false,
      trustState: null,
      receipt: null,
      verdict: null
    };
  }

  let mppReceipt = null;
  let rawHeader = '';

  if (cleanStd && cleanPax && cleanStd !== cleanPax) {
    mppReceipt = decodeMppReceiptHeader(cleanStd);
    if (!mppReceipt) {
      return {
        present: true,
        valid: false,
        trustState: 'malformed_header',
        receipt: null,
        verdict: null,
        error: 'Conflicting Payment-Receipt and X-Paxiom-Receipt headers on response'
      };
    }
    rawHeader = cleanPax;
  } else if (cleanStd && !cleanPax) {
    const maybeMppOnly = decodeMppReceiptHeader(cleanStd);
    if (maybeMppOnly) {
      return {
        present: false,
        mppReceiptPresent: true,
        mppReceipt: maybeMppOnly,
        valid: false,
        trustState: null,
        receipt: null,
        verdict: null,
        error: 'Response contains an unsigned MPP Payment-Receipt without a Paxiom delivery proof (X-Paxiom-Receipt)'
      };
    }
    rawHeader = cleanStd;
  } else {
    rawHeader = cleanStd || cleanPax;
  }

  let receipt;
  try {
    receipt = decodeReceiptHeader(rawHeader);
  } catch (err) {
    return {
      present: true,
      valid: false,
      trustState: 'malformed_header',
      receipt: null,
      verdict: null,
      error: String((err && err.message) || err)
    };
  }

  if (mppReceipt) {
    const expectedMppHash = sha256Hex(Buffer.from(cleanStd, 'utf8'));
    const evList = (receipt && receipt.payload && Array.isArray(receipt.payload.evidence))
      ? receipt.payload.evidence
      : [];
    const settleTx = receipt && receipt.payload && receipt.payload.payment && receipt.payload.payment.settlement
      ? receipt.payload.payment.settlement.transactionHash
      : null;
    const refStr = typeof mppReceipt.reference === 'string' ? mppReceipt.reference.trim() : '';
    const hashMatched = evList.some((e) => e && e.hash === expectedMppHash);
    const refMatched = Boolean(
      refStr &&
      (evList.some((e) => e && typeof e.uri === 'string' && e.uri.endsWith(`:${refStr}`)) ||
        (typeof settleTx === 'string' && settleTx.toLowerCase() === refStr.toLowerCase()))
    );
    if (!hashMatched && !refMatched) {
      return {
        present: true,
        valid: false,
        trustState: 'settlement_failed',
        receipt,
        mppReceipt,
        verdict: null,
        error: 'MPP Payment-Receipt header does not match signed X-Paxiom-Receipt evidence binding'
      };
    }
  }

  const verifyOpts = {};
  if (options && typeof options === 'object') {
    if (Object.hasOwn(options, 'output') && options.output !== undefined) {
      verifyOpts.output = options.output;
    }
    if (options.expectedIssuerPublicKeys) {
      verifyOpts.expectedIssuerPublicKeys = options.expectedIssuerPublicKeys;
    }
    if (options.expectedPayTo) {
      verifyOpts.expectedPayTo = options.expectedPayTo;
    }
    if (options.expectedPayer) {
      verifyOpts.expectedPayer = options.expectedPayer;
    }
    for (const k of [
      'trustedTxReceipt',
      'trustedToken',
      'trustedTokenAddress',
      'expectedAsset',
      'trustedTokens',
      'allowRoutedSettlement',
      'minConfirmations',
      'latestBlockNumber',
      'settlementProof',
      'claimProof',
      'rootAttestation',
      'trustedRoots',
      'trustedRootPublicKeys',
      'allowedFinalityTiers'
    ]) {
      if (Object.hasOwn(options, k) && options[k] !== undefined) {
        verifyOpts[k] = options[k];
      }
    }
    const trusted = options.trustedVerifierPublicKeys || options.trustedPaxiomPublicKeys;
    verifyOpts.trustedVerifierPublicKeys = Array.isArray(trusted)
      ? trusted
      : PAXIOM_TRUSTED_VERIFIER_PUBLIC_KEYS;
  } else {
    verifyOpts.trustedVerifierPublicKeys = PAXIOM_TRUSTED_VERIFIER_PUBLIC_KEYS;
  }

  const verdict = verifyReceipt(receipt, verifyOpts);
  return {
    present: true,
    valid: verdict.valid,
    trustState: verdict.trustState,
    checks: verdict.checks,
    receipt,
    verdict,
    ...(mppReceipt ? { mppReceipt } : {})
  };
}

/**
 * Run a free pre-payment x402 seller readiness & USDC safety scan (`POST /v1/x402/preflight`)
 * before an agent wallet signs a payment authorization.
 */
async function preflightX402(targetUrl, options = {}) {
  if (typeof targetUrl !== 'string' || !targetUrl.trim()) {
    throw new TypeError('targetUrl must be a non-empty https:// URL string');
  }
  let parsedTarget;
  try {
    parsedTarget = new URL(targetUrl.trim());
  } catch {
    throw new TypeError(`Invalid targetUrl: ${targetUrl}`);
  }
  if (parsedTarget.protocol !== 'https:') {
    throw new TypeError('targetUrl must use https://');
  }

  const opts = options && typeof options === 'object' ? options : {};
  const origin = resolveSafeApiOrigin(opts.baseUrl ?? DEFAULT_PAXIOM_API_URL);
  const method = opts.method !== undefined ? String(opts.method).toUpperCase() : 'POST';
  if (!ALLOWED_PREFLIGHT_METHODS.has(method)) {
    throw new TypeError('options.method must be POST, GET, or HEAD');
  }

  const reqBody = { url: parsedTarget.toString(), method };
  if (opts.maxBudgetAtomic !== undefined && opts.maxBudgetAtomic !== null && opts.maxBudgetAtomic !== '') {
    const budgetStr = String(opts.maxBudgetAtomic);
    if (!DEC_UINT_RE.test(budgetStr)) {
      throw new TypeError('options.maxBudgetAtomic must be a non-negative base-10 integer string');
    }
    reqBody.maxBudgetAtomic = budgetStr;
  }
  if (opts.expectedNetwork !== undefined && opts.expectedNetwork !== null && opts.expectedNetwork !== '') {
    reqBody.expectedNetwork = String(opts.expectedNetwork);
  }

  const fetchImpl = opts.fetch || opts.fetchImpl || globalThis.fetch;
  const { response, status, bodyText } = await readBoundedFetchResponse(
    fetchImpl,
    `${origin}/v1/x402/preflight`,
    {
      method: 'POST',
      headers: buildJsonHeaders({ apiKey: opts.apiKey, paymentHeader: opts.paymentHeader }),
      body: JSON.stringify(reqBody)
    },
    { timeoutMs: opts.timeoutMs }
  );

  let bodyJson = null;
  try {
    bodyJson = bodyText ? JSON.parse(bodyText) : null;
  } catch {
    bodyJson = null;
  }

  if (status === 402) {
    const headerChallenge = decodeBase64JsonObject(extractHeaderValue(response, 'payment-required'));
    return {
      ok: false,
      status: 402,
      paymentRequired: true,
      challenge: headerChallenge || bodyJson,
      report: null,
      receiptVerification: null,
      paymentResponse: null
    };
  }

  if (status < 200 || status >= 300 || !bodyJson || typeof bodyJson !== 'object') {
    return {
      ok: false,
      status,
      paymentRequired: false,
      error: (bodyJson && bodyJson.error) || { code: 'preflight_http_error', message: `HTTP ${status}` },
      report: null,
      receiptVerification: null,
      paymentResponse: null
    };
  }

  const rawTrusted = opts.trustedVerifierPublicKeys || opts.trustedPaxiomPublicKeys;
  const trustedKeys = Array.isArray(rawTrusted)
    ? rawTrusted
    : PAXIOM_TRUSTED_VERIFIER_PUBLIC_KEYS;
  const receiptVerification = verifyResponseReceipt(response, {
    output: bodyJson,
    trustedVerifierPublicKeys: trustedKeys
  });
  const paymentResponse = decodeBase64JsonObject(
    extractHeaderValue(response, 'payment-response') || extractHeaderValue(response, 'x-payment-response')
  );

  return {
    ok: true,
    status,
    paymentRequired: false,
    verdict: bodyJson.verdict ?? null,
    riskLevel: bodyJson.riskLevel ?? null,
    report: bodyJson,
    receiptVerification,
    paymentResponse
  };
}

/**
 * Verify a `paxiom.receipt.v0` receipt's claimed Base / Base Sepolia USDC settlement
 * live on-chain (`POST /v1/receipt/verify-live`) and optionally obtain a portable
 * Ed25519 counter-attested receipt (`expectedPayTo` required for counter-attestation).
 */
async function verifyReceiptLive(receipt, options = {}) {
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) {
    throw new TypeError('receipt must be a parsed paxiom.receipt.v0 JSON object');
  }

  const opts = options && typeof options === 'object' ? options : {};
  const origin = resolveSafeApiOrigin(opts.baseUrl ?? DEFAULT_PAXIOM_API_URL);

  const reqBody = { receipt };
  const hasOutput = Object.hasOwn(opts, 'output') && opts.output !== undefined;
  if (hasOutput) {
    reqBody.output = opts.output;
  }
  if (opts.expectedPayTo !== undefined && opts.expectedPayTo !== null && opts.expectedPayTo !== '') {
    const payToStr = String(opts.expectedPayTo);
    if (!EVM_ADDRESS_RE.test(payToStr)) {
      throw new TypeError('options.expectedPayTo must be a 0x-prefixed 20-byte EVM hex address');
    }
    reqBody.expectedPayTo = payToStr;
  }
  if (opts.expectedPayer !== undefined && opts.expectedPayer !== null && opts.expectedPayer !== '') {
    const payerStr = String(opts.expectedPayer);
    if (!EVM_ADDRESS_RE.test(payerStr)) {
      throw new TypeError('options.expectedPayer must be a 0x-prefixed 20-byte EVM hex address');
    }
    reqBody.expectedPayer = payerStr;
  }
  if (opts.includeSettlementProof !== undefined) {
    reqBody.includeSettlementProof = Boolean(opts.includeSettlementProof);
  }
  if (opts.trustedToken !== undefined && opts.trustedToken !== null && opts.trustedToken !== '') {
    reqBody.trustedToken = opts.trustedToken;
  }
  if (opts.trustedTokenAddress !== undefined && opts.trustedTokenAddress !== null && opts.trustedTokenAddress !== '') {
    const tokStr = String(opts.trustedTokenAddress).trim();
    if (!EVM_ADDRESS_RE.test(tokStr)) {
      throw new TypeError('options.trustedTokenAddress must be a 0x-prefixed 20-byte EVM hex address');
    }
    reqBody.trustedTokenAddress = tokStr;
  }
  if (opts.expectedAsset !== undefined && opts.expectedAsset !== null && String(opts.expectedAsset).trim() !== '') {
    reqBody.expectedAsset = String(opts.expectedAsset).trim();
  }
  if (opts.allowRoutedSettlement !== undefined) {
    reqBody.allowRoutedSettlement = Boolean(opts.allowRoutedSettlement);
  }

  const fetchImpl = opts.fetch || opts.fetchImpl || globalThis.fetch;
  const { response, status, bodyText } = await readBoundedFetchResponse(
    fetchImpl,
    `${origin}/v1/receipt/verify-live`,
    {
      method: 'POST',
      headers: buildJsonHeaders({ apiKey: opts.apiKey, paymentHeader: opts.paymentHeader }),
      body: JSON.stringify(reqBody)
    },
    { timeoutMs: opts.timeoutMs }
  );

  let bodyJson = null;
  try {
    bodyJson = bodyText ? JSON.parse(bodyText) : null;
  } catch {
    bodyJson = null;
  }

  if (status === 402) {
    const headerChallenge = decodeBase64JsonObject(extractHeaderValue(response, 'payment-required'));
    return {
      ok: false,
      status: 402,
      paymentRequired: true,
      challenge: headerChallenge || bodyJson,
      result: null,
      counterAttestedReceipt: null,
      counterAttestedVerification: null,
      paymentResponse: null
    };
  }

  if (status < 200 || status >= 300 || !bodyJson || typeof bodyJson !== 'object') {
    return {
      ok: false,
      status,
      paymentRequired: false,
      error: (bodyJson && bodyJson.error) || { code: 'verify_live_http_error', message: `HTTP ${status}` },
      result: null,
      counterAttestedReceipt: null,
      counterAttestedVerification: null,
      paymentResponse: null
    };
  }

  const rawTrusted = opts.trustedVerifierPublicKeys || opts.trustedPaxiomPublicKeys;
  const trustedKeys = Array.isArray(rawTrusted)
    ? rawTrusted
    : PAXIOM_TRUSTED_VERIFIER_PUBLIC_KEYS;
  const counterAttestedReceipt = bodyJson.counterAttestedReceipt || null;
  const counterAttestedVerification = counterAttestedReceipt
    ? verifyReceipt(counterAttestedReceipt, {
        ...(hasOutput ? { output: opts.output } : {}),
        trustedVerifierPublicKeys: trustedKeys
      })
    : null;
  const paymentResponse = decodeBase64JsonObject(
    extractHeaderValue(response, 'payment-response') || extractHeaderValue(response, 'x-payment-response')
  );

  return {
    ok: true,
    status,
    paymentRequired: false,
    valid: Boolean(bodyJson.valid),
    trustState: bodyJson.trustState ?? null,
    result: bodyJson,
    counterAttestedReceipt,
    counterAttestedVerification,
    paymentResponse
  };
}



/**
 * Fetch the empirical x402 seller ratings macro summary (`GET /v1/ratings/summary`).
 */
async function getRatingsSummary(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const origin = resolveSafeApiOrigin(opts.baseUrl || DEFAULT_PAXIOM_API_URL);
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new TypeError('No fetch implementation available; pass options.fetchImpl or run on Node >= 18');
  }
  const timeoutMs = Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0 ? opts.timeoutMs : 15_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`${origin}/v1/ratings/summary`, {
      method: 'GET',
      headers: { accept: 'application/json' },
      redirect: 'manual',
      signal: controller.signal
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { json = null; }
    return { ok: res.status === 200 && Boolean(json && json.ok), status: res.status, summary: json };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Look up an empirical x402 seller rating by domain, origin URL, or payTo wallet (`GET /v1/ratings/seller`).
 */
async function getSellerRating(query, options = {}) {
  const q = typeof query === 'string'
    ? (query.trim().startsWith('0x') || query.trim().length > 32 && !query.includes('.') ? { payTo: query.trim() } : { origin: query.trim() })
    : (query && typeof query === 'object' ? query : {});
  const params = new URLSearchParams();
  if (typeof q.domain === 'string' && q.domain.trim()) params.set('domain', q.domain.trim());
  if (typeof q.origin === 'string' && q.origin.trim()) params.set('origin', q.origin.trim());
  if (typeof q.payTo === 'string' && q.payTo.trim()) params.set('payTo', q.payTo.trim());
  if (![...params.keys()].length) {
    throw new TypeError('getSellerRating requires domain, origin, or payTo');
  }
  const opts = options && typeof options === 'object' ? options : {};
  const origin = resolveSafeApiOrigin(opts.baseUrl || DEFAULT_PAXIOM_API_URL);
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new TypeError('No fetch implementation available; pass options.fetchImpl or run on Node >= 18');
  }
  const timeoutMs = Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0 ? opts.timeoutMs : 15_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`${origin}/v1/ratings/seller?${params.toString()}`, {
      method: 'GET',
      headers: { accept: 'application/json' },
      redirect: 'manual',
      signal: controller.signal
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { json = null; }
    return {
      ok: res.status === 200 && Boolean(json && json.ok),
      found: Boolean(json && json.found),
      status: res.status,
      matchType: (json && json.matchType) || null,
      rating: (json && json.rating) || null,
      raw: json
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Query the empirical x402 seller ratings leaderboard (`GET /v1/ratings/leaderboard`).
 */
async function getRatingsLeaderboard(filters = {}, options = {}) {
  const f = filters && typeof filters === 'object' ? filters : {};
  const params = new URLSearchParams();
  for (const key of ['grade', 'flag', 'cohort', 'sort', 'limit', 'offset']) {
    if (f[key] !== undefined && f[key] !== null && String(f[key]).trim() !== '') {
      params.set(key, String(f[key]).trim());
    }
  }
  const opts = options && typeof options === 'object' ? options : {};
  const origin = resolveSafeApiOrigin(opts.baseUrl || DEFAULT_PAXIOM_API_URL);
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new TypeError('No fetch implementation available; pass options.fetchImpl or run on Node >= 18');
  }
  const timeoutMs = Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0 ? opts.timeoutMs : 15_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const qs = params.toString();
    const res = await fetchImpl(`${origin}/v1/ratings/leaderboard${qs ? `?${qs}` : ''}`, {
      method: 'GET',
      headers: { accept: 'application/json' },
      redirect: 'manual',
      signal: controller.signal
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { json = null; }
    return {
      ok: res.status === 200 && Boolean(json && json.ok),
      status: res.status,
      totalMatched: (json && json.totalMatched) ?? 0,
      count: (json && json.count) ?? 0,
      sellers: (json && Array.isArray(json.sellers) ? json.sellers : []),
      raw: json
    };
  } finally {
    clearTimeout(timer);
  }
}

exports.DEFAULT_PAXIOM_API_URL = DEFAULT_PAXIOM_API_URL;
exports.PAXIOM_LIVE_VERIFIER_PUBLIC_KEY = PAXIOM_LIVE_VERIFIER_PUBLIC_KEY;
exports.PAXIOM_TRUSTED_VERIFIER_PUBLIC_KEYS = PAXIOM_TRUSTED_VERIFIER_PUBLIC_KEYS;
exports.PAXIOM_TRUSTED_PUBLIC_KEYS = PAXIOM_TRUSTED_PUBLIC_KEYS;
exports.resolveSafeApiOrigin = resolveSafeApiOrigin;
exports.discoverIssuerKeys = discoverIssuerKeys;
exports.verifyResponseReceipt = verifyResponseReceipt;
exports.preflightX402 = preflightX402;
exports.verifyReceiptLive = verifyReceiptLive;
exports.getRatingsSummary = getRatingsSummary;
exports.getSellerRating = getSellerRating;
exports.getRatingsLeaderboard = getRatingsLeaderboard;
const _reexport_1 = require('./web.cjs');
Object.defineProperty(exports, 'submitFraudProof', { enumerable: true, get: function () { return _reexport_1.submitFraudProof; } });
Object.defineProperty(exports, 'getBondStatus', { enumerable: true, get: function () { return _reexport_1.getBondStatus; } });

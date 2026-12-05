'use strict';
// Auto-generated from src/cloud.mjs by scripts/build-cjs.mjs — do not edit directly.
// Zero-dependency Paxiom Cloud Audit Vault sink (`onReceipt: paxiomCloud({ apiKey })`)
// Compatible with Node >= 18 (ESM + CommonJS), Cloudflare Workers, Deno, and WebCrypto runtimes.

const DEFAULT_PAXIOM_CLOUD_URL = 'https://api.paxiom.org';

const DEFAULT_VAULT_TIMEOUT_MS = 8000;
const MAX_VAULT_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB bounded client read

function isLoopbackHost(hostname) {
  const bare = String(hostname || '').replace(/^\[|\]$/g, '').toLowerCase();
  return bare === '127.0.0.1' || bare === 'localhost' || bare === '::1';
}

function resolveCloudVaultOrigin(rawBaseUrl = DEFAULT_PAXIOM_CLOUD_URL) {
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
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname))) {
    throw new TypeError('baseUrl must use https:// (plaintext http:// is permitted only on loopback for local tests)');
  }
  return parsed.origin;
}

async function boundedVaultRequest(fetchImpl, url, init, { timeoutMs = DEFAULT_VAULT_TIMEOUT_MS } = {}) {
  if (typeof fetchImpl !== 'function') {
    throw new TypeError('No fetch implementation available; pass options.fetch or run on Node >= 18 / Workers');
  }
  const effectiveTimeout = Number(timeoutMs) > 0 ? Number(timeoutMs) : DEFAULT_VAULT_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), effectiveTimeout);
  try {
    const res = await fetchImpl(url, {
      ...init,
      redirect: 'error',
      signal: controller.signal
    });
    const reader = res.body && typeof res.body.getReader === 'function' ? res.body.getReader() : null;
    if (!reader) {
      const text = await res.text();
      if (text.length > MAX_VAULT_RESPONSE_BYTES) {
        throw new Error(`Response exceeded ${MAX_VAULT_RESPONSE_BYTES} bytes`);
      }
      return { status: res.status, headers: res.headers, text };
    }
    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > MAX_VAULT_RESPONSE_BYTES) {
          await reader.cancel().catch(() => {});
          throw new Error(`Response exceeded ${MAX_VAULT_RESPONSE_BYTES} bytes`);
        }
        chunks.push(value);
      }
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    const text = new TextDecoder().decode(merged);
    return { status: res.status, headers: res.headers, text };
  } finally {
    clearTimeout(timer);
  }
}

function isReceiptCandidate(item) {
  return Boolean(
    item &&
      typeof item === 'object' &&
      !Array.isArray(item) &&
      (item.receiptVersion === 'paxiom.receipt.v0' ||
        (item.payload && typeof item.payload === 'object' && item.signature && typeof item.signature === 'object'))
  );
}

/**
 * Creates a zero-dependency Paxiom Cloud Audit Vault sink usable directly as an `onReceipt`
 * hook in `withPaxiomReceipt` / `createReceiptMiddleware` or as a programmatic vault client.
 */
function createCloudVaultSink(options = {}) {
  if (!options || typeof options !== 'object') {
    throw new TypeError('createCloudVaultSink requires an options object with { apiKey }');
  }
  const apiKey = typeof options.apiKey === 'string' ? options.apiKey.trim() : '';
  if (!apiKey) {
    throw new TypeError('createCloudVaultSink requires a non-empty string options.apiKey');
  }
  const origin = resolveCloudVaultOrigin(options.baseUrl || DEFAULT_PAXIOM_CLOUD_URL);
  const defaultProject = typeof options.project === 'string' && options.project.trim() ? options.project.trim() : undefined;
  const defaultEnvironment = typeof options.environment === 'string' && options.environment.trim()
    ? options.environment.trim()
    : undefined;
  const defaultAlertWebhookUrl = typeof options.alertWebhookUrl === 'string' && options.alertWebhookUrl.trim()
    ? options.alertWebhookUrl.trim()
    : undefined;
  const defaultAutoSettleCheck = Boolean(options.autoSettleCheck);
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : DEFAULT_VAULT_TIMEOUT_MS;
  const throwOnError = Boolean(options.throwOnError);
  const onError = typeof options.onError === 'function' ? options.onError : null;
  const resolveFetch = () => options.fetch || options.fetchImpl || globalThis.fetch;

  function buildAuthHeaders(extra = {}) {
    return {
      authorization: `Bearer ${apiKey}`,
      'x-api-key': apiKey,
      ...extra
    };
  }

  async function sendIngestPayload(bodyPayload) {
    try {
      const { status, text } = await boundedVaultRequest(
        resolveFetch(),
        `${origin}/v1/vault/ingest`,
        {
          method: 'POST',
          headers: buildAuthHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify(bodyPayload)
        },
        { timeoutMs }
      );
      let parsed = null;
      try {
        parsed = text ? JSON.parse(text) : null;
      } catch {
        parsed = null;
      }
      if (status >= 200 && status < 300 && parsed && typeof parsed === 'object') {
        return { ok: true, status, ...parsed };
      }
      const errObj = (parsed && parsed.error) || { code: 'vault_http_error', message: `HTTP ${status}` };
      if (onError) {
        try {
          onError(errObj);
        } catch {
          // ignore callback errors
        }
      }
      if (throwOnError) {
        const err = new Error(errObj.message || `Vault ingest failed (${status})`);
        err.code = errObj.code || 'vault_http_error';
        err.status = status;
        throw err;
      }
      return { ok: false, status, error: errObj };
    } catch (err) {
      if (onError && !(err && err.status)) {
        try {
          onError(err);
        } catch {
          // ignore callback errors
        }
      }
      if (throwOnError) throw err;
      return {
        ok: false,
        status: 0,
        error: {
          code: 'vault_network_error',
          message: err && err.message ? String(err.message) : 'Vault request failed'
        }
      };
    }
  }

  async function ingestReceipt(receipt, extra = {}) {
    return sendIngestPayload({
      kind: 'receipt',
      receipt,
      ...(extra && Object.prototype.hasOwnProperty.call(extra, 'output') ? { output: extra.output } : {}),
      ...(extra && Array.isArray(extra.expectedIssuerPublicKeys)
        ? { expectedIssuerPublicKeys: extra.expectedIssuerPublicKeys }
        : {}),
      ...(extra && typeof extra.expectedPayTo === 'string' ? { expectedPayTo: extra.expectedPayTo } : {}),
      project: (extra && extra.project) || defaultProject,
      environment: (extra && extra.environment) || defaultEnvironment,
      alertWebhookUrl: (extra && extra.alertWebhookUrl) || defaultAlertWebhookUrl,
      autoSettleCheck: extra && typeof extra.autoSettleCheck === 'boolean'
        ? extra.autoSettleCheck
        : defaultAutoSettleCheck
    });
  }

  async function ingestGuardEvent(event, extra = {}) {
    return sendIngestPayload({
      kind: 'guard_event',
      event,
      project: (extra && extra.project) || defaultProject,
      environment: (extra && extra.environment) || defaultEnvironment,
      alertWebhookUrl: (extra && extra.alertWebhookUrl) || defaultAlertWebhookUrl
    });
  }

  async function sink(item, extra = {}) {
    if (isReceiptCandidate(item)) {
      return ingestReceipt(item, extra);
    }
    return ingestGuardEvent(item, extra);
  }

  sink.ingestReceipt = ingestReceipt;
  sink.ingestGuardEvent = ingestGuardEvent;

  sink.listEntries = async function listEntries(filters = {}) {
    const params = new URLSearchParams();
    for (const key of ['kind', 'trustState', 'project', 'environment', 'limit']) {
      if (filters && filters[key] !== undefined && filters[key] !== null && filters[key] !== '') {
        params.set(key, String(filters[key]));
      }
    }
    const qs = params.toString();
    const { status, text } = await boundedVaultRequest(
      resolveFetch(),
      `${origin}/v1/vault/entries${qs ? `?${qs}` : ''}`,
      { method: 'GET', headers: buildAuthHeaders() },
      { timeoutMs }
    );
    let parsed = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = null;
    }
    if (status >= 200 && status < 300 && parsed) {
      return { ok: true, status, ...parsed };
    }
    return {
      ok: false,
      status,
      error: (parsed && parsed.error) || { code: 'vault_query_error', message: `HTTP ${status}` }
    };
  };

  sink.exportAudit = async function exportAudit(exportOpts = {}) {
    const format = exportOpts && exportOpts.format === 'csv' ? 'csv' : 'json';
    const params = new URLSearchParams({ format });
    for (const key of ['kind', 'project', 'environment']) {
      if (exportOpts && exportOpts[key]) params.set(key, String(exportOpts[key]));
    }
    const { status, text } = await boundedVaultRequest(
      resolveFetch(),
      `${origin}/v1/vault/export?${params.toString()}`,
      { method: 'GET', headers: buildAuthHeaders() },
      { timeoutMs }
    );
    if (format === 'csv') {
      if (status >= 200 && status < 300) {
        return { ok: true, status, format: 'csv', csv: text };
      }
      return { ok: false, status, format: 'csv', error: { code: 'vault_export_error', message: `HTTP ${status}` } };
    }
    let parsed = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = null;
    }
    if (status >= 200 && status < 300 && parsed) {
      return { ok: true, status, format: 'json', ...parsed };
    }
    return {
      ok: false,
      status,
      format: 'json',
      error: (parsed && parsed.error) || { code: 'vault_export_error', message: `HTTP ${status}` }
    };
  };

  return sink;
}

function paxiomCloud(options = {}) {
  return createCloudVaultSink(options);
}

exports.DEFAULT_PAXIOM_CLOUD_URL = DEFAULT_PAXIOM_CLOUD_URL;
exports.resolveCloudVaultOrigin = resolveCloudVaultOrigin;
exports.createCloudVaultSink = createCloudVaultSink;
exports.paxiomCloud = paxiomCloud;

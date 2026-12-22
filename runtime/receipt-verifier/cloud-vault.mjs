// Zero-dependency Paxiom Cloud Audit Vault (`$49/$199/mo` Stripe B2B SaaS):
//   - Tenant-isolated, SHA-256 hash-chained receipt & buyer-firewall compliance log
//   - Automatic Base/Base Sepolia USDC `verified_settled` RPC upgrade on `vault_pro`
//   - SSRF-hardened tamper / mismatch / `VOID` webhook alerts
//   - 1-click CSV (formula-injection safe) & Ed25519-signed JSON CFO/auditor export

import crypto from 'node:crypto';
import https from 'node:https';
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { verifyReceipt } from '../../standards/receipts/v0/src/verify.mjs';
import { canonicalize } from '../../standards/receipts/v0/src/canonicalize.mjs';
import { hashCanonical } from '../../standards/receipts/v0/src/hash.mjs';
import { normalizeEd25519PrivateKey } from '../../standards/receipts/v0/src/issue.mjs';
import {
  verifyOnchainUsdcSettlement,
  getSupportedNetworkConfig,
  EVM_ADDRESS_RE
} from './onchain-settlement.mjs';
import {
  validateTargetUrlLexical,
  validatePublicHttpsTarget,
  buildPinnedHttpsRequestOptions
} from './x402-preflight.mjs';

export const GENESIS_CHAIN_HASH = '0'.repeat(64);
const DEFAULT_MAX_ENTRIES_PER_TENANT = 10_000;
const MAX_SETTLED_TX_HASHES_PER_TENANT = 25_000;
const MAX_DISK_EXPORT_ENTRIES = 250_000;
const MAX_IN_MEMORY_TENANTS = 1024;
const ALERT_WEBHOOK_TIMEOUT_MS = 5000;

function addBoundedSettledTxHash(setObj, txKey) {
  if (setObj.has(txKey)) {
    setObj.delete(txKey);
    setObj.add(txKey);
    return;
  }
  while (setObj.size >= MAX_SETTLED_TX_HASHES_PER_TENANT) {
    const oldest = setObj.values().next().value;
    if (oldest === undefined) break;
    setObj.delete(oldest);
  }
  setObj.add(txKey);
}

const ANOMALY_TRUST_STATES = new Set([
  'invalid_json',
  'invalid_schema',
  'invalid_signature',
  'unauthorized_issuer',
  'expired',
  'output_hash_mismatch',
  'settlement_failed',
  'error'
]);

const ANOMALY_GUARD_ACTIONS = new Set([
  'deny',
  'void',
  'hold_for_dispute',
  'block',
  'circuit_breaker_open'
]);

function safeSlug(str, maxLen = 64) {
  if (typeof str !== 'string') return '';
  return str
    .slice(0, Math.max(256, maxLen * 4))
    .replace(/[\r\n]+/g, '')
    .replace(/\t+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

/**
 * Neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`) and formats RFC 4180 CSV cell.
 */
export function formatSafeCsvCell(rawValue) {
  if (rawValue === null || rawValue === undefined) return '';
  let text = String(rawValue);
  if (/^[=+\-@\t\r\n]/.test(text)) {
    text = `'${text}`;
  }
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

export function computeVaultEntryHash(entryCore) {
  return hashCanonical({
    seq: entryCore.seq,
    prevChainHash: entryCore.prevChainHash,
    recordedAt: entryCore.recordedAt,
    tenantId: entryCore.tenantId,
    kind: entryCore.kind,
    trustState: entryCore.trustState,
    valid: Boolean(entryCore.valid),
    settlementUpgraded: Boolean(entryCore.settlementUpgraded),
    subjectHash: entryCore.subjectHash,
    project: entryCore.project,
    environment: entryCore.environment,
    summary: entryCore.summary || {}
  });
}

export function verifyVaultChainIntegrity(entries) {
  if (!Array.isArray(entries)) return { valid: false, checked: 0, brokenAtSeq: 0 };
  for (let i = 0; i < entries.length; i += 1) {
    const e = entries[i];
    if (!e || typeof e !== 'object') {
      return { valid: false, checked: i, brokenAtSeq: i + 1 };
    }
    if (i > 0) {
      const prev = entries[i - 1];
      if (e.seq !== prev.seq + 1 || e.prevChainHash !== prev.entryHash) {
        return { valid: false, checked: i, brokenAtSeq: e.seq };
      }
    }
    const recomputed = computeVaultEntryHash(e);
    if (recomputed !== e.entryHash) {
      return { valid: false, checked: i, brokenAtSeq: e.seq };
    }
  }
  return {
    valid: true,
    checked: entries.length,
    chainHeadHash: entries.length > 0 ? entries[entries.length - 1].entryHash : GENESIS_CHAIN_HASH
  };
}

function signDetachedBundle(payloadObj, paxiomKey) {
  if (!paxiomKey || !paxiomKey.privateKeyPem) return null;
  try {
    const keyObj = normalizeEd25519PrivateKey(paxiomKey.privateKeyPem);
    const bytes = Buffer.from(canonicalize(payloadObj), 'utf8');
    const sigBase64 = crypto.sign(null, bytes, keyObj).toString('base64');
    return {
      algorithm: 'ed25519',
      keyId: paxiomKey.keyId,
      publicKey: paxiomKey.publicKey,
      signedCanonicalSha256: crypto.createHash('sha256').update(bytes).digest('hex'),
      signature: sigBase64
    };
  } catch {
    return null;
  }
}

function postPinnedHttpsWebhook(targetCheck, bodyStr, timeoutMs) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };
    const reqOpts = buildPinnedHttpsRequestOptions(targetCheck, targetCheck.normalizedUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': 'Paxiom-Cloud-Vault-Webhook/0.5.0'
      },
      body: bodyStr
    });
    const req = https.request(reqOpts, (res) => {
      const status = Number(res.statusCode) || 0;
      res.destroy();
      done({ delivered: status >= 200 && status < 300, status, pinnedIp: targetCheck.pinnedIp });
    });
    const timer = setTimeout(() => {
      req.destroy();
      done({ delivered: false, reason: 'webhook_timeout' });
    }, timeoutMs);
    req.on('error', () => {
      done({ delivered: false, reason: 'webhook_network_error' });
    });
    req.end(bodyStr, 'utf8');
  });
}

export async function dispatchSafeAlertWebhook(
  webhookUrl,
  alertPayload,
  { fetchImpl = globalThis.fetch, lookupImpl } = {}
) {
  const lexical = validateTargetUrlLexical(webhookUrl);
  if (!lexical.ok) {
    return { delivered: false, reason: lexical.code };
  }
  const targetCheck = await validatePublicHttpsTarget(
    webhookUrl,
    lookupImpl ? { lookupImpl } : {}
  );
  if (!targetCheck.ok) {
    return { delivered: false, reason: targetCheck.code };
  }

  const bodyStr = JSON.stringify(alertPayload);

  // In production (`fetchImpl === globalThis.fetch`), pin the TLS socket directly to `targetCheck.pinnedIp`
  // so DNS-rebinding (`TTL=0`) cannot pivot a second lookup onto loopback/IMDS.
  if (!fetchImpl || fetchImpl === globalThis.fetch) {
    return postPinnedHttpsWebhook(targetCheck, bodyStr, ALERT_WEBHOOK_TIMEOUT_MS);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ALERT_WEBHOOK_TIMEOUT_MS);
  try {
    const res = await fetchImpl(targetCheck.normalizedUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': 'Paxiom-Cloud-Vault-Webhook/0.5.0'
      },
      body: bodyStr,
      redirect: 'error',
      signal: controller.signal
    });
    if (res && res.body && typeof res.body.cancel === 'function') {
      res.body.cancel().catch(() => {});
    }
    return { delivered: res.status >= 200 && res.status < 300, status: res.status, pinnedIp: targetCheck.pinnedIp };
  } catch {
    return { delivered: false, reason: 'webhook_network_error' };
  } finally {
    clearTimeout(timer);
  }
}

export function createCloudAuditVault({
  env = process.env,
  maxEntriesPerTenant = DEFAULT_MAX_ENTRIES_PER_TENANT,
  onEntryAppended = null,
  beforeFirstIngest = null
} = {}) {
  const tenants = new Map();
  const tenantIngestLocks = new Map();
  const stateDir = typeof env.PAXIOM_STATE_DIR === 'string' && env.PAXIOM_STATE_DIR.trim()
    ? env.PAXIOM_STATE_DIR.trim()
    : null;

  function getOrLoadTenant(tenantId) {
    if (tenants.has(tenantId)) return tenants.get(tenantId);
    if (tenants.size >= MAX_IN_MEMORY_TENANTS) {
      const oldestTenant = tenants.keys().next().value;
      if (oldestTenant !== undefined) tenants.delete(oldestTenant);
    }
    const safeTenantFile = tenantId.replace(/[^a-zA-Z0-9_-]/g, '_');
    const filePath = stateDir ? join(stateDir, `vault-${safeTenantFile}.jsonl`) : null;
    const entries = [];
    const settledTxHashes = new Set();
    let lastSeq = 0;
    let chainHeadHash = GENESIS_CHAIN_HASH;

    if (filePath && existsSync(filePath)) {
      try {
        const lines = readFileSync(filePath, 'utf8').split('\n').filter(Boolean);
        for (const line of lines) {
          try {
            const parsed = JSON.parse(line);
            if (parsed && typeof parsed.seq === 'number' && typeof parsed.entryHash === 'string') {
              entries.push(parsed);
              lastSeq = parsed.seq;
              chainHeadHash = parsed.entryHash;
              if (parsed.settlementUpgraded && parsed.summary && parsed.summary.transactionHash) {
                const netCfg = getSupportedNetworkConfig(String(parsed.summary.network || ''));
                const netKey = netCfg ? netCfg.caip2 : String(parsed.summary.network || '').toLowerCase();
                if (netKey) {
                  addBoundedSettledTxHash(
                    settledTxHashes,
                    `${netKey}:${String(parsed.summary.transactionHash).toLowerCase()}`
                  );
                }
              }
            }
          } catch {
            // ignore partial line
          }
        }
        while (entries.length > maxEntriesPerTenant) {
          entries.shift();
        }
      } catch {
        // ignore read error
      }
    }

    const state = { tenantId, entries, settledTxHashes, lastSeq, chainHeadHash, filePath };
    tenants.set(tenantId, state);
    return state;
  }

  function appendEntry(tenantState, entry) {
    if (tenantState.entries.length >= maxEntriesPerTenant) {
      tenantState.entries.shift();
    }
    tenantState.entries.push(entry);
    tenantState.lastSeq = entry.seq;
    tenantState.chainHeadHash = entry.entryHash;
    if (tenantState.filePath && stateDir) {
      try {
        mkdirSync(stateDir, { recursive: true });
        appendFileSync(tenantState.filePath, JSON.stringify(entry) + '\n', 'utf8');
      } catch {
        // in-memory state stays authoritative
      }
    }
    if (typeof onEntryAppended === 'function') {
      try {
        onEntryAppended(tenantState.tenantId, entry);
      } catch {
        // never fail customer ingest on replica hook error
      }
    }
  }

  function hydrateTenant(tenantId, { entries = [], settledTxHashes = [] } = {}) {
    if (!tenantId || typeof tenantId !== 'string') {
      return { ok: false, reason: 'invalid_tenant_id' };
    }
    const tenantState = getOrLoadTenant(tenantId);
    if (Array.isArray(settledTxHashes)) {
      for (const txKey of settledTxHashes) {
        if (typeof txKey === 'string' && txKey.includes(':')) {
          const [rawNet, rawTx] = txKey.split(':', 2);
          const netCfg = getSupportedNetworkConfig(rawNet);
          const netKey = netCfg ? netCfg.caip2 : rawNet.toLowerCase();
          if (netKey && rawTx) {
            addBoundedSettledTxHash(tenantState.settledTxHashes, `${netKey}:${rawTx.toLowerCase()}`);
          }
        }
      }
    }
    if (!Array.isArray(entries) || entries.length === 0) {
      return { ok: true, hydratedCount: 0, lastSeq: tenantState.lastSeq };
    }
    const candidateEntries = entries.filter((e) => e && typeof e.seq === 'number' && e.seq > tenantState.lastSeq);
    if (candidateEntries.length === 0) {
      return { ok: true, hydratedCount: 0, lastSeq: tenantState.lastSeq };
    }
    const combinedCheck = tenantState.entries.length > 0
      ? [tenantState.entries[tenantState.entries.length - 1], ...candidateEntries]
      : (candidateEntries[0].seq === 1 && candidateEntries[0].prevChainHash !== GENESIS_CHAIN_HASH
          ? null
          : candidateEntries);
    if (!combinedCheck) {
      return { ok: false, reason: 'genesis_prev_hash_mismatch' };
    }
    const integrity = verifyVaultChainIntegrity(combinedCheck);
    if (!integrity.valid) {
      return { ok: false, reason: 'chain_integrity_failed', brokenAtSeq: integrity.brokenAtSeq };
    }
    for (const parsed of candidateEntries) {
      if (tenantState.entries.length >= maxEntriesPerTenant) {
        tenantState.entries.shift();
      }
      tenantState.entries.push(parsed);
      tenantState.lastSeq = parsed.seq;
      tenantState.chainHeadHash = parsed.entryHash;
      if (parsed.settlementUpgraded && parsed.summary && parsed.summary.transactionHash) {
        const netCfg = getSupportedNetworkConfig(String(parsed.summary.network || ''));
        const netKey = netCfg ? netCfg.caip2 : String(parsed.summary.network || '').toLowerCase();
        if (netKey) {
          addBoundedSettledTxHash(
            tenantState.settledTxHashes,
            `${netKey}:${String(parsed.summary.transactionHash).toLowerCase()}`
          );
        }
      }
    }
    return { ok: true, hydratedCount: candidateEntries.length, lastSeq: tenantState.lastSeq };
  }

  async function ingestUnlocked(
    body,
    {
      tenantId,
      planConfig,
      fetchImpl = globalThis.fetch,
      lookupImpl,
      paxiomKey = null,
      liveVerifyEnabled = false
    }
  ) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return {
        ok: false,
        status: 400,
        body: { ok: false, error: { code: 'invalid_payload', message: 'Vault ingest body must be a JSON object.' } }
      };
    }

    const kind = body.kind === 'guard_event' ? 'guard_event' : 'receipt';
    const project = safeSlug(body.project || 'default', 64) || 'default';
    const environment = safeSlug(body.environment || 'production', 32) || 'production';
    const recordedAt = new Date().toISOString();
    const tenantState = getOrLoadTenant(tenantId);

    let trustState = 'unknown';
    let valid = false;
    let subjectHash = '';
    let summary = {};
    let isAnomaly = false;
    let settlementUpgraded = false;

    if (kind === 'receipt') {
      if (!body.receipt || typeof body.receipt !== 'object' || Array.isArray(body.receipt)) {
        return {
          ok: false,
          status: 400,
          body: { ok: false, error: { code: 'missing_receipt', message: 'Field "receipt" must be a JSON object when kind="receipt".' } }
        };
      }
      const hasOutput = Object.prototype.hasOwnProperty.call(body, 'output');
      const verifyOpts = {
        ...(hasOutput ? { output: body.output } : {}),
        ...(Array.isArray(body.expectedIssuerPublicKeys)
          ? { expectedIssuerPublicKeys: body.expectedIssuerPublicKeys }
          : {}),
        ...(typeof body.expectedPayTo === 'string' && body.expectedPayTo.trim()
          ? { expectedPayTo: body.expectedPayTo.trim() }
          : {}),
        ...(typeof body.expectedPayer === 'string' && body.expectedPayer.trim()
          ? { expectedPayer: body.expectedPayer.trim() }
          : {})
      };
      const verified = verifyReceipt(body.receipt, verifyOpts);
      trustState = verified.trustState;
      valid = Boolean(verified.valid);
      subjectHash = verified.receiptHash || hashCanonical(body.receipt);

      const p = (body.receipt && body.receipt.payload) || {};
      const pay = p.payment || {};
      const settle = pay.settlement || {};
      const service = p.service || {};
      let settlementStatus = settle.status || 'unknown';
      let onchainEvidence = null;
      let duplicateSettlementTx = false;

      const netCfg = getSupportedNetworkConfig(pay.network);
      const txHash = typeof settle.transactionHash === 'string' && settle.transactionHash.trim()
        ? settle.transactionHash.trim()
        : null;
      const settledTxKey = netCfg && txHash ? `${netCfg.caip2}:${txHash.toLowerCase()}` : null;

      if (settledTxKey && tenantState.settledTxHashes.has(settledTxKey)) {
        duplicateSettlementTx = true;
      }

      // Automatic Base / Base Sepolia USDC settlement upgrade on `vault_pro`
      const shouldAutoSettle = Boolean(
        !duplicateSettlementTx &&
        planConfig &&
        planConfig.autoSettleCheck &&
        body.autoSettleCheck !== false &&
        liveVerifyEnabled &&
        (trustState === 'settlement_claimed_not_checked' ||
          (trustState === 'valid_signature_only' && settlementStatus === 'claimed_not_checked'))
      );

      if (shouldAutoSettle) {
        // Require explicit buyer-pinned expectedPayTo (never trust seller's pay.payTo alone for auto-upgrade)
        const payTo = typeof body.expectedPayTo === 'string' && EVM_ADDRESS_RE.test(body.expectedPayTo.trim())
          ? body.expectedPayTo.trim()
          : null;

        if (netCfg && txHash && payTo && typeof pay.amountAtomic === 'string') {
          try {
            const onchain = await verifyOnchainUsdcSettlement(body.receipt, {
              env,
              fetchImpl,
              expectedPayTo: payTo
            });
            if (onchain && onchain.settled) {
              if (settledTxKey) {
                addBoundedSettledTxHash(tenantState.settledTxHashes, settledTxKey);
              }
              settlementStatus = 'verified_settled';
              trustState = hasOutput ? 'verified' : 'valid_signature_only';
              valid = trustState === 'verified';
              settlementUpgraded = true;
              onchainEvidence = {
                blockNumber: onchain.blockNumber,
                confirmations: onchain.confirmations,
                matchedTransfer: onchain.matchedTransfer
              };
            } else if (onchain && onchain.checked && !onchain.settled && onchain.reason !== 'tx_pending') {
              trustState = 'settlement_failed';
              valid = false;
            }
          } catch {
            // Leave settlement_claimed_not_checked intact on transient RPC error
          }
        }
      }

      isAnomaly = ANOMALY_TRUST_STATES.has(trustState) || duplicateSettlementTx;
      summary = {
        receiptId: safeSlug(p.receiptId || '', 96),
        issuerName: safeSlug(p.issuer && p.issuer.name, 96),
        issuerKeyId: safeSlug(p.issuer && p.issuer.keyId, 64),
        serviceResource: safeSlug(service.resource || (p.request && p.request.resource) || '', 256),
        method: safeSlug(service.method || (p.request && p.request.method) || '', 16),
        network: safeSlug(pay.network || '', 48),
        asset: safeSlug(pay.asset || '', 48),
        amountAtomic: safeSlug(pay.amountAtomic || '', 64),
        payer: safeSlug(pay.payer || '', 96),
        payTo: safeSlug(pay.payTo || '', 96),
        settlementStatus,
        transactionHash: safeSlug(settle.transactionHash || '', 128),
        outputHash: safeSlug(p.delivery && p.delivery.outputHash, 80),
        ...(duplicateSettlementTx ? { duplicateSettlementTx: true } : {}),
        ...(onchainEvidence ? { onchainEvidence } : {})
      };
    } else {
      if (!body.event || typeof body.event !== 'object' || Array.isArray(body.event)) {
        return {
          ok: false,
          status: 400,
          body: { ok: false, error: { code: 'missing_guard_event', message: 'Field "event" must be a JSON object when kind="guard_event".' } }
        };
      }
      const ev = body.event;
      subjectHash = hashCanonical(ev);
      const rawAction = safeSlug(
        String(
          ev.action || (ev.allow === true ? 'allow' : ev.allow === false ? 'deny' : ev.verdict || 'unknown')
        ),
        64
      ) || 'unknown';
      const actionLower = rawAction.toLowerCase();
      const codeStr = safeSlug(ev.code || ev.reasonCode || '', 80);
      trustState = codeStr ? `${actionLower}:${codeStr}` : actionLower;
      valid = actionLower === 'allow' || actionLower === 'capture' || actionLower === 'proceed';
      isAnomaly = !valid || ANOMALY_GUARD_ACTIONS.has(actionLower) || codeStr === 'circuit_breaker_open';
      summary = {
        action: rawAction,
        code: codeStr,
        serviceResource: safeSlug(ev.origin || ev.url || ev.resource || '', 256),
        network: safeSlug(ev.network || (ev.challenge && ev.challenge.network) || '', 48),
        asset: safeSlug(ev.asset || (ev.challenge && ev.challenge.asset) || '', 64),
        amountAtomic: safeSlug(ev.amountAtomic || ev.amount || '', 64),
        payer: safeSlug(ev.payer || '', 96),
        payTo: safeSlug(ev.payTo || (ev.challenge && ev.challenge.payTo) || '', 96),
        settlementStatus: safeSlug(ev.reservationId || '', 80),
        transactionHash: safeSlug(ev.transactionHash || '', 128)
      };
    }

    const seq = tenantState.lastSeq + 1;
    const prevChainHash = tenantState.chainHeadHash;
    const entryCore = {
      seq,
      prevChainHash,
      recordedAt,
      tenantId,
      kind,
      project,
      environment,
      trustState,
      valid,
      settlementUpgraded,
      subjectHash,
      summary
    };
    const entryHash = computeVaultEntryHash(entryCore);
    const attestation = signDetachedBundle(
      { vaultVersion: 'paxiom.vault.entry.v0', entryHash, seq, prevChainHash, tenantId, recordedAt },
      paxiomKey
    );
    const fullEntry = {
      ...entryCore,
      entryHash,
      ...(attestation ? { vaultAttestation: attestation } : {})
    };

    appendEntry(tenantState, fullEntry);

    let webhookAlert = null;
    if (isAnomaly && typeof body.alertWebhookUrl === 'string' && body.alertWebhookUrl.trim()) {
      webhookAlert = await dispatchSafeAlertWebhook(
        body.alertWebhookUrl.trim(),
        {
          alertVersion: 'paxiom.vault.alert.v0',
          recordedAt,
          tenantId,
          project,
          environment,
          kind,
          trustState,
          entryHash,
          seq,
          summary
        },
        { fetchImpl, lookupImpl }
      );
    }

    return {
      ok: true,
      status: 201,
      body: {
        ok: true,
        entry: fullEntry,
        chainHeadHash: tenantState.chainHeadHash,
        ...(webhookAlert ? { webhookAlert } : {})
      }
    };
  }

  async function ingest(body, opts = {}) {
    if (!stateDir && typeof beforeFirstIngest === 'function') {
      try {
        await beforeFirstIngest();
      } catch {}
    }
    const lockKey = String((opts && opts.tenantId) || '__default__');
    const prev = tenantIngestLocks.get(lockKey) || Promise.resolve();
    let release;
    const gate = new Promise((resolve) => {
      release = resolve;
    });
    const chained = prev.then(() => gate);
    tenantIngestLocks.set(lockKey, chained);
    await prev;
    try {
      return await ingestUnlocked(body, opts);
    } finally {
      release();
      if (tenantIngestLocks.get(lockKey) === chained) {
        tenantIngestLocks.delete(lockKey);
      }
    }
  }

  function queryEntries(tenantId, filters = {}) {
    const tenantState = getOrLoadTenant(tenantId);
    let list = tenantState.entries;

    if (filters.kind === 'receipt' || filters.kind === 'guard_event') {
      list = list.filter((e) => e.kind === filters.kind);
    }
    if (typeof filters.trustState === 'string' && filters.trustState.trim()) {
      const target = filters.trustState.trim();
      list = list.filter((e) => e.trustState === target);
    }
    if (typeof filters.project === 'string' && filters.project.trim()) {
      const proj = filters.project.trim();
      list = list.filter((e) => e.project === proj);
    }
    if (typeof filters.environment === 'string' && filters.environment.trim()) {
      const envName = filters.environment.trim();
      list = list.filter((e) => e.environment === envName);
    }

    const rawLimit = Number(filters.limit);
    const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(1000, Math.floor(rawLimit)) : 100;
    const sliced = list.slice(-limit);
    const integrity = verifyVaultChainIntegrity(tenantState.entries);

    return {
      ok: true,
      tenantId,
      totalStored: tenantState.entries.length,
      returned: sliced.length,
      chainHeadHash: tenantState.chainHeadHash,
      integrityValid: integrity.valid,
      entries: sliced
    };
  }

  function loadFullEntriesForExport(tenantState) {
    if (
      tenantState.filePath &&
      existsSync(tenantState.filePath) &&
      tenantState.lastSeq > tenantState.entries.length
    ) {
      try {
        const lines = readFileSync(tenantState.filePath, 'utf8').split('\n').filter(Boolean);
        const diskEntries = [];
        for (const line of lines) {
          try {
            const parsed = JSON.parse(line);
            if (parsed && typeof parsed.seq === 'number' && typeof parsed.entryHash === 'string') {
              diskEntries.push(parsed);
            }
          } catch {
            // ignore partial line
          }
        }
        return diskEntries.slice(-MAX_DISK_EXPORT_ENTRIES);
      } catch {
        return tenantState.entries;
      }
    }
    return tenantState.entries;
  }

  function exportAudit(tenantId, { format = 'json', kind, project, environment, paxiomKey = null } = {}) {
    const tenantState = getOrLoadTenant(tenantId);
    const fullEntries = loadFullEntriesForExport(tenantState);
    let filtered = fullEntries;
    if (kind === 'receipt' || kind === 'guard_event') {
      filtered = filtered.filter((e) => e.kind === kind);
    }
    if (typeof project === 'string' && project.trim()) {
      const proj = project.trim();
      filtered = filtered.filter((e) => e.project === proj);
    }
    if (typeof environment === 'string' && environment.trim()) {
      const envName = environment.trim();
      filtered = filtered.filter((e) => e.environment === envName);
    }
    const integrity = verifyVaultChainIntegrity(fullEntries);
    const queried = {
      totalStored: fullEntries.length,
      chainHeadHash: tenantState.chainHeadHash,
      integrityValid: integrity.valid,
      entries: filtered
    };
    const exportedAt = new Date().toISOString();

    if (format === 'csv') {
      const headerCols = [
        'seq',
        'recordedAt',
        'kind',
        'project',
        'environment',
        'trustState',
        'valid',
        'network',
        'asset',
        'amountAtomic',
        'payer',
        'payTo',
        'transactionHash',
        'serviceResource',
        'subjectHash',
        'prevChainHash',
        'entryHash'
      ];
      const rows = [headerCols.join(',')];
      for (const e of queried.entries) {
        const s = e.summary || {};
        rows.push(
          [
            e.seq,
            e.recordedAt,
            e.kind,
            e.project,
            e.environment,
            e.trustState,
            e.valid,
            s.network || '',
            s.asset || '',
            s.amountAtomic || '',
            s.payer || '',
            s.payTo || '',
            s.transactionHash || '',
            s.serviceResource || '',
            e.subjectHash,
            e.prevChainHash,
            e.entryHash
          ]
            .map(formatSafeCsvCell)
            .join(',')
        );
      }
      return {
        format: 'csv',
        contentType: 'text/csv; charset=utf-8',
        filename: `paxiom-audit-vault-${tenantId}-${exportedAt.slice(0, 10)}.csv`,
        body: rows.join('\r\n') + '\r\n'
      };
    }

    const bundleCore = {
      exportVersion: 'paxiom.vault.export.v0',
      exportedAt,
      tenantId,
      totalStored: queried.totalStored,
      exportedCount: queried.entries.length,
      chainHeadHash: queried.chainHeadHash,
      integrityValid: queried.integrityValid,
      entries: queried.entries
    };
    const signature = signDetachedBundle(bundleCore, paxiomKey);
    return {
      format: 'json',
      contentType: 'application/json; charset=utf-8',
      body: {
        ok: true,
        ...bundleCore,
        ...(signature ? { vaultBundleAttestation: signature } : {})
      }
    };
  }

  return {
    ingest,
    queryEntries,
    exportAudit,
    hydrateTenant
  };
}

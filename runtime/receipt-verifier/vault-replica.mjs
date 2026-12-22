// Ed25519-Authenticated Outbound Long-Poll Durable Vault & Billing Replica Hub
// Bridges stateless cloud front-doors (e.g. Render Free) to cold-iron local storage
// (e.g. D:\paxiom-vault 4 TB HDD) with zero open inbound ports, zero home IP exposure,
// replay-protected detached Ed25519 request signatures, and SHA-256 chain verification.

import crypto from 'node:crypto';

export const DEFAULT_VAULT_REPLICA_PUBLIC_KEY = 'EZmOHhJbSmk052AZQeoetWlxIH+54pG+AdLz+bc31a0=';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const MAX_CLOCK_SKEW_MS = 30_000;
const NONCE_TTL_MS = 90_000;
const MAX_SEEN_NONCES = 4096;
const MAX_JOURNAL_ENTRIES = 8192;
const REPLICA_HEALTH_TTL_MS = 90_000;
const MAX_LONG_POLL_WAIT_MS = 22_000;

export function sha256HexBytes(input) {
  return crypto.createHash('sha256').update(input ?? '', 'utf8').digest('hex');
}

export function buildReplicaCanonicalMessage({ method, path, timestampMs, nonce, rawBody }) {
  const bodyHash = sha256HexBytes(typeof rawBody === 'string' ? rawBody : '');
  return `paxiom-vault-replica.v1\n${String(method || 'POST').toUpperCase()}\n${path}\n${timestampMs}\n${nonce}\n${bodyHash}`;
}

export function signReplicaRequestHeaders({
  method = 'POST',
  path,
  rawBody = '',
  privateKeyPem,
  nowMs = Date.now()
}) {
  const timestampMs = String(Math.floor(nowMs));
  const nonce = crypto.randomBytes(16).toString('hex');
  const canonical = buildReplicaCanonicalMessage({ method, path, timestampMs, nonce, rawBody });
  const privKey = typeof privateKeyPem === 'string'
    ? crypto.createPrivateKey(privateKeyPem)
    : privateKeyPem;
  const sigBase64 = crypto.sign(null, Buffer.from(canonical, 'utf8'), privKey).toString('base64');
  return {
    'x-paxiom-replica-timestamp': timestampMs,
    'x-paxiom-replica-nonce': nonce,
    'x-paxiom-replica-signature': sigBase64
  };
}

function parseAuthorizedPublicKeys(env = process.env) {
  const explicit = typeof env.PAXIOM_VAULT_REPLICA_PUBLIC_KEY === 'string' && env.PAXIOM_VAULT_REPLICA_PUBLIC_KEY.trim()
    ? env.PAXIOM_VAULT_REPLICA_PUBLIC_KEY.trim()
    : '';
  const useProdDefault =
    String(env.RENDER || '').trim().toLowerCase() === 'true' ||
    String(env.PAXIOM_PRODUCTION_DEFAULTS || '').trim().toLowerCase() === 'true';
  const raw = explicit || (useProdDefault ? DEFAULT_VAULT_REPLICA_PUBLIC_KEY : '');
  if (!raw) return [];
  const keys = [];
  for (const token of raw.split(',').map((s) => s.trim()).filter(Boolean)) {
    try {
      const rawBytes = Buffer.from(token, 'base64');
      if (rawBytes.length === 32) {
        const spki = Buffer.concat([ED25519_SPKI_PREFIX, rawBytes]);
        keys.push(crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' }));
      }
    } catch {
      // skip malformed key entry
    }
  }
  return keys;
}

export function createVaultReplicaHub({ env = process.env } = {}) {
  const disabled = String(env.PAXIOM_VAULT_REPLICA_DISABLED || '').trim().toLowerCase() === 'true';
  const authorizedPubKeys = disabled ? [] : parseAuthorizedPublicKeys(env);
  const bootId = `boot_${crypto.randomBytes(12).toString('hex')}`;
  const startedAtMs = Date.now();

  const seenNonces = new Map(); // nonce -> expiresAtMs
  const journal = []; // { seq, recordedAt, kind, ... }
  let nextSeq = 0;
  let ackedSeq = 0;
  let hydrated = false;
  let lastHeartbeatMs = 0;

  const pollWaiters = new Set(); // functions () => void
  const commitWaiters = new Set(); // { targetSeq, resolve }
  const hydrateWaiters = new Set(); // functions () => void

  function sweepNonces(nowMs) {
    for (const [n, exp] of seenNonces.entries()) {
      if (exp <= nowMs) seenNonces.delete(n);
    }
  }

  function verifyRequest(req, path, rawBody, nowMs = Date.now()) {
    if (disabled || authorizedPubKeys.length === 0) {
      return { ok: false, status: 404, code: 'replica_disabled', message: 'Vault replica endpoint disabled.' };
    }
    const headers = (req && req.headers) || {};
    const tsRaw = String(headers['x-paxiom-replica-timestamp'] || '').trim();
    const nonce = String(headers['x-paxiom-replica-nonce'] || '').trim();
    const sigRaw = String(headers['x-paxiom-replica-signature'] || '').trim();

    if (!tsRaw || !/^[0-9]{10,16}$/.test(tsRaw) || !nonce || !/^[A-Za-z0-9_-]{16,128}$/.test(nonce) || !sigRaw) {
      return { ok: false, status: 401, code: 'missing_replica_auth', message: 'Missing or malformed Ed25519 replica signature headers.' };
    }
    const ts = Number(tsRaw);
    if (!Number.isSafeInteger(ts) || Math.abs(nowMs - ts) > MAX_CLOCK_SKEW_MS) {
      return { ok: false, status: 401, code: 'timestamp_out_of_window', message: 'Replica timestamp outside 30s replay window.' };
    }
    sweepNonces(nowMs);
    if (seenNonces.has(nonce)) {
      return { ok: false, status: 401, code: 'replay_detected', message: 'Replica nonce already used.' };
    }

    let sigBuf;
    try {
      sigBuf = Buffer.from(sigRaw, 'base64');
    } catch {
      return { ok: false, status: 401, code: 'malformed_signature', message: 'Invalid base64 signature.' };
    }
    if (sigBuf.length !== 64) {
      return { ok: false, status: 401, code: 'malformed_signature', message: 'Ed25519 signature must be 64 bytes.' };
    }

    const canonical = buildReplicaCanonicalMessage({
      method: req.method || 'POST',
      path,
      timestampMs: tsRaw,
      nonce,
      rawBody
    });
    const msgBuf = Buffer.from(canonical, 'utf8');

    let matched = false;
    for (const pubKey of authorizedPubKeys) {
      try {
        if (crypto.verify(null, msgBuf, pubKey, sigBuf)) {
          matched = true;
          break;
        }
      } catch {
        // continue checking keys
      }
    }
    if (!matched) {
      return { ok: false, status: 401, code: 'invalid_replica_signature', message: 'Ed25519 replica signature verification failed.' };
    }

    if (seenNonces.size >= MAX_SEEN_NONCES) {
      const oldest = seenNonces.keys().next().value;
      if (oldest !== undefined) seenNonces.delete(oldest);
    }
    seenNonces.set(nonce, nowMs + NONCE_TTL_MS);
    return { ok: true };
  }

  function notifyPollWaiters() {
    for (const wake of Array.from(pollWaiters)) {
      pollWaiters.delete(wake);
      try { wake(); } catch {}
    }
  }

  function advanceAck(newAckSeq) {
    if (typeof newAckSeq !== 'number' || !Number.isFinite(newAckSeq)) return;
    const cleanAck = Math.max(ackedSeq, Math.min(nextSeq, Math.floor(newAckSeq)));
    if (cleanAck > ackedSeq) {
      ackedSeq = cleanAck;
      while (journal.length > 0 && journal[0].seq <= ackedSeq) {
        journal.shift();
      }
      for (const w of Array.from(commitWaiters)) {
        if (ackedSeq >= w.targetSeq) {
          commitWaiters.delete(w);
          try { w.resolve({ committed: true, ackedSeq }); } catch {}
        }
      }
    }
  }

  function appendJournalItem(payload) {
    const seq = ++nextSeq;
    if (journal.length >= MAX_JOURNAL_ENTRIES) {
      journal.shift();
    }
    journal.push({
      seq,
      recordedAt: new Date().toISOString(),
      ...payload
    });
    notifyPollWaiters();
    return seq;
  }

  function recordVaultEntry(tenantId, entry) {
    return appendJournalItem({ kind: 'vault_entry', tenantId, entry });
  }

  function recordBillingEvent(event) {
    return appendJournalItem({ kind: 'billing_event', event });
  }

  function isDurable(nowMs = Date.now()) {
    return Boolean(hydrated && lastHeartbeatMs > 0 && nowMs - lastHeartbeatMs <= REPLICA_HEALTH_TTL_MS);
  }

  function waitForCommit(targetSeq, timeoutMs = 1200, nowMs = Date.now()) {
    if (!targetSeq || ackedSeq >= targetSeq) {
      return Promise.resolve({ committed: true, ackedSeq });
    }
    if (!isDurable(nowMs)) {
      return Promise.resolve({ committed: false, ackedSeq });
    }
    return new Promise((resolve) => {
      const waiter = {
        targetSeq,
        resolve: (res) => {
          clearTimeout(timer);
          resolve(res);
        }
      };
      const timer = setTimeout(() => {
        commitWaiters.delete(waiter);
        resolve({ committed: ackedSeq >= targetSeq, ackedSeq });
      }, timeoutMs);
      commitWaiters.add(waiter);
    });
  }

  const shouldWaitColdBootHydrate =
    String(env.RENDER || '').trim().toLowerCase() === 'true' ||
    String(env.PAXIOM_VAULT_REPLICA_WAIT_HYDRATE || '').trim().toLowerCase() === 'true';

  function waitForInitialHydration(timeoutMs = 2500, nowMs = Date.now()) {
    if (!shouldWaitColdBootHydrate || disabled || hydrated || authorizedPubKeys.length === 0) {
      return Promise.resolve(hydrated);
    }
    // Only wait during the brief cold-boot window right after container startup
    if (nowMs - startedAtMs > 15_000) {
      return Promise.resolve(hydrated);
    }
    return new Promise((resolve) => {
      const wake = () => {
        clearTimeout(timer);
        hydrateWaiters.delete(wake);
        resolve(true);
      };
      const timer = setTimeout(() => {
        hydrateWaiters.delete(wake);
        resolve(hydrated);
      }, timeoutMs);
      hydrateWaiters.add(wake);
    });
  }

  function markHydrated(nowMs = Date.now()) {
    hydrated = true;
    lastHeartbeatMs = nowMs;
    for (const wake of Array.from(hydrateWaiters)) {
      hydrateWaiters.delete(wake);
      try { wake(); } catch {}
    }
  }

  async function handlePoll({ body, req, nowMs = Date.now() }) {
    lastHeartbeatMs = nowMs;
    const clientBootId = body && typeof body.bootId === 'string' ? body.bootId.trim() : '';
    if (!hydrated || clientBootId !== bootId) {
      return {
        ok: true,
        bootId,
        needsHydrate: true,
        gapDetected: false,
        currentSeq: nextSeq,
        ackedSeq,
        entries: []
      };
    }

    if (body && typeof body.ackedSeq === 'number') {
      advanceAck(body.ackedSeq);
    }

    const collectPending = () => journal.filter((item) => item.seq > ackedSeq).slice(0, 200);
    let pending = collectPending();
    const rawWait = Number(body && body.waitMs);
    const waitMs = Number.isFinite(rawWait) && rawWait > 0
      ? Math.min(MAX_LONG_POLL_WAIT_MS, Math.floor(rawWait))
      : 0;

    if (pending.length === 0 && waitMs > 0) {
      await new Promise((resolve) => {
        const onWake = () => {
          cleanup();
          resolve();
        };
        const onClose = () => {
          cleanup();
          resolve();
        };
        const timer = setTimeout(() => {
          cleanup();
          resolve();
        }, waitMs);
        function cleanup() {
          clearTimeout(timer);
          pollWaiters.delete(onWake);
          if (req && typeof req.off === 'function') {
            req.off('close', onClose);
          }
        }
        pollWaiters.add(onWake);
        if (req && typeof req.on === 'function') {
          req.on('close', onClose);
        }
      });
      lastHeartbeatMs = Date.now();
      pending = collectPending();
    }

    const gapDetected = Boolean(journal.length > 0 && journal[0].seq > ackedSeq + 1);
    return {
      ok: true,
      bootId,
      needsHydrate: false,
      gapDetected,
      currentSeq: nextSeq,
      ackedSeq,
      entries: pending
    };
  }

  function snapshot(nowMs = Date.now()) {
    const gapDetected = Boolean(journal.length > 0 && journal[0].seq > ackedSeq + 1);
    return {
      connected: isDurable(nowMs),
      hydrated,
      gapDetected,
      ackedJournalSeq: ackedSeq,
      currentJournalSeq: nextSeq,
      pendingJournalEntries: journal.length
    };
  }

  return {
    bootId,
    verifyRequest,
    recordVaultEntry,
    recordBillingEvent,
    waitForCommit,
    waitForInitialHydration,
    markHydrated,
    handlePoll,
    isDurable,
    snapshot
  };
}

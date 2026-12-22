#!/usr/bin/env node
// Local Cold-Iron Vault & Billing Replica Daemon (e.g. Windows 4 TB HDD `D:\paxiom-vault`)
// Maintains an outbound-only, Ed25519-signed HTTPS long-poll connection to `https://api.paxiom.org`,
// rehydrates stateless Render containers automatically on deploy/restart, and fsyncs every
// SHA-256 hash-chained Cloud Audit Vault receipt and billing ledger mutation onto physical disk.

import crypto from 'node:crypto';
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
  writeSync
} from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { signReplicaRequestHeaders } from './vault-replica.mjs';

const MAX_HYDRATE_ENTRIES_PER_TENANT = 5000;
const MAX_HYDRATE_SETTLED_TX_HASHES_PER_TENANT = 25_000;
const MAX_SETTLED_TX_HASHES_PER_CHUNK = 800;
const HYDRATE_CHUNK_TARGET_BYTES = 96 * 1024; // strictly < 96 KiB per signed POST (well below 256 KiB server cap)
const HYDRATE_ENVELOPE_RESERVE_BYTES = 1024;

function fsyncAppendLine(filePath, obj) {
  const line = JSON.stringify(obj) + '\n';
  const fd = openSync(filePath, 'a');
  try {
    writeSync(fd, line, null, 'utf8');
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function readJsonLines(filePath) {
  if (!existsSync(filePath)) return [];
  const raw = readFileSync(filePath, 'utf8');
  const out = [];
  for (const line of raw.split('\n')) {
    if (!line.trim()) continue;
    try {
      out.push(JSON.parse(line));
    } catch {
      // ignore truncated trailing line
    }
  }
  return out;
}

function atomicWriteJson(filePath, obj) {
  const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  const data = JSON.stringify(obj, null, 2) + '\n';
  const fd = openSync(tmp, 'w');
  try {
    writeSync(fd, data, null, 'utf8');
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, filePath);
}

function safeTenantFileSlug(tenantId) {
  return String(tenantId || '').replace(/[^a-zA-Z0-9_-]/g, '_');
}

export function createLocalReplicaDiskStore(stateDir) {
  mkdirSync(stateDir, { recursive: true });
  const cursorPath = join(stateDir, 'replica-cursor.json');
  const billingPath = join(stateDir, 'commercial-keys.jsonl');
  const tenantIndexPath = join(stateDir, 'tenant-index.json');

  // Track tenantSlug -> canonical tenantId & lastSeq in memory to deduplicate retries in O(1)
  const tenantIdMap = existsSync(tenantIndexPath)
    ? JSON.parse(readFileSync(tenantIndexPath, 'utf8'))
    : {};
  const lastSeqByTenant = new Map();

  for (const [slug, tenantId] of Object.entries(tenantIdMap)) {
    const vPath = join(stateDir, `vault-${slug}.jsonl`);
    const entries = readJsonLines(vPath);
    if (entries.length > 0) {
      const last = entries[entries.length - 1];
      if (last && typeof last.seq === 'number') {
        lastSeqByTenant.set(tenantId, last.seq);
      }
    }
  }

  function loadCursor() {
    if (!existsSync(cursorPath)) return { bootId: '', ackedSeq: 0 };
    try {
      const parsed = JSON.parse(readFileSync(cursorPath, 'utf8'));
      return {
        bootId: typeof parsed.bootId === 'string' ? parsed.bootId : '',
        ackedSeq: typeof parsed.ackedSeq === 'number' ? parsed.ackedSeq : 0
      };
    } catch {
      return { bootId: '', ackedSeq: 0 };
    }
  }

  function saveCursor(cursor) {
    atomicWriteJson(cursorPath, cursor);
  }

  function applyJournalEntries(entries) {
    let applied = 0;
    for (const item of entries) {
      if (!item || typeof item !== 'object') continue;
      if (item.kind === 'billing_event' && item.event) {
        fsyncAppendLine(billingPath, item.event);
        applied += 1;
      } else if (item.kind === 'vault_entry' && item.tenantId && item.entry) {
        const tenantId = String(item.tenantId);
        const slug = safeTenantFileSlug(tenantId);
        if (tenantIdMap[slug] !== tenantId) {
          tenantIdMap[slug] = tenantId;
          atomicWriteJson(tenantIndexPath, tenantIdMap);
        }
        const curLast = lastSeqByTenant.get(tenantId) || 0;
        if (typeof item.entry.seq === 'number' && item.entry.seq <= curLast) {
          // Idempotent duplicate on retry; skip re-appending
          continue;
        }
        const vPath = join(stateDir, `vault-${slug}.jsonl`);
        fsyncAppendLine(vPath, item.entry);
        if (typeof item.entry.seq === 'number') {
          lastSeqByTenant.set(tenantId, item.entry.seq);
        }
        applied += 1;
      }
    }
    return applied;
  }

  function buildHydrationChunks(targetBootId) {
    const chunks = [];
    const maxPayloadContentBytes = HYDRATE_CHUNK_TARGET_BYTES - HYDRATE_ENVELOPE_RESERVE_BYTES;
    const billingEvents = readJsonLines(billingPath);

    // 1. Chunk billing events strictly below 96 KiB
    let curBilling = [];
    let curBytes = 0;
    for (const ev of billingEvents) {
      const sz = Buffer.byteLength(JSON.stringify(ev), 'utf8') + 2;
      if (curBilling.length > 0 && curBytes + sz >= maxPayloadContentBytes) {
        chunks.push({ bootId: targetBootId, billingEvents: curBilling, tenants: {}, done: false });
        curBilling = [];
        curBytes = 0;
      }
      curBilling.push(ev);
      curBytes += sz;
    }
    if (curBilling.length > 0) {
      chunks.push({ bootId: targetBootId, billingEvents: curBilling, tenants: {}, done: false });
    }

    // 2. Discover all vault-*.jsonl files on disk (even if tenant-index.json was rebuilt)
    for (const fn of readdirSync(stateDir)) {
      if (!fn.startsWith('vault-') || !fn.endsWith('.jsonl')) continue;
      const slug = fn.slice('vault-'.length, -'.jsonl'.length);
      const allEntries = readJsonLines(join(stateDir, fn)).filter(
        (e) => e && typeof e.seq === 'number' && typeof e.entryHash === 'string'
      );
      if (allEntries.length === 0) continue;
      const tenantId = tenantIdMap[slug] || allEntries[0].tenantId || slug;
      const rawSettledTxHashes = [];
      for (const e of allEntries) {
        if (e.settlementUpgraded && e.summary && e.summary.transactionHash && e.summary.network) {
          rawSettledTxHashes.push(`${String(e.summary.network)}:${String(e.summary.transactionHash).toLowerCase()}`);
        }
      }
      const settledTxHashes = rawSettledTxHashes.slice(-MAX_HYDRATE_SETTLED_TX_HASHES_PER_TENANT);
      const tailEntries = allEntries.slice(-MAX_HYDRATE_ENTRIES_PER_TENANT);

      // Chunk settledTxHashes into <= 800 hashes (< 96 KiB per chunk)
      const hashBatches = [];
      let curHashes = [];
      let curHashBytes = 0;
      for (const txKey of settledTxHashes) {
        const sz = Buffer.byteLength(JSON.stringify(txKey), 'utf8') + 2;
        if (
          curHashes.length > 0 &&
          (curHashes.length >= MAX_SETTLED_TX_HASHES_PER_CHUNK || curHashBytes + sz >= maxPayloadContentBytes)
        ) {
          hashBatches.push({ hashes: curHashes, bytes: curHashBytes });
          curHashes = [];
          curHashBytes = 0;
        }
        curHashes.push(txKey);
        curHashBytes += sz;
      }
      if (curHashes.length > 0) {
        hashBatches.push({ hashes: curHashes, bytes: curHashBytes });
      }

      // Emit all full settledTxHashes chunks upfront, keeping a small final hash batch to piggyback on the first entry chunk if it fits < 96 KiB
      let pendingHashes = [];
      let pendingHashBytes = 0;
      if (hashBatches.length > 0) {
        for (let i = 0; i < hashBatches.length - 1; i += 1) {
          chunks.push({
            bootId: targetBootId,
            billingEvents: [],
            tenants: {
              [tenantId]: {
                entries: [],
                settledTxHashes: hashBatches[i].hashes
              }
            },
            done: false
          });
        }
        const lastHashBatch = hashBatches[hashBatches.length - 1];
        pendingHashes = lastHashBatch.hashes;
        pendingHashBytes = lastHashBatch.bytes;
      }

      // Send a tenant's contiguous tail slice (splitting across chunks strictly < 96 KiB)
      let sliceBatch = [];
      let sliceBytes = pendingHashBytes;
      for (const entry of tailEntries) {
        const sz = Buffer.byteLength(JSON.stringify(entry), 'utf8') + 2;
        if ((sliceBatch.length > 0 || pendingHashes.length > 0) && sliceBytes + sz >= maxPayloadContentBytes) {
          chunks.push({
            bootId: targetBootId,
            billingEvents: [],
            tenants: {
              [tenantId]: {
                entries: sliceBatch,
                settledTxHashes: pendingHashes
              }
            },
            done: false
          });
          pendingHashes = [];
          pendingHashBytes = 0;
          sliceBatch = [];
          sliceBytes = 0;
        }
        sliceBatch.push(entry);
        sliceBytes += sz;
      }
      if (sliceBatch.length > 0 || pendingHashes.length > 0) {
        chunks.push({
          bootId: targetBootId,
          billingEvents: [],
          tenants: {
            [tenantId]: {
              entries: sliceBatch,
              settledTxHashes: pendingHashes
            }
          },
          done: false
        });
      }
    }

    if (chunks.length === 0) {
      chunks.push({ bootId: targetBootId, billingEvents: [], tenants: {}, done: true });
    } else {
      chunks[chunks.length - 1].done = true;
    }
    return chunks;
  }

  return {
    loadCursor,
    saveCursor,
    applyJournalEntries,
    buildHydrationChunks
  };
}

export async function signedReplicaPost({
  apiBaseUrl,
  path,
  bodyObj,
  privateKeyPem,
  fetchImpl = globalThis.fetch,
  timeoutMs = 30_000
}) {
  const rawBody = JSON.stringify(bodyObj);
  const sigHeaders = signReplicaRequestHeaders({
    method: 'POST',
    path,
    rawBody,
    privateKeyPem
  });
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`${apiBaseUrl.replace(/\/+$/, '')}${path}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': 'Paxiom-Local-Vault-Replica/0.5.0',
        ...sigHeaders
      },
      body: rawBody,
      redirect: 'error',
      signal: controller.signal
    });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    return { status: res.status, ok: res.status >= 200 && res.status < 300, body: json, rawText: text };
  } finally {
    clearTimeout(timer);
  }
}

export async function runVaultReplicaSyncStep({
  apiBaseUrl,
  privateKeyPem,
  diskStore,
  waitMs = 20_000,
  fetchImpl = globalThis.fetch,
  onLog = () => {}
}) {
  let cursor = diskStore.loadCursor();

  const pollRes = await signedReplicaPost({
    apiBaseUrl,
    path: '/v1/internal/vault-replica/poll',
    bodyObj: { bootId: cursor.bootId, ackedSeq: cursor.ackedSeq, waitMs },
    privateKeyPem,
    fetchImpl,
    timeoutMs: Math.max(15_000, waitMs + 10_000)
  });

  if (!pollRes.ok || !pollRes.body) {
    throw new Error(`Poll failed HTTP ${pollRes.status}: ${pollRes.rawText.slice(0, 200)}`);
  }

  const serverBootId = pollRes.body.bootId;
  if (pollRes.body.needsHydrate || serverBootId !== cursor.bootId) {
    onLog(`[replica] Hydrating cloud front-door (${serverBootId}) from local disk...`);
    const chunks = diskStore.buildHydrationChunks(serverBootId);
    let hydratedSeq = 0;
    for (let i = 0; i < chunks.length; i += 1) {
      const hydRes = await signedReplicaPost({
        apiBaseUrl,
        path: '/v1/internal/vault-replica/hydrate',
        bodyObj: chunks[i],
        privateKeyPem,
        fetchImpl,
        timeoutMs: 20_000
      });
      if (!hydRes.ok || !hydRes.body) {
        throw new Error(`Hydrate chunk ${i + 1}/${chunks.length} failed HTTP ${hydRes.status}: ${hydRes.rawText.slice(0, 200)}`);
      }
      hydratedSeq = typeof hydRes.body.currentSeq === 'number' ? hydRes.body.currentSeq : 0;
    }
    cursor = { bootId: serverBootId, ackedSeq: 0 };
    diskStore.saveCursor(cursor);
    onLog(`[replica] Hydrated ${chunks.length} chunk(s) onto ${serverBootId} (serverSeq=${hydratedSeq}).`);

    // Immediately drain any journal items generated during cold-boot
    const drainRes = await signedReplicaPost({
      apiBaseUrl,
      path: '/v1/internal/vault-replica/poll',
      bodyObj: { bootId: cursor.bootId, ackedSeq: cursor.ackedSeq, waitMs: 0 },
      privateKeyPem,
      fetchImpl,
      timeoutMs: 15_000
    });
    if (drainRes.ok && drainRes.body && Array.isArray(drainRes.body.entries) && drainRes.body.entries.length > 0) {
      diskStore.applyJournalEntries(drainRes.body.entries);
      const maxSeq = drainRes.body.entries[drainRes.body.entries.length - 1].seq;
      cursor = { bootId: serverBootId, ackedSeq: maxSeq };
      diskStore.saveCursor(cursor);
      await signedReplicaPost({
        apiBaseUrl,
        path: '/v1/internal/vault-replica/poll',
        bodyObj: { bootId: cursor.bootId, ackedSeq: cursor.ackedSeq, waitMs: 0 },
        privateKeyPem,
        fetchImpl,
        timeoutMs: 15_000
      });
    }
    return { hydrated: true, bootId: serverBootId, syncedEntries: 0 };
  }

  const entries = Array.isArray(pollRes.body.entries) ? pollRes.body.entries : [];
  if (entries.length > 0) {
    const applied = diskStore.applyJournalEntries(entries);
    const maxSeq = entries[entries.length - 1].seq;
    cursor = { bootId: serverBootId, ackedSeq: maxSeq };
    diskStore.saveCursor(cursor);
    // Immediately send non-blocking ACK so waiting ingest requests resolve in <40ms!
    await signedReplicaPost({
      apiBaseUrl,
      path: '/v1/internal/vault-replica/poll',
      bodyObj: { bootId: cursor.bootId, ackedSeq: cursor.ackedSeq, waitMs: 0 },
      privateKeyPem,
      fetchImpl,
      timeoutMs: 15_000
    });
    onLog(`[replica] Fsynced ${applied} new journal item(s) up to seq=${maxSeq} (${serverBootId}).`);
    return { hydrated: false, bootId: serverBootId, syncedEntries: entries.length };
  }

  return { hydrated: false, bootId: serverBootId, syncedEntries: 0 };
}

export async function startVaultReplicaDaemon({
  apiBaseUrl = process.env.PAXIOM_REPLICA_API_URL || 'https://api.paxiom.org',
  privateKeyPath = process.env.PAXIOM_REPLICA_KEY_PATH || 'D:\\paxiom-vault\\keys\\replica-ed25519.key.pem',
  stateDir = process.env.PAXIOM_REPLICA_STATE_DIR || 'D:\\paxiom-vault\\state',
  waitMs = 20_000,
  fetchImpl = globalThis.fetch
} = {}) {
  const privateKeyPem = readFileSync(privateKeyPath, 'utf8');
  const diskStore = createLocalReplicaDiskStore(stateDir);
  const logPath = join(stateDir, 'replica-daemon.log');

  function logLine(msg) {
    const line = `${new Date().toISOString()} ${msg}`;
    console.log(line);
    try {
      writeFileSync(logPath, line + '\n', { flag: 'a', encoding: 'utf8' });
    } catch {}
  }

  logLine(`[replica] Starting Paxiom Cold-Iron Vault Replica -> ${apiBaseUrl} (stateDir=${stateDir})`);
  let backoffMs = 1000;
  let running = true;

  const stop = () => {
    running = false;
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);

  while (running) {
    try {
      await runVaultReplicaSyncStep({
        apiBaseUrl,
        privateKeyPem,
        diskStore,
        waitMs,
        fetchImpl,
        onLog: logLine
      });
      backoffMs = 1000;
    } catch (err) {
      logLine(`[replica] Transient sync error (${err && err.message ? err.message : String(err)}); retrying in ${backoffMs}ms`);
      await new Promise((r) => setTimeout(r, backoffMs));
      backoffMs = Math.min(15_000, backoffMs * 2);
    }
  }
}

const isDirectEntry = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isDirectEntry) {
  startVaultReplicaDaemon().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}

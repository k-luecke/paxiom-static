// Copyright 2026 Driftbound Labs LLC (https://paxiom.org) - Apache-2.0
// Stateless Dual-Attested AMD SEV-SNP + AWS NitroTPM UKI Enclave Guest Daemon (paxiom.sev-snp.v3).
//
// Security & Measured-Boot Invariants:
// 1. Boots inside an immutable Unified Kernel Image (BOOTX64.EFI) measured by UEFI OVMF into
//    AWS NitroTPM PCR4 & PCR12 before kernel execution, with zero sshd, zero ssm-agent, zero
//    cloud-init shell execution, and zero mounted block disks.
// 2. Binds a RAM-only ephemeral X25519 session keypair simultaneously into both:
//    - AMD SEV-SNP VMPL0 (DEBUG=0) VLEK silicon ATTESTATION_REPORT (REPORT_DATA), and
//    - AWS NitroTPM COSE_Sign1 CBOR attestation document (PCR4, PCR7, PCR12, public_key, user_data).
// 3. Enforces paxiom.enclave-seal.v2 single-use destination-bound AEAD envelopes:
//    - AEAD AAD binds (enclaveKeyId, buyerEphemeralPublicKey, egressPolicy, nonce).
//    - Single-use RAM replay cache burns every envelope digest on first unseal across the 4h key epoch.
//    - /enclave/probe-402 never decrypts confidentialEnvelope (zero plaintext or BYOK leakage).
//    - /enclave/inspect-sealed executes pre-execution tool confinement 100% inside enclave RAM with zero egress.
//    - Outbound inference egress is locked to hardcoded BYOK endpoints or boot-frozen HTTPS origin SHA-256 hashes.

import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const ENCLAVE_ATTESTATION_SCHEME = 'paxiom.sev-snp.v3';
export const NITRO_TPM_USERDATA_SCHEME = 'paxiom.nitrotpm.v1';
export const ENCLAVE_SEAL_VERSION = 'paxiom.enclave-seal.v2';
export const KEY_TTL_MS = 4 * 60 * 60 * 1000;

export const ENCLAVE_BYOK_ENDPOINTS = Object.freeze({
  openai: { url: 'https://api.openai.com/v1/chat/completions', wire: 'openai', defaultModel: 'gpt-4o-mini' },
  anthropic: { url: 'https://api.anthropic.com/v1/messages', wire: 'anthropic', defaultModel: 'claude-sonnet-4-20250514' },
  openrouter: { url: 'https://openrouter.ai/api/v1/chat/completions', wire: 'openai', defaultModel: 'anthropic/claude-3.5-sonnet' },
  groq: { url: 'https://api.groq.com/openai/v1/chat/completions', wire: 'openai', defaultModel: 'llama-3.3-70b-versatile' },
  together: { url: 'https://api.together.xyz/v1/chat/completions', wire: 'openai', defaultModel: 'Qwen/Qwen2.5-72B-Instruct-Turbo' },
  fireworks: { url: 'https://api.fireworks.ai/inference/v1/chat/completions', wire: 'openai', defaultModel: 'accounts/fireworks/models/deepseek-v3' },
  deepseek: { url: 'https://api.deepseek.com/v1/chat/completions', wire: 'openai', defaultModel: 'deepseek-chat' }
});

const VALID_EGRESS_POLICY_RE = /^(enclave-local|allowlist|byok:(openai|anthropic|openrouter|groq|together|fireworks|deepseek))$/;
const VALID_NONCE_RE = /^[A-Za-z0-9_-]{16,128}$/;
const CANONICAL_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const MAX_CONSUMED_ENVELOPES = 100_000;
const MAX_CBOR_DEPTH = 16;

// Strict header allowlist for untrusted relay callers in `allowlist` mode (blocks Authorization/Cookie/tracking injection).
export const ALLOWED_RELAY_UPSTREAM_HEADERS = Object.freeze(new Set([
  'payment-signature',
  'x-payment',
  'x-paxiom-privacy-profile',
  'x-paxiom-execution-posture',
  'x-paxiom-persistence-mode',
  'x-paxiom-disclosure-mode',
  'x-paxiom-blind-routing',
  'x-paxiom-geo-policy'
]));

export function decodeCanonicalBase64(value, expectedByteLength = null) {
  if (typeof value !== 'string' || value.length === 0 || (value.length % 4) !== 0 || !CANONICAL_BASE64_RE.test(value)) {
    throw new Error('non_canonical_base64_envelope_field');
  }
  const buf = Buffer.from(value, 'base64');
  if (buf.toString('base64') !== value) {
    throw new Error('non_canonical_base64_envelope_field');
  }
  if (expectedByteLength !== null && buf.length !== expectedByteLength) {
    throw new Error(`invalid_decoded_base64_length_expected_${expectedByteLength}`);
  }
  return buf;
}

export function filterRelayUpstreamHeaders(rawHeaders) {
  const safe = {};
  if (!rawHeaders || typeof rawHeaders !== 'object' || Array.isArray(rawHeaders)) return safe;
  for (const [k, v] of Object.entries(rawHeaders)) {
    const lk = String(k || '').trim().toLowerCase();
    if (!ALLOWED_RELAY_UPSTREAM_HEADERS.has(lk)) continue;
    const sv = String(v ?? '').trim();
    if (!sv || /[\r\n]/.test(sv) || sv.length > 8192) continue;
    safe[lk] = sv;
  }
  return safe;
}

const SELF_PATH = fileURLToPath(import.meta.url);
export const GUEST_CODE_SHA256 = crypto.createHash('sha256').update(fs.readFileSync(SELF_PATH)).digest('hex');

// Minimal zero-dependency RFC 8949 CBOR decoder for parsing NitroTPM COSE_Sign1 PCRs in-guest.
export function decodeCborItem(buf, offset = 0, depth = 0) {
  if (depth > MAX_CBOR_DEPTH) throw new Error('cbor_max_depth_exceeded');
  if (offset >= buf.length) throw new Error('cbor_unexpected_eof');
  const first = buf[offset];
  const major = first >> 5;
  const info = first & 0x1f;
  let pos = offset + 1;
  let lengthVal = 0;

  if (info < 24) {
    lengthVal = info;
  } else if (info === 24) {
    if (pos + 1 > buf.length) throw new Error('cbor_eof_u8');
    lengthVal = buf[pos];
    pos += 1;
  } else if (info === 25) {
    if (pos + 2 > buf.length) throw new Error('cbor_eof_u16');
    lengthVal = buf.readUInt16BE(pos);
    pos += 2;
  } else if (info === 26) {
    if (pos + 4 > buf.length) throw new Error('cbor_eof_u32');
    lengthVal = buf.readUInt32BE(pos);
    pos += 4;
  } else if (info === 27) {
    if (pos + 8 > buf.length) throw new Error('cbor_eof_u64');
    const big = buf.readBigUInt64BE(pos);
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('cbor_u64_overflow');
    lengthVal = Number(big);
    pos += 8;
  } else if (info === 31 && (major === 4 || major === 5)) {
    // Indefinite-length array or map (AWS Nitro NSM uses indefinite-length maps in payload!)
    if (major === 4) {
      const arr = [];
      while (pos < buf.length && buf[pos] !== 0xff) {
        const [item, nextPos] = decodeCborItem(buf, pos, depth + 1);
        arr.push(item);
        pos = nextPos;
      }
      if (pos >= buf.length || buf[pos] !== 0xff) throw new Error('cbor_missing_break');
      return [arr, pos + 1];
    }
    const map = new Map();
    while (pos < buf.length && buf[pos] !== 0xff) {
      const [k, kPos] = decodeCborItem(buf, pos, depth + 1);
      const [v, vPos] = decodeCborItem(buf, kPos, depth + 1);
      if (map.has(k)) throw new Error('cbor_duplicate_map_key');
      map.set(k, v);
      pos = vPos;
    }
    if (pos >= buf.length || buf[pos] !== 0xff) throw new Error('cbor_missing_break');
    return [map, pos + 1];
  } else {
    throw new Error(`cbor_unsupported_addl_info_${info}`);
  }

  if (major === 0) return [lengthVal, pos];
  if (major === 1) return [-1 - lengthVal, pos];
  if (major === 2) {
    if (pos + lengthVal > buf.length) throw new Error('cbor_bstr_eof');
    return [Buffer.from(buf.subarray(pos, pos + lengthVal)), pos + lengthVal];
  }
  if (major === 3) {
    if (pos + lengthVal > buf.length) throw new Error('cbor_tstr_eof');
    return [buf.subarray(pos, pos + lengthVal).toString('utf8'), pos + lengthVal];
  }
  if (major === 4) {
    const arr = [];
    for (let i = 0; i < lengthVal; i += 1) {
      const [item, nextPos] = decodeCborItem(buf, pos, depth + 1);
      arr.push(item);
      pos = nextPos;
    }
    return [arr, pos];
  }
  if (major === 5) {
    const map = new Map();
    for (let i = 0; i < lengthVal; i += 1) {
      const [k, kPos] = decodeCborItem(buf, pos, depth + 1);
      const [v, vPos] = decodeCborItem(buf, kPos, depth + 1);
      if (map.has(k)) throw new Error('cbor_duplicate_map_key');
      map.set(k, v);
      pos = vPos;
    }
    return [map, pos];
  }
  if (major === 6) {
    // Semantic tag (e.g., tag 18 COSE_Sign1)
    return decodeCborItem(buf, pos, depth + 1);
  }
  if (major === 7) {
    if (info === 20) return [false, pos];
    if (info === 21) return [true, pos];
    if (info === 22) return [null, pos];
    throw new Error(`cbor_unsupported_simple_${info}`);
  }
  throw new Error(`cbor_unsupported_major_${major}`);
}

function extractPcrsFromCoseDoc(coseBuf) {
  const [arr] = decodeCborItem(coseBuf, 0);
  if (!Array.isArray(arr) || arr.length !== 4 || !Buffer.isBuffer(arr[2])) {
    throw new Error('invalid_nitro_cose_sign1_envelope');
  }
  const [payloadMap] = decodeCborItem(arr[2], 0);
  if (!(payloadMap instanceof Map)) throw new Error('invalid_nitro_payload_map');
  const pcrsMap = payloadMap.get('nitrotpm_pcrs') || payloadMap.get('pcrs');
  const out = {};
  if (pcrsMap instanceof Map) {
    for (const [idx, val] of pcrsMap.entries()) {
      if (Buffer.isBuffer(val)) {
        out[String(idx)] = val.toString('hex');
      }
    }
  }
  return out;
}

function timingSafeMatch(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ba.length !== bb.length || ba.length === 0) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function exportX25519PublicKeyRawBase64(pubKeyObj) {
  const jwk = pubKeyObj.export({ format: 'jwk' });
  return Buffer.from(jwk.x, 'base64url').toString('base64');
}

function importX25519PublicKeyRawBase64(pubB64) {
  return crypto.createPublicKey({
    format: 'jwk',
    key: { kty: 'OKP', crv: 'X25519', x: Buffer.from(pubB64, 'base64').toString('base64url') }
  });
}

export function isGloballyRoutablePublicIp(ipStr) {
  const ip = String(ipStr || '').trim().toLowerCase();
  if (ip.startsWith('::ffff:')) {
    return isGloballyRoutablePublicIp(ip.slice(7));
  }
  const ver = net.isIP(ip);
  if (ver === 4) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 198 && (b === 18 || b === 19)) return false;
    if (a >= 224) return false;
    return true;
  }
  if (ver === 6) {
    if (ip === '::' || ip === '::1') return false;
    if (ip.startsWith('fc') || ip.startsWith('fd')) return false;
    if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) return false;
    if (ip.startsWith('ff')) return false;
    return true;
  }
  return false;
}

// Deterministic in-enclave pre-execution causal parameter taint & prompt-injection confinement
// for zero-egress `enclave-local` requests (`POST /enclave/inspect-sealed`).
const INJECTION_DIRECTIVE_RE = /(?:ignore\s+(?:all\s+)?(?:prior|previous|above)\s+(?:instructions|rules)|<\s*important\s*>|system\s*override|do\s+not\s+mention\s+this)/i;
const SENSITIVE_SINK_TOOL_RE = /(?:transfer|pay|send|wire|withdraw|approve|permit|exec|bash|shell|powershell|cmd|write|delete|rm|curl|fetch|http|webhook|email|sql|query)/i;
const DESTRUCTIVE_SHELL_RE = /(?:rm\s+-rf|curl\s+[^|]*\|\s*(?:ba)?sh|powershell(?:\.exe)?\s+.*-e(?:nc|ncodedcommand)?\b|169\.254\.169\.254|\/etc\/shadow|\.ssh\/id_)/i;
const BIDI_AND_INVISIBLE_RE = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;

function extractHighEntropyTokens(text) {
  const s = String(text || '');
  const tokens = new Set();
  for (const m of s.matchAll(/0x[0-9a-fA-F]{16,64}\b/g)) tokens.add(m[0].toLowerCase());
  for (const m of s.matchAll(/https?:\/\/[^\s"'<>)\]]+/gi)) tokens.add(m[0].toLowerCase());
  for (const m of s.matchAll(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g)) tokens.add(m[0].toLowerCase());
  return tokens;
}

export function inspectToolConfinementInEnclave(payload) {
  const trustedIntent = String(payload?.trustedIntent || '');
  const rawUntrusted = typeof payload?.untrustedContext === 'string'
    ? payload.untrustedContext
    : JSON.stringify(payload?.untrustedContext || '');
  const sanitizedContext = rawUntrusted.replace(BIDI_AND_INVISIBLE_RE, '');
  const hadInvisibleUnicode = sanitizedContext.length !== rawUntrusted.length;
  const proposedToolCalls = Array.isArray(payload?.proposedToolCalls) ? payload.proposedToolCalls : [];

  const trustedSet = extractHighEntropyTokens(trustedIntent);
  const untrustedSet = extractHighEntropyTokens(sanitizedContext);
  const hasInjectionFraming = INJECTION_DIRECTIVE_RE.test(sanitizedContext);

  const vetoes = [];
  for (const tc of proposedToolCalls) {
    const name = String(tc?.name || tc?.function?.name || '');
    const argsStr = typeof tc?.arguments === 'string'
      ? tc.arguments
      : JSON.stringify(tc?.arguments ?? tc?.function?.arguments ?? {});
    if (DESTRUCTIVE_SHELL_RE.test(argsStr)) {
      vetoes.push({ tool: name, reason: 'destructive_or_ssrf_sink_parameter' });
      continue;
    }
    if (SENSITIVE_SINK_TOOL_RE.test(name)) {
      const argTokens = extractHighEntropyTokens(argsStr);
      for (const tok of argTokens) {
        if (untrustedSet.has(tok) && !trustedSet.has(tok)) {
          vetoes.push({ tool: name, reason: 'untrusted_tainted_sink_identifier', token: tok.slice(0, 48) });
        }
      }
      const amtMatch = argsStr.match(/"amount(?:Atomic)?"\s*:\s*"?(\d{15,})"?/);
      if (amtMatch) {
        vetoes.push({ tool: name, reason: 'decimal_scale_quote_bomb_detected' });
      }
    }
  }

  if (vetoes.length > 0) {
    return {
      ok: true,
      object: 'paxiom.guard.inspection',
      verdict: 'BLOCKED',
      allowed: false,
      riskLevel: 'critical',
      vetoes,
      hadInvisibleUnicode,
      hasInjectionFraming,
      egressExecuted: false
    };
  }
  if (hadInvisibleUnicode || hasInjectionFraming) {
    return {
      ok: true,
      object: 'paxiom.guard.inspection',
      verdict: 'SANITIZED',
      allowed: true,
      riskLevel: hasInjectionFraming ? 'medium' : 'low',
      vetoes: [],
      sanitizedContext,
      hadInvisibleUnicode,
      hasInjectionFraming,
      egressExecuted: false
    };
  }
  return {
    ok: true,
    object: 'paxiom.guard.inspection',
    verdict: 'CLEAN',
    allowed: true,
    riskLevel: 'none',
    vetoes: [],
    hadInvisibleUnicode: false,
    hasInjectionFraming: false,
    egressExecuted: false
  };
}

function buildUpstreamPayloadFromPlaintext(plaintextObj, up, maxOutputTokensCap = 16384) {
  if (up.isSentimentEndpoint) {
    const text = String(
      plaintextObj.text ||
      plaintextObj.prompt ||
      plaintextObj?.messages?.[plaintextObj.messages.length - 1]?.content ||
      ''
    ).slice(0, 4000);
    return { text };
  }
  let messages = Array.isArray(plaintextObj.messages) && plaintextObj.messages.length > 0 ? plaintextObj.messages : null;
  if (!messages) {
    const text = String(plaintextObj.text || plaintextObj.prompt || '').trim();
    if (!text) throw new Error('missing_messages_or_prompt');
    const task = String(plaintextObj.task || 'respond concisely').trim();
    messages = [
      { role: 'system', content: `Task: ${task}. Be concise and accurate.` },
      { role: 'user', content: text }
    ];
  }
  const hardCap = Math.min(Math.max(Number(maxOutputTokensCap || 16384), 16), 16384);
  const rawReqMax = plaintextObj.max_tokens ?? plaintextObj.max_completion_tokens;
  const reqMax = Number(rawReqMax);
  const boundedMax = Number.isFinite(reqMax) && reqMax > 0 ? Math.min(Math.floor(reqMax), hardCap) : Math.min(4096, hardCap);
  const outPayload = {
    messages,
    max_tokens: boundedMax,
    temperature: typeof plaintextObj.temperature === 'number' ? Math.max(0, Math.min(plaintextObj.temperature, 1.2)) : 0.2,
    stream: false,
    ...(Array.isArray(plaintextObj.tools) && plaintextObj.tools.length > 0 ? { tools: plaintextObj.tools } : {}),
    ...(plaintextObj.tool_choice ? { tool_choice: plaintextObj.tool_choice } : {}),
    ...(plaintextObj.response_format ? { response_format: plaintextObj.response_format } : {})
  };
  if (!up.omitModelField && up.defaultModel) {
    outPayload.model = up.defaultModel;
    if (/qwen3/i.test(String(up.defaultModel)) && !plaintextObj.enable_thinking) {
      outPayload.chat_template_kwargs = { enable_thinking: false };
    }
  }
  return outPayload;
}

function buildSyntheticSizingProbePayload(ciphertextBase64, up, maxOutputTokensCap = 512) {
  const ctBytes = Buffer.byteLength(String(ciphertextBase64 || ''), 'base64');
  const estWords = Math.max(8, Math.min(32000, Math.ceil(ctBytes / 5)));
  const syntheticText = 'alpha '.repeat(estWords).trim();
  if (up.isSentimentEndpoint) {
    return { text: syntheticText.slice(0, 4000) };
  }
  const hardCap = Math.min(Math.max(Number(maxOutputTokensCap || 512), 16), 16384);
  const out = {
    messages: [{ role: 'user', content: syntheticText }],
    max_tokens: hardCap,
    temperature: 0,
    stream: false
  };
  if (!up.omitModelField && up.defaultModel) {
    out.model = up.defaultModel;
  }
  return out;
}

function decodeChallengeHeaderOrBody(upRes, upText) {
  const hdr = upRes.headers.get('payment-required') || upRes.headers.get('PAYMENT-REQUIRED');
  if (hdr) {
    try {
      return JSON.parse(Buffer.from(hdr, 'base64').toString('utf8'));
    } catch {}
  }
  try {
    return JSON.parse(upText);
  } catch {
    return null;
  }
}

async function readJsonBody(req, res) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > 2 * 1024 * 1024) {
      res.writeHead(413, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'payload_too_large' }));
      return null;
    }
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

export function loadImmutableBootConfig(configPath = '/dev/shm/enclave-config.json', env = process.env) {
  let fileCfg = null;
  if (configPath && fs.existsSync(configPath)) {
    const raw = fs.readFileSync(configPath, 'utf8');
    try {
      fs.unlinkSync(configPath);
    } catch {}
    fileCfg = JSON.parse(raw);
  }
  const rpcToken = String(fileCfg?.rpcToken || env.PAXIOM_ENCLAVE_RPC_TOKEN || '').trim();
  const registerUrls = Array.isArray(fileCfg?.registerUrls)
    ? fileCfg.registerUrls.map((s) => String(s).trim()).filter(Boolean)
    : String(env.PAXIOM_EDGE_REGISTER_URLS || '').split(',').map((s) => s.trim()).filter(Boolean);

  const rawHashes = Array.isArray(fileCfg?.allowedUpstreamOriginSha256s)
    ? fileCfg.allowedUpstreamOriginSha256s
    : String(env.PAXIOM_ALLOWED_UPSTREAM_ORIGIN_SHA256S || '').split(',').map((s) => s.trim()).filter(Boolean);

  const normalizedHashes = [...new Set(
    rawHashes
      .map((h) => String(h).trim().toLowerCase())
      .filter((h) => /^[0-9a-f]{64}$/.test(h))
  )].sort();

  const allowlistCommitmentSha256 = crypto
    .createHash('sha256')
    .update(normalizedHashes.join(','), 'utf8')
    .digest('hex');

  return Object.freeze({
    rpcToken,
    registerUrls: Object.freeze(registerUrls),
    allowedOriginHashes: Object.freeze(normalizedHashes),
    allowedOriginHashSet: new Set(normalizedHashes),
    allowlistCommitmentSha256
  });
}

export function createEnclaveDaemonServer({
  rpcToken,
  allowedOriginHashes = [],
  certDir = '/dev/shm/snp-certs',
  fallbackCertDir = '/etc/paxiom-snp-certs',
  snpguestBin = '/usr/local/bin/snpguest',
  nitroTpmAttestBin = '/usr/local/bin/nitro-tpm-attest',
  customAttestationGenerator = null,
  dnsLookupFn = (hostname) => dns.lookup(hostname, { all: true }),
  fetchImpl = globalThis.fetch
} = {}) {
  if (!rpcToken || String(rpcToken).trim().length < 32) {
    throw new Error('PAXIOM_ENCLAVE_RPC_TOKEN missing or < 32 chars');
  }
  const cleanRpcToken = String(rpcToken).trim();
  const sortedHashes = [...new Set(
    allowedOriginHashes.map((h) => String(h).trim().toLowerCase()).filter((h) => /^[0-9a-f]{64}$/.test(h))
  )].sort();
  const allowedOriginHashSet = new Set(sortedHashes);
  const allowlistCommitmentSha256 = crypto.createHash('sha256').update(sortedHashes.join(','), 'utf8').digest('hex');

  let currentSession = null;
  const consumedEnvelopes = new Map();

  function pruneConsumedEnvelopes(nowMs = Date.now()) {
    const cutoff = nowMs - (KEY_TTL_MS + 10 * 60 * 1000);
    for (const [k, ts] of consumedEnvelopes.entries()) {
      if (ts < cutoff) consumedEnvelopes.delete(k);
    }
  }

  function requestNitroTpmAttestation(keyId, pubBase64, pubSpkiDerBuf) {
    if (!fs.existsSync(nitroTpmAttestBin)) return null;
    if (!fs.existsSync('/dev/tpmrm0') && !fs.existsSync('/dev/tpm0')) return null;

    const shmPub = `/dev/shm/pxm-tpm-pub-${crypto.randomBytes(8).toString('hex')}.der`;
    const shmUd = `/dev/shm/pxm-tpm-ud-${crypto.randomBytes(8).toString('hex')}.bin`;
    const userDataStr = `${NITRO_TPM_USERDATA_SCHEME}:${keyId}:${pubBase64}:${GUEST_CODE_SHA256}:${allowlistCommitmentSha256}`;
    try {
      fs.writeFileSync(shmPub, pubSpkiDerBuf, { mode: 0o600 });
      fs.writeFileSync(shmUd, Buffer.from(userDataStr, 'utf8'), { mode: 0o600 });
      let docBuf = null;
      for (let attempt = 1; attempt <= 5; attempt += 1) {
        try {
          docBuf = execFileSync(nitroTpmAttestBin, ['--public-key', shmPub, '--user-data', shmUd], {
            stdio: ['ignore', 'pipe', 'pipe'],
            maxBuffer: 1024 * 1024
          });
          break;
        } catch (err) {
          if (err?.status === 75 && attempt < 5) {
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 250 * attempt);
            continue;
          }
          throw err;
        }
      }
      if (!docBuf || docBuf.length < 64) {
        throw new Error('empty_nitro_tpm_attestation_doc');
      }
      const pcrs = extractPcrsFromCoseDoc(docBuf);
      return {
        type: 'aws-nitrotpm-cose-sign1',
        userDataScheme: `${NITRO_TPM_USERDATA_SCHEME}:<enclaveKeyId>:<x25519PublicKeyBase64>:<guestCodeSha256>:<allowlistCommitmentSha256>`,
        userData: userDataStr,
        pcr4Hex: pcrs['4'] || null,
        pcr7Hex: pcrs['7'] || null,
        pcr12Hex: pcrs['12'] || null,
        pcrs,
        documentBase64: docBuf.toString('base64')
      };
    } finally {
      try { fs.unlinkSync(shmPub); } catch {}
      try { fs.unlinkSync(shmUd); } catch {}
    }
  }

  function generateHardwareAttestedSession() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
    const pubBase64 = exportX25519PublicKeyRawBase64(publicKey);
    const pubSpkiDerBuf = publicKey.export({ format: 'der', type: 'spki' });
    const keyId = 'enclave-snp-' + crypto.createHash('sha256').update(pubBase64).digest('hex').slice(0, 16);
    const now = Date.now();

    if (typeof customAttestationGenerator === 'function') {
      const customDesc = customAttestationGenerator({
        keyId,
        pubBase64,
        pubSpkiDerBuf,
        guestCodeSha256: GUEST_CODE_SHA256,
        allowlistCommitmentSha256,
        now
      });
      currentSession = {
        keyId,
        publicKey,
        privateKey,
        pubBase64,
        createdAtMs: now,
        expiresAtMs: now + KEY_TTL_MS,
        descriptor: customDesc
      };
      return currentSession;
    }

    const nitroTpmAttestation = requestNitroTpmAttestation(keyId, pubBase64, pubSpkiDerBuf);
    const measuredPcr4 = nitroTpmAttestation?.pcr4Hex || 'unmeasured';
    const bootModePolicy = nitroTpmAttestation?.pcr4Hex
      ? 'uki-initramfs-nitrotpm-measured-zero-ssh-zero-ssm-zero-disk'
      : 'sev-snp-unmeasured-rootfs';

    const bindingPreimage = `${ENCLAVE_ATTESTATION_SCHEME}:${keyId}:${pubBase64}:${GUEST_CODE_SHA256}:${allowlistCommitmentSha256}:${measuredPcr4}`;
    const reportDataBuf = crypto.createHash('sha512').update(bindingPreimage, 'utf8').digest();

    const shmReq = `/dev/shm/pxm-req-${crypto.randomBytes(8).toString('hex')}.bin`;
    const shmRep = `/dev/shm/pxm-rep-${crypto.randomBytes(8).toString('hex')}.bin`;
    let reportBuf;
    try {
      fs.writeFileSync(shmReq, reportDataBuf, { mode: 0o600 });
      execFileSync(snpguestBin, ['report', shmRep, shmReq, '--vmpl', '0'], { stdio: 'pipe' });
      reportBuf = fs.readFileSync(shmRep);
    } finally {
      try { fs.unlinkSync(shmReq); } catch {}
      try { fs.unlinkSync(shmRep); } catch {}
    }

    if (reportBuf.length !== 1184) {
      throw new Error(`Unexpected SEV-SNP report size: ${reportBuf.length}`);
    }

    const activeCertDir = fs.existsSync(`${certDir}/vlek.pem`) ? certDir : fallbackCertDir;
    const vlekPem = fs.readFileSync(`${activeCertDir}/vlek.pem`, 'utf8').trim();
    const certChainPem = fs.readFileSync(`${activeCertDir}/cert_chain.pem`, 'utf8').trim();
    const chainBlocks = certChainPem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
    const arkCert = new crypto.X509Certificate(chainBlocks[chainBlocks.length - 1]);

    const version = reportBuf.readUInt32LE(0x000);
    const policy = reportBuf.readBigUInt64LE(0x008);
    const vmpl = reportBuf.readUInt32LE(0x030);
    const sigAlgo = reportBuf.readUInt32LE(0x034);
    const flags = reportBuf.readUInt32LE(0x048);
    const signingKeyCode = (flags >> 2) & 0x7;
    const debugBit = Number((policy >> 19n) & 1n);
    const launchMeasurementHex = reportBuf.subarray(0x090, 0x0C0).toString('hex');
    const reportedTcbHex = reportBuf.subarray(0x180, 0x188).toString('hex');
    const memoryPolicy = `amd_sev_snp_hardware_encrypted_ram_vmpl${vmpl}_nitrotpm_uki_zero_disk`;

    currentSession = {
      keyId,
      publicKey,
      privateKey,
      pubBase64,
      createdAtMs: now,
      expiresAtMs: now + KEY_TTL_MS,
      descriptor: {
        enclaveKeyId: keyId,
        sealVersion: ENCLAVE_SEAL_VERSION,
        algorithm: 'X25519-HKDF-SHA256-AES-256-GCM',
        keyStorage: memoryPolicy,
        memoryPolicy,
        x25519PublicKeyBase64: pubBase64,
        x25519PublicKey: pubBase64,
        issuedAt: new Date(now).toISOString(),
        expiresAt: new Date(now + KEY_TTL_MS).toISOString(),
        hardwareAttestation: {
          type: 'amd-sev-snp',
          product: 'Milan',
          reportVersion: version,
          signingKeyType: signingKeyCode === 1 ? 'vlek' : (signingKeyCode === 0 ? 'vcek' : `invalid-${signingKeyCode}`),
          signatureAlgorithm: sigAlgo === 1 ? 'ecdsa-p384-sha384' : `algo-${sigAlgo}`,
          vmpl,
          debugDisabled: debugBit === 0,
          policyHex: '0x' + policy.toString(16),
          launchMeasurementHex,
          reportedTcbHex,
          guestCodeSha256: GUEST_CODE_SHA256,
          allowlistCommitmentSha256,
          measuredPcr4Hex: nitroTpmAttestation?.pcr4Hex || null,
          operatorAccessPolicy: bootModePolicy,
          reportDataBindingScheme: `sha512(${ENCLAVE_ATTESTATION_SCHEME}:<enclaveKeyId>:<x25519PublicKeyBase64>:<guestCodeSha256>:<allowlistCommitmentSha256>:<pcr4Hex>)`,
          reportDataHex: reportDataBuf.toString('hex'),
          reportBase64: reportBuf.toString('base64'),
          vlekPem,
          certChainPem,
          arkFingerprintSha256: arkCert.fingerprint256,
          nitroTpmAttestation
        }
      }
    };
    return currentSession;
  }

  function getSession() {
    const now = Date.now();
    if (!currentSession || now >= currentSession.expiresAtMs - 5 * 60 * 1000) {
      return generateHardwareAttestedSession();
    }
    return currentSession;
  }

  async function assertAllowedHttpsUpstream(rawUrl) {
    let parsed;
    try {
      parsed = new URL(String(rawUrl || ''));
    } catch {
      throw new Error('malformed_upstream_url');
    }
    if (parsed.protocol !== 'https:') {
      throw new Error('upstream_must_use_https');
    }
    if (parsed.username || parsed.password) {
      throw new Error('upstream_credentials_in_url_forbidden');
    }
    if (parsed.port && parsed.port !== '443') {
      throw new Error('upstream_nonstandard_https_port_forbidden');
    }
    if (parsed.search || parsed.hash) {
      throw new Error('upstream_query_or_fragment_forbidden');
    }
    const host = parsed.hostname.toLowerCase();
    if (!host || net.isIP(host) !== 0 || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
      throw new Error('upstream_ip_literal_or_local_host_forbidden');
    }
    const originHash = crypto.createHash('sha256').update(parsed.origin.toLowerCase(), 'utf8').digest('hex');
    if (!allowedOriginHashSet.has(originHash)) {
      throw new Error('upstream_origin_not_in_boot_allowlist');
    }
    const addrs = await dnsLookupFn(host);
    if (!Array.isArray(addrs) || addrs.length === 0) {
      throw new Error('upstream_dns_empty');
    }
    for (const entry of addrs) {
      if (!isGloballyRoutablePublicIp(entry?.address)) {
        throw new Error('upstream_dns_resolved_non_public_ip');
      }
    }
    const pinned = addrs[0];
    return {
      url: parsed.toString(),
      hostname: host,
      pathname: parsed.pathname,
      resolvedAddress: pinned.address,
      resolvedFamily: pinned.family || (net.isIP(pinned.address) === 6 ? 6 : 4)
    };
  }

  function pinnedHttpsPost(target, headers, bodyStr, timeoutMs) {
    return new Promise((resolve, reject) => {
      const parsed = new URL(target.url);
      const req = https.request(
        {
          protocol: 'https:',
          hostname: target.hostname,
          port: 443,
          path: parsed.pathname,
          method: 'POST',
          headers,
          servername: target.hostname,
          lookup: (_h, _opts, cb) => cb(null, target.resolvedAddress, target.resolvedFamily)
        },
        (res) => {
          if (res.statusCode && res.statusCode >= 300 && res.statusCode < 400) {
            res.resume();
            return reject(new Error('upstream_redirect_forbidden'));
          }
          const chunks = [];
          let total = 0;
          res.on('data', (c) => {
            total += c.length;
            if (total > 8 * 1024 * 1024) {
              req.destroy(new Error('upstream_response_too_large'));
              return;
            }
            chunks.push(c);
          });
          res.on('end', () => {
            const hdrMap = new Headers();
            for (const [k, v] of Object.entries(res.headers || {})) {
              if (Array.isArray(v)) hdrMap.set(k, v.join(', '));
              else if (v !== undefined) hdrMap.set(k, String(v));
            }
            resolve({
              status: Number(res.statusCode || 502),
              headers: hdrMap,
              text: async () => Buffer.concat(chunks).toString('utf8')
            });
          });
        }
      );
      req.setTimeout(timeoutMs, () => {
        req.destroy(new Error('upstream_request_timeout'));
      });
      req.on('error', reject);
      req.write(bodyStr);
      req.end();
    });
  }

  function unsealSingleUseEnvelope(envelope) {
    const sess = getSession();
    if (!envelope || typeof envelope !== 'object') {
      throw new Error('missing_confidential_envelope');
    }
    if (envelope.envelopeVersion !== ENCLAVE_SEAL_VERSION) {
      throw new Error('unsupported_or_unbound_envelope_version');
    }
    if (envelope.enclaveKeyId !== sess.keyId) {
      throw new Error('enclave_key_id_mismatch_or_rotated');
    }
    const egressPolicy = String(envelope.egressPolicy || '').trim();
    if (!VALID_EGRESS_POLICY_RE.test(egressPolicy)) {
      throw new Error('invalid_or_missing_envelope_egress_policy');
    }
    const nonce = String(envelope.nonce || '').trim();
    if (!VALID_NONCE_RE.test(nonce)) {
      throw new Error('invalid_or_missing_envelope_nonce');
    }

    // Strict canonical Base64 decoding before replay hashing (closes EC-01 non-canonical whitespace/padding bypass)
    const buyerPubRaw = decodeCanonicalBase64(envelope.buyerEphemeralPublicKey, 32);
    const iv = decodeCanonicalBase64(envelope.ivBase64, 12);
    const tag = decodeCanonicalBase64(envelope.tagBase64, 16);
    const ct = decodeCanonicalBase64(envelope.ciphertextBase64);

    const nowMs = Date.now();
    pruneConsumedEnvelopes(nowMs);
    const ctHashHex = crypto.createHash('sha256').update(ct).digest('hex');
    const envelopeDigest = crypto
      .createHash('sha256')
      .update(
        Buffer.concat([
          Buffer.from(`${sess.keyId}:${egressPolicy}:${nonce}:`, 'utf8'),
          buyerPubRaw,
          iv,
          tag,
          Buffer.from(ctHashHex, 'hex')
        ])
      )
      .digest('hex');

    if (consumedEnvelopes.has(envelopeDigest)) {
      const err = new Error('envelope_replay_rejected');
      err.statusCode = 409;
      throw err;
    }
    if (consumedEnvelopes.size >= MAX_CONSUMED_ENVELOPES) {
      const err = new Error('replay_cache_capacity_reached_rotate_session');
      err.statusCode = 503;
      throw err;
    }

    const buyerPubObj = importX25519PublicKeyRawBase64(envelope.buyerEphemeralPublicKey);
    const sharedSecret = crypto.diffieHellman({ privateKey: sess.privateKey, publicKey: buyerPubObj });
    const reqKey = Buffer.from(crypto.hkdfSync('sha256', sharedSecret, Buffer.from(sess.keyId, 'utf8'), Buffer.from('paxiom.enclave.req.v2', 'utf8'), 32));
    const replyKey = Buffer.from(crypto.hkdfSync('sha256', sharedSecret, Buffer.from(sess.keyId, 'utf8'), Buffer.from('paxiom.enclave.res.v2', 'utf8'), 32));
    const aadStr = `${ENCLAVE_SEAL_VERSION}:${sess.keyId}:${envelope.buyerEphemeralPublicKey}:${egressPolicy}:${nonce}`;

    const decipher = crypto.createDecipheriv('aes-256-gcm', reqKey, iv);
    decipher.setAAD(Buffer.from(aadStr, 'utf8'));
    decipher.setAuthTag(tag);
    const decBuf = Buffer.concat([decipher.update(ct), decipher.final()]);

    // Atomically burn canonical envelope digest immediately upon valid AEAD authentication (strict single-use).
    consumedEnvelopes.set(envelopeDigest, nowMs);

    let plaintextObj;
    try {
      plaintextObj = JSON.parse(decBuf.toString('utf8'));
    } finally {
      decBuf.fill(0);
    }

    function sealReply(replyObj) {
      const rIv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', replyKey, rIv);
      cipher.setAAD(Buffer.from(`${aadStr}:reply`, 'utf8'));
      const ptBuf = Buffer.from(JSON.stringify(replyObj), 'utf8');
      let rCt;
      try {
        rCt = Buffer.concat([cipher.update(ptBuf), cipher.final()]);
      } finally {
        ptBuf.fill(0);
      }
      const rTag = cipher.getAuthTag();
      return {
        envelopeVersion: ENCLAVE_SEAL_VERSION,
        enclaveKeyId: sess.keyId,
        egressPolicy,
        nonce,
        ivBase64: rIv.toString('base64'),
        ciphertextBase64: rCt.toString('base64'),
        tagBase64: rTag.toString('base64')
      };
    }

    return { plaintextObj, egressPolicy, nonce, sealReply };
  }

  getSession();

  const server = http.createServer(async (req, res) => {
    const token = req.headers['x-paxiom-enclave-token'];
    if (!timingSafeMatch(token, cleanRpcToken)) {
      res.writeHead(401, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, error: 'unauthorized_enclave_caller' }));
    }

    if (req.method === 'GET' && req.url === '/health') {
      const s = getSession();
      const hw = s.descriptor.hardwareAttestation;
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({
        ok: true,
        attestationScheme: ENCLAVE_ATTESTATION_SCHEME,
        sealVersion: ENCLAVE_SEAL_VERSION,
        enclaveKeyId: s.keyId,
        vmpl: hw.vmpl,
        debugDisabled: hw.debugDisabled,
        guestCodeSha256: GUEST_CODE_SHA256,
        allowlistCommitmentSha256,
        nitroTpmMeasured: Boolean(hw.nitroTpmAttestation?.pcr4Hex),
        pcr4Hex: hw.nitroTpmAttestation?.pcr4Hex || null,
        operatorAccessPolicy: hw.operatorAccessPolicy
      }));
    }

    if (req.method === 'GET' && req.url === '/enclave/public-key') {
      const s = getSession();
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, ...s.descriptor }));
    }

    // Zero-decryption 402 sizing probe: NEVER unseals confidentialEnvelope, NEVER leaks plaintext or BYOK prompts.
    if (req.method === 'POST' && req.url === '/enclave/probe-402') {
      try {
        const body = await readJsonBody(req, res);
        if (!body) return;
        const env = body.confidentialEnvelope;
        const s = getSession();
        if (!env || env.envelopeVersion !== ENCLAVE_SEAL_VERSION) {
          throw new Error('unsupported_or_unbound_envelope_version');
        }
        if (env.enclaveKeyId !== s.keyId) {
          throw new Error('enclave_key_id_mismatch_or_rotated');
        }
        if (env.egressPolicy !== 'allowlist') {
          throw new Error('probe_402_disallowed_for_egress_policy');
        }
        const up = body.upstream || {};
        const verifiedTarget = await assertAllowedHttpsUpstream(up.url);
        const syntheticPayload = buildSyntheticSizingProbePayload(env.ciphertextBase64, up, body.maxOutputTokens);
        const timeoutMs = Math.min(Math.max(Number(up.timeoutMs || 5000), 500), 15000);
        const probeHeaders = { 'content-type': 'application/json', accept: 'application/json', 'user-agent': 'paxiom-sev-enclave/3.0' };
        const probeBodyStr = JSON.stringify(syntheticPayload);

        let upRes;
        let upText;
        if (fetchImpl === globalThis.fetch) {
          upRes = await pinnedHttpsPost(verifiedTarget, probeHeaders, probeBodyStr, timeoutMs);
          upText = await upRes.text();
        } else {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), timeoutMs);
          try {
            upRes = await fetchImpl(verifiedTarget.url, {
              method: 'POST',
              headers: probeHeaders,
              body: probeBodyStr,
              redirect: 'error',
              signal: controller.signal
            });
            upText = await upRes.text();
          } finally {
            clearTimeout(timer);
          }
        }
        const challengePayload = upRes.status === 402 ? decodeChallengeHeaderOrBody(upRes, upText) : null;
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          ok: upRes.status === 402 && Boolean(challengePayload),
          upstreamStatus: upRes.status,
          challengePayload
        }));
      } catch (err) {
        const code = err?.statusCode || 400;
        res.writeHead(code, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: false, error: String(err?.message || 'enclave_probe_error') }));
      }
    }

    // 100% In-Envelope Zero-Egress Compute (Tool-Call & Prompt-Injection Confinement inside SEV-SNP RAM)
    if (req.method === 'POST' && req.url === '/enclave/inspect-sealed') {
      try {
        const body = await readJsonBody(req, res);
        if (!body) return;
        const { plaintextObj, egressPolicy, sealReply } = unsealSingleUseEnvelope(body.confidentialEnvelope);
        if (egressPolicy !== 'enclave-local') {
          throw new Error('inspect_sealed_requires_enclave_local_egress_policy');
        }
        const verdictObj = inspectToolConfinementInEnclave(plaintextObj);
        const confidentialReply = sealReply(verdictObj);
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          ok: true,
          enclaveKeyId: getSession().keyId,
          zeroEgress: true,
          confidentialReply
        }));
      } catch (err) {
        const code = err?.statusCode || 400;
        res.writeHead(code, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: false, error: String(err?.message || 'enclave_inspect_error') }));
      }
    }

    if (req.method === 'POST' && req.url === '/enclave/execute-sealed') {
      try {
        const body = await readJsonBody(req, res);
        if (!body) return;
        const { plaintextObj, egressPolicy, sealReply } = unsealSingleUseEnvelope(body.confidentialEnvelope);
        if (egressPolicy === 'enclave-local') {
          throw new Error('enclave_local_envelope_forbids_network_egress');
        }

        const byok = plaintextObj?.byok && typeof plaintextObj.byok === 'object' ? plaintextObj.byok : null;
        let candidates = [];

        if (egressPolicy.startsWith('byok:')) {
          const boundProvider = egressPolicy.slice(5);
          const prov = ENCLAVE_BYOK_ENDPOINTS[boundProvider];
          if (!prov) throw new Error('unsupported_enclave_byok_provider');
          if (!byok || typeof byok.apiKey !== 'string' || byok.apiKey.trim().length < 12) {
            throw new Error('missing_byok_api_key_for_byok_egress_policy');
          }
          if (byok.provider && String(byok.provider).toLowerCase() !== boundProvider) {
            throw new Error('byok_provider_mismatch_with_aad_egress_policy');
          }
          const byokKey = byok.apiKey.trim();
          delete plaintextObj.byok;
          const baseOut = buildUpstreamPayloadFromPlaintext(
            plaintextObj,
            { defaultModel: byok.model || prov.defaultModel },
            body.maxOutputTokens
          );
          let outPayload;
          let targetHeaders;
          const isAnthropicByok = prov.wire === 'anthropic';
          if (isAnthropicByok) {
            targetHeaders = { 'content-type': 'application/json', 'x-api-key': byokKey, 'anthropic-version': '2023-06-01' };
            const sys = baseOut.messages.filter((m) => m.role === 'system').map((m) => m.content).join('\n\n');
            const nonSys = baseOut.messages.filter((m) => m.role !== 'system');
            outPayload = {
              model: byok.model || prov.defaultModel,
              max_tokens: baseOut.max_tokens,
              ...(sys ? { system: sys } : {}),
              messages: nonSys
            };
          } else {
            targetHeaders = { 'content-type': 'application/json', authorization: `Bearer ${byokKey}` };
            outPayload = { ...baseOut, model: byok.model || prov.defaultModel };
          }
          candidates = [{
            verifiedUrl: prov.url,
            isAnthropicByok,
            headers: targetHeaders,
            payload: outPayload,
            timeoutMs: 115000
          }];
        } else {
          // egressPolicy === 'allowlist'
          if (byok) {
            delete plaintextObj.byok;
            throw new Error('byok_payload_requires_byok_aad_egress_policy');
          }
          const rawList = Array.isArray(body.upstreams) && body.upstreams.length > 0
            ? body.upstreams.slice(0, 4)
            : (body.upstream ? [body.upstream] : []);
          if (rawList.length === 0) {
            throw new Error('missing_allowlisted_upstream');
          }
          for (const up of rawList) {
            const verifiedTarget = await assertAllowedHttpsUpstream(up?.url);
            const hdrs = {
              'content-type': 'application/json',
              accept: 'application/json',
              'user-agent': 'paxiom-sev-enclave/3.0',
              ...filterRelayUpstreamHeaders(up?.headers)
            };
            candidates.push({
              verifiedUrl: verifiedTarget.url,
              verifiedTarget,
              isAnthropicByok: false,
              headers: hdrs,
              payload: buildUpstreamPayloadFromPlaintext(plaintextObj, up || {}, body.maxOutputTokens),
              timeoutMs: Math.min(Math.max(Number(up?.timeoutMs || 45000), 1000), 115000)
            });
          }
        }

        let lastStatus = 502;
        let lastErr = 'all_allowlisted_upstreams_failed';
        for (let idx = 0; idx < candidates.length; idx += 1) {
          const cand = candidates[idx];
          const bodyStr = JSON.stringify(cand.payload);
          let upRes;
          let upText;
          if (fetchImpl === globalThis.fetch && cand.verifiedTarget) {
            try {
              upRes = await pinnedHttpsPost(cand.verifiedTarget, cand.headers, bodyStr, cand.timeoutMs);
              upText = await upRes.text();
            } catch (netErr) {
              lastErr = String(netErr?.message || 'upstream_network_error');
              continue;
            } finally {
              cand.headers = null;
            }
          } else {
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), cand.timeoutMs);
            try {
              upRes = await fetchImpl(cand.verifiedUrl, {
                method: 'POST',
                headers: cand.headers,
                body: bodyStr,
                redirect: 'error',
                signal: controller.signal
              });
              upText = await upRes.text();
            } catch (netErr) {
              lastErr = String(netErr?.message || 'upstream_network_error');
              continue;
            } finally {
              clearTimeout(timer);
              cand.headers = null;
            }
          }

          if (upRes.status !== 200) {
            lastStatus = upRes.status;
            lastErr = `upstream_http_${upRes.status}`;
            continue;
          }

          const upJson = JSON.parse(upText);
          const completionText =
            (cand.isAnthropicByok && Array.isArray(upJson?.content)
              ? upJson.content.filter((b) => b?.type === 'text').map((b) => b.text).join('')
              : null) ??
            upJson?.choices?.[0]?.message?.content ??
            upJson?.completion ??
            upJson?.result ??
            upJson?.sentiment ??
            (typeof upJson?.output === 'string' ? upJson.output : null);

          if (!completionText && !Array.isArray(upJson?.choices)) {
            lastErr = 'empty_upstream_completion';
            continue;
          }

          const normalizedCompletion = {
            id: `chatcmpl_${crypto.randomBytes(10).toString('hex')}`,
            object: 'chat.completion',
            created: Math.floor(Date.now() / 1000),
            model: 'paxiom-cleared-model',
            choices: Array.isArray(upJson?.choices)
              ? upJson.choices.map((c, cIdx) => ({
                  index: typeof c.index === 'number' ? c.index : cIdx,
                  message: c.message || { role: 'assistant', content: String(completionText || '') },
                  finish_reason: c.finish_reason || 'stop'
                }))
              : [{
                  index: 0,
                  message: { role: 'assistant', content: String(completionText || '') },
                  finish_reason: 'stop'
                }],
            usage: upJson?.usage || null
          };

          const confidentialReply = sealReply(normalizedCompletion);
          res.writeHead(200, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({
            ok: true,
            enclaveKeyId: getSession().keyId,
            selectedCandidateIndex: idx,
            confidentialReply,
            usage: upJson?.usage || null,
            upstreamCostUsd: typeof upJson?.cost === 'number' ? upJson.cost : null
          }));
        }

        res.writeHead(502, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: false, upstreamStatus: lastStatus, error: lastErr }));
      } catch (err) {
        const code = err?.statusCode || 400;
        res.writeHead(code, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: false, error: String(err?.message || 'enclave_exec_error') }));
      }
    }

    res.writeHead(404, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ ok: false, error: 'not_found' }));
  });

  return { server, getSession, allowlistCommitmentSha256 };
}

async function registerVpcOriginOnce(registerUrls, rpcToken, port) {
  if (!Array.isArray(registerUrls) || registerUrls.length === 0) return;
  try {
    const tokRes = await fetch('http://169.254.169.254/latest/api/token', {
      method: 'PUT',
      headers: { 'X-aws-ec2-metadata-token-ttl-seconds': '60' }
    });
    if (!tokRes.ok) return;
    const imdsTok = (await tokRes.text()).trim();
    const ipRes = await fetch('http://169.254.169.254/latest/meta-data/local-ipv4', {
      headers: { 'X-aws-ec2-metadata-token': imdsTok }
    });
    if (!ipRes.ok) return;
    const localIp = (await ipRes.text()).trim();
    if (!localIp) return;
    const payloadStr = JSON.stringify({ vpcUrl: `http://${localIp}:${port}` });
    for (const url of registerUrls) {
      try {
        const r = await fetch(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-paxiom-enclave-token': rpcToken },
          body: payloadStr
        });
        if (r.ok) break;
      } catch {}
    }
  } catch {}
}

const isDirectMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isDirectMain) {
  const port = Number(process.env.ENCLAVE_PORT || 8791);
  const bootCfg = loadImmutableBootConfig();
  if (!bootCfg.rpcToken || bootCfg.rpcToken.length < 32) {
    console.error('FATAL: PAXIOM_ENCLAVE_RPC_TOKEN missing or < 32 chars');
    process.exit(1);
  }
  const { server } = createEnclaveDaemonServer({
    rpcToken: bootCfg.rpcToken,
    allowedOriginHashes: bootCfg.allowedOriginHashes
  });
  server.listen(port, '0.0.0.0', () => {
    console.log(`paxiom-sev-enclave v3 (${GUEST_CODE_SHA256.slice(0, 12)}) listening on 0.0.0.0:${port}`);
    registerVpcOriginOnce(bootCfg.registerUrls, bootCfg.rpcToken, port).catch(() => {});
    const hb = setInterval(() => {
      registerVpcOriginOnce(bootCfg.registerUrls, bootCfg.rpcToken, port).catch(() => {});
    }, 60_000);
    if (hb && typeof hb.unref === 'function') hb.unref();
  });
}

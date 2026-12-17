// Copyright 2026 Driftbound Labs LLC (https://paxiom.org) - Apache-2.0
// Stateless AMD SEV-SNP Enclave Guest Daemon (paxiom.sev-snp.v2).
// Contains ZERO proprietary routing weights, ZERO supplier catalogs, and ZERO wallet keys.
// Holds only an ephemeral RAM-only X25519 session keypair bound alongside this exact source file's
// SHA-256 digest and operator-lockout policy inside AMD SEV-SNP silicon REPORT_DATA.

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ENCLAVE_BYOK_ENDPOINTS = Object.freeze({
  openai: { url: 'https://api.openai.com/v1/chat/completions', wire: 'openai', defaultModel: 'gpt-4o-mini' },
  anthropic: { url: 'https://api.anthropic.com/v1/messages', wire: 'anthropic', defaultModel: 'claude-sonnet-4-20250514' },
  openrouter: { url: 'https://openrouter.ai/api/v1/chat/completions', wire: 'openai', defaultModel: 'anthropic/claude-3.5-sonnet' },
  groq: { url: 'https://api.groq.com/openai/v1/chat/completions', wire: 'openai', defaultModel: 'llama-3.3-70b-versatile' },
  together: { url: 'https://api.together.xyz/v1/chat/completions', wire: 'openai', defaultModel: 'Qwen/Qwen2.5-72B-Instruct-Turbo' },
  fireworks: { url: 'https://api.fireworks.ai/inference/v1/chat/completions', wire: 'openai', defaultModel: 'accounts/fireworks/models/deepseek-v3' },
  deepseek: { url: 'https://api.deepseek.com/v1/chat/completions', wire: 'openai', defaultModel: 'deepseek-chat' }
});

const PORT = Number(process.env.ENCLAVE_PORT || 8791);
const RPC_TOKEN = String(process.env.PAXIOM_ENCLAVE_RPC_TOKEN || '').trim();
const ENCLAVE_SEAL_VERSION = 'paxiom.enclave-seal.v1';
const KEY_TTL_MS = 4 * 60 * 60 * 1000;
const CERT_DIR = '/etc/paxiom-snp-certs';
const SELF_PATH = fileURLToPath(import.meta.url);
const GUEST_CODE_SHA256 = crypto.createHash('sha256').update(fs.readFileSync(SELF_PATH)).digest('hex');

if (!RPC_TOKEN || RPC_TOKEN.length < 32) {
  console.error('FATAL: PAXIOM_ENCLAVE_RPC_TOKEN missing or < 32 chars');
  process.exit(1);
}

function detectOperatorAccessPolicy() {
  const isUnitActive = (unit) => {
    try {
      const out = execFileSync('systemctl', ['is-active', unit], { stdio: 'pipe' }).toString('utf8').trim();
      return out === 'active' || out === 'activating';
    } catch {
      return false;
    }
  };
  const ssmActive = isUnitActive('amazon-ssm-agent.service');
  const sshActive = isUnitActive('sshd.service') || isUnitActive('ssh.service');
  return !ssmActive && !sshActive ? 'zero-ssh-zero-ssm-imds-v2' : 'operator-managed-vpc';
}

function timingSafeMatch(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ba.length !== bb.length) return false;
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

let currentSession = null;

function requestSiliconReport(shmRep, shmReq) {
  try {
    execFileSync('/usr/local/bin/snpguest', ['report', shmRep, shmReq, '--vmpl', '0'], { stdio: 'pipe' });
    return;
  } catch {
    execFileSync('/usr/local/bin/snpguest', ['report', shmRep, shmReq, '--vmpl', '1'], { stdio: 'pipe' });
  }
}

function generateHardwareAttestedSession() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const pubBase64 = exportX25519PublicKeyRawBase64(publicKey);
  const keyId = 'enclave-snp-' + crypto.createHash('sha256').update(pubBase64).digest('hex').slice(0, 16);
  const operatorAccessPolicy = detectOperatorAccessPolicy();
  const now = Date.now();

  const bindingPreimage = `paxiom.sev-snp.v2:${keyId}:${pubBase64}:${GUEST_CODE_SHA256}:${operatorAccessPolicy}`;
  const reportDataBuf = crypto.createHash('sha512').update(bindingPreimage, 'utf8').digest();

  const shmReq = `/dev/shm/pxm-req-${crypto.randomBytes(8).toString('hex')}.bin`;
  const shmRep = `/dev/shm/pxm-rep-${crypto.randomBytes(8).toString('hex')}.bin`;
  let reportBuf;
  try {
    fs.writeFileSync(shmReq, reportDataBuf, { mode: 0o600 });
    requestSiliconReport(shmRep, shmReq);
    reportBuf = fs.readFileSync(shmRep);
  } finally {
    try { fs.unlinkSync(shmReq); } catch {}
    try { fs.unlinkSync(shmRep); } catch {}
  }

  if (reportBuf.length !== 1184) {
    throw new Error(`Unexpected SEV-SNP report size: ${reportBuf.length}`);
  }

  const vlekPem = fs.readFileSync(`${CERT_DIR}/vlek.pem`, 'utf8').trim();
  const certChainPem = fs.readFileSync(`${CERT_DIR}/cert_chain.pem`, 'utf8').trim();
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
  const memoryPolicy = `amd_sev_snp_hardware_encrypted_ram_vmpl${vmpl}_zero_disk`;

  currentSession = {
    keyId,
    publicKey,
    privateKey,
    pubBase64,
    createdAtMs: now,
    expiresAtMs: now + KEY_TTL_MS,
    descriptor: {
      enclaveKeyId: keyId,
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
        signingKeyType: signingKeyCode === 1 ? 'vlek' : 'vcek',
        signatureAlgorithm: sigAlgo === 1 ? 'ecdsa-p384-sha384' : `algo-${sigAlgo}`,
        vmpl,
        debugDisabled: debugBit === 0,
        policyHex: '0x' + policy.toString(16),
        launchMeasurementHex,
        reportedTcbHex,
        guestCodeSha256: GUEST_CODE_SHA256,
        operatorAccessPolicy,
        reportDataBindingScheme: 'sha512(paxiom.sev-snp.v2:<enclaveKeyId>:<x25519PublicKeyBase64>:<guestCodeSha256>:<operatorAccessPolicy>)',
        reportDataHex: reportDataBuf.toString('hex'),
        reportBase64: reportBuf.toString('base64'),
        vlekPem,
        certChainPem,
        arkFingerprintSha256: arkCert.fingerprint256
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

function unsealAndPrepareReply(envelope) {
  const sess = getSession();
  if (!envelope || envelope.enclaveKeyId !== sess.keyId) {
    throw new Error('enclave_key_id_mismatch_or_rotated');
  }
  const buyerPubObj = importX25519PublicKeyRawBase64(envelope.buyerEphemeralPublicKey);
  const sharedSecret = crypto.diffieHellman({ privateKey: sess.privateKey, publicKey: buyerPubObj });
  const reqKey = Buffer.from(crypto.hkdfSync('sha256', sharedSecret, Buffer.from(sess.keyId, 'utf8'), Buffer.from('paxiom.enclave.req.v1', 'utf8'), 32));
  const replyKey = Buffer.from(crypto.hkdfSync('sha256', sharedSecret, Buffer.from(sess.keyId, 'utf8'), Buffer.from('paxiom.enclave.res.v1', 'utf8'), 32));
  const aadStr = `${ENCLAVE_SEAL_VERSION}:${sess.keyId}:${envelope.buyerEphemeralPublicKey}`;

  const iv = Buffer.from(envelope.ivBase64, 'base64');
  const ct = Buffer.from(envelope.ciphertextBase64, 'base64');
  const tag = Buffer.from(envelope.tagBase64, 'base64');

  const decipher = crypto.createDecipheriv('aes-256-gcm', reqKey, iv);
  decipher.setAAD(Buffer.from(aadStr, 'utf8'));
  decipher.setAuthTag(tag);
  const decBuf = Buffer.concat([decipher.update(ct), decipher.final()]);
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
      ivBase64: rIv.toString('base64'),
      ciphertextBase64: rCt.toString('base64'),
      tagBase64: rTag.toString('base64')
    };
  }

  return { plaintextObj, sealReply };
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

getSession();

const server = http.createServer(async (req, res) => {
  const token = req.headers['x-paxiom-enclave-token'];
  if (!timingSafeMatch(token, RPC_TOKEN)) {
    res.writeHead(401, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ ok: false, error: 'unauthorized_enclave_caller' }));
  }

  if (req.method === 'GET' && req.url === '/health') {
    const s = getSession();
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({
      ok: true,
      enclaveKeyId: s.keyId,
      vmpl: s.descriptor.hardwareAttestation.vmpl,
      debugDisabled: s.descriptor.hardwareAttestation.debugDisabled,
      guestCodeSha256: GUEST_CODE_SHA256,
      operatorAccessPolicy: s.descriptor.hardwareAttestation.operatorAccessPolicy
    }));
  }

  if (req.method === 'GET' && req.url === '/enclave/public-key') {
    const s = getSession();
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, ...s.descriptor }));
  }

  if (req.method === 'POST' && req.url === '/enclave/probe-402') {
    try {
      const body = await readJsonBody(req, res);
      if (!body) return;
      const { plaintextObj } = unsealAndPrepareReply(body.confidentialEnvelope);
      const up = body.upstream || {};
      const outPayload = buildUpstreamPayloadFromPlaintext(plaintextObj, up, body.maxOutputTokens);

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), Number(up.timeoutMs || 5000));
      let upRes, upText;
      try {
        upRes = await fetch(up.url, {
          method: 'POST',
          headers: { 'content-type': 'application/json', accept: 'application/json', 'user-agent': 'paxiom-sev-enclave/2.0' },
          body: JSON.stringify(outPayload),
          signal: controller.signal
        });
        upText = await upRes.text();
      } finally {
        clearTimeout(timer);
      }
      const challengePayload = upRes.status === 402 ? decodeChallengeHeaderOrBody(upRes, upText) : null;
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({
        ok: upRes.status === 402 && Boolean(challengePayload),
        upstreamStatus: upRes.status,
        challengePayload
      }));
    } catch (err) {
      res.writeHead(400, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, error: String(err?.message || 'enclave_probe_error') }));
    }
  }

  if (req.method === 'POST' && req.url === '/enclave/execute-sealed') {
    try {
      const body = await readJsonBody(req, res);
      if (!body) return;
      const { plaintextObj, sealReply } = unsealAndPrepareReply(body.confidentialEnvelope);
      const byok = plaintextObj?.byok && typeof plaintextObj.byok === 'object' ? plaintextObj.byok : null;
      const up = body.upstream || {};
      let targetUrl = up.url;
      let targetHeaders = {
        'content-type': 'application/json',
        accept: 'application/json',
        'user-agent': 'paxiom-sev-enclave/2.0',
        ...(up.headers || {})
      };
      let outPayload;
      let isAnthropicByok = false;

      if (byok && typeof byok.apiKey === 'string' && byok.apiKey.trim().length >= 12) {
        const prov = ENCLAVE_BYOK_ENDPOINTS[String(byok.provider || 'openai').toLowerCase()];
        if (!prov) throw new Error('unsupported_enclave_byok_provider');
        const byokKey = byok.apiKey.trim();
        delete plaintextObj.byok;
        targetUrl = prov.url;
        const baseOut = buildUpstreamPayloadFromPlaintext(plaintextObj, { defaultModel: byok.model || prov.defaultModel }, body.maxOutputTokens);
        if (prov.wire === 'anthropic') {
          isAnthropicByok = true;
          targetHeaders = { 'content-type': 'application/json', 'x-api-key': byokKey, 'anthropic-version': '2023-06-01' };
          const sys = baseOut.messages.filter((m) => m.role === 'system').map((m) => m.content).join('\n\n');
          const nonSys = baseOut.messages.filter((m) => m.role !== 'system');
          outPayload = { model: byok.model || prov.defaultModel, max_tokens: baseOut.max_tokens, ...(sys ? { system: sys } : {}), messages: nonSys };
        } else {
          targetHeaders = { 'content-type': 'application/json', authorization: `Bearer ${byokKey}` };
          outPayload = { ...baseOut, model: byok.model || prov.defaultModel };
        }
      } else {
        outPayload = buildUpstreamPayloadFromPlaintext(plaintextObj, up, body.maxOutputTokens);
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), Number(up.timeoutMs || 115000));
      let upRes, upText;
      try {
        upRes = await fetch(targetUrl, {
          method: up.method || 'POST',
          headers: targetHeaders,
          body: JSON.stringify(outPayload),
          redirect: 'error',
          signal: controller.signal
        });
        upText = await upRes.text();
      } finally {
        clearTimeout(timer);
        targetHeaders = null;
      }

      if (upRes.status !== 200) {
        res.writeHead(502, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: false, upstreamStatus: upRes.status, error: `upstream_http_${upRes.status}` }));
      }
      const upJson = JSON.parse(upText);
      const completionText =
        (isAnthropicByok && Array.isArray(upJson?.content) ? upJson.content.filter((b) => b?.type === 'text').map((b) => b.text).join('') : null) ??
        upJson?.choices?.[0]?.message?.content ??
        upJson?.completion ??
        upJson?.result ??
        upJson?.sentiment ??
        (typeof upJson?.output === 'string' ? upJson.output : null);

      if (!completionText && !Array.isArray(upJson?.choices)) {
        res.writeHead(502, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: false, upstreamStatus: 502, error: 'empty_upstream_completion' }));
      }

      const normalizedCompletion = {
        id: `chatcmpl_${crypto.randomBytes(10).toString('hex')}`,
        object: 'chat.completion',
        created: Math.floor(Date.now() / 1000),
        model: 'paxiom-cleared-model',
        choices: Array.isArray(upJson?.choices)
          ? upJson.choices.map((c, idx) => ({
              index: typeof c.index === 'number' ? c.index : idx,
              message: c.message || { role: 'assistant', content: String(completionText || '') },
              finish_reason: c.finish_reason || 'stop'
            }))
          : [
              {
                index: 0,
                message: { role: 'assistant', content: String(completionText || '') },
                finish_reason: 'stop'
              }
            ],
        usage: upJson?.usage || null
      };

      const confidentialReply = sealReply(normalizedCompletion);
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({
        ok: true,
        enclaveKeyId: currentSession.keyId,
        confidentialReply,
        usage: upJson?.usage || null,
        upstreamCostUsd: typeof upJson?.cost === 'number' ? upJson.cost : null
      }));
    } catch (err) {
      res.writeHead(400, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, error: String(err?.message || 'enclave_exec_error') }));
    }
  }

  res.writeHead(404, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ ok: false, error: 'not_found' }));
});

async function registerVpcOriginOnce() {
  const rawTargets = String(process.env.PAXIOM_EDGE_REGISTER_URLS || '').trim();
  if (!rawTargets) return;
  const targets = rawTargets.split(',').map((s) => s.trim()).filter(Boolean);
  if (targets.length === 0) return;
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
    const payloadStr = JSON.stringify({ vpcUrl: `http://${localIp}:${PORT}` });
    for (const url of targets) {
      try {
        const r = await fetch(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-paxiom-enclave-token': RPC_TOKEN },
          body: payloadStr
        });
        if (r.ok) break;
      } catch {
        // try next configured relay endpoint
      }
    }
  } catch {
    // non-AWS or IMDS unavailable
  }
}

server.listen(PORT, '0.0.0.0', () => {
  console.log(`paxiom-sev-enclave v2 (${GUEST_CODE_SHA256.slice(0, 12)}) listening on 0.0.0.0:${PORT}`);
  registerVpcOriginOnce().catch(() => {});
  const hb = setInterval(() => {
    registerVpcOriginOnce().catch(() => {});
  }, 60_000);
  if (hb && typeof hb.unref === 'function') hb.unref();
});

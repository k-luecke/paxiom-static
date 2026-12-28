// Copyright 2026 Driftbound Labs LLC (https://paxiom.org) - Apache-2.0
//
// Zero-dependency Local OpenAI-to-x402 Verified Proxy for OpenClaw, Cline, Roo Code,
// Cursor, Continue, Aider, Claude Code, LangChain, CrewAI, and ElizaOS.
//
// Listens on http://127.0.0.1:4020/v1 (loopback-only by default), automatically negotiates
// HTTP 402 EIP-3009 Base USDC payments against https://api.paxiom.org/v1/chat/completions
// (with pre-sign quote-bomb firewall), optionally seals prompts to Paxiom's hardware-attested
// AMD SEV-SNP enclave, and verifies Ed25519 paxiom.receipt.v0 delivery receipts offline.

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { buildConsumerPrivacyPostureHeaders } from './neocloud-sidecar.mjs';
import { Readable } from 'node:stream';

import {
  privateKeyToAddress,
  signX402Eip3009PaymentHeader
} from './eip3009-signer.mjs';
import {
  DEFAULT_PAXIOM_API_URL,
  GUARD_VERSION,
  decodeBase64FlexibleJson,
  evaluatePreSignChallenge,
  executeConfidentialChatCompletion,
  verifyPaxiomReceiptOffline
} from './index.mjs';

const PLACEHOLDER_LOCAL_KEYS = new Set([
  '',
  'x402',
  'x402-local',
  'paxiom',
  'paxiom-local',
  'local',
  'none',
  'null',
  'ollama',
  'lm-studio',
  'sk-local',
  'sk-no-key-required'
]);

function isLoopbackHost(host) {
  const h = String(host || '').trim().toLowerCase();
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

function isRealPaxiomBearerToken(token) {
  const t = String(token || '').trim();
  if (!t || PLACEHOLDER_LOCAL_KEYS.has(t.toLowerCase())) return false;
  return t.startsWith('pxk_') || t.startsWith('pxm_live_') || t.startsWith('eyJ');
}

export function ensureOrLoadLocalAgentWallet({
  privateKeyHex = '',
  walletPath = path.join(os.homedir(), '.paxiom', 'agent-wallet.json'),
  createIfMissing = true
} = {}) {
  const explicitKey = String(privateKeyHex || process.env.X402_PRIVATE_KEY || '').trim();
  if (explicitKey) {
    const normalized = explicitKey.startsWith('0x') ? explicitKey : `0x${explicitKey}`;
    return {
      address: privateKeyToAddress(normalized),
      privateKeyHex: normalized,
      walletPath: null,
      createdNew: false,
      source: 'env_or_explicit'
    };
  }

  if (walletPath && fs.existsSync(walletPath)) {
    const parsed = JSON.parse(fs.readFileSync(walletPath, 'utf8'));
    const src = parsed.primary && typeof parsed.primary === 'object' ? parsed.primary : parsed;
    const rawPk = String(src.privateKey || src.privateKeyHex || src.private_key || '').trim();
    if (!rawPk) {
      throw new Error(`Wallet file at ${walletPath} does not contain a privateKey field.`);
    }
    const normalized = rawPk.startsWith('0x') ? rawPk : `0x${rawPk}`;
    return {
      address: privateKeyToAddress(normalized),
      privateKeyHex: normalized,
      walletPath,
      createdNew: false,
      source: 'wallet_file'
    };
  }

  if (!createIfMissing) {
    throw new Error(`No X402_PRIVATE_KEY configured and wallet file not found at ${walletPath}.`);
  }

  let seedHex = '';
  let addr = '';
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const candidate = '0x' + crypto.randomBytes(32).toString('hex');
    try {
      addr = privateKeyToAddress(candidate);
      seedHex = candidate;
      break;
    } catch {
      // retry if random 32-byte value falls outside curve order
    }
  }
  if (!seedHex || !addr) {
    throw new Error('Failed to generate secp256k1 agent wallet key.');
  }

  const dir = path.dirname(walletPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const payload = {
    version: 'paxiom.agent-wallet.v1',
    createdAt: new Date().toISOString(),
    network: 'eip155:8453',
    asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    address: addr,
    privateKey: seedHex,
    note: 'Self-custodial Base Mainnet x402 agent wallet. Keep this file private (0600).'
  };
  const tmpPath = `${walletPath}.tmp.${process.pid}`;
  fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmpPath, walletPath);
  try {
    fs.chmodSync(walletPath, 0o600);
  } catch {
    // Windows filesystems may ignore POSIX chmod
  }

  return {
    address: addr,
    privateKeyHex: seedHex,
    walletPath,
    createdNew: true,
    source: 'generated_wallet_file'
  };
}

export function generateClientConfigSnippet({
  target = 'openclaw',
  host = '127.0.0.1',
  port = 4020,
  defaultModel = 'paxiom/monad-1',
  proxyToken = 'x402-local'
} = {}) {
  const baseV1 = `http://${host}:${port}/v1`;
  const cleanTarget = String(target || 'openclaw').trim().toLowerCase();

  if (cleanTarget === 'openclaw') {
    return JSON.stringify({
      models: {
        providers: {
          paxiom: {
            baseUrl: baseV1,
            apiKey: proxyToken,
            api: 'openai-completions',
            models: [
              {
                id: defaultModel,
                name: 'Paxiom Monad-1 (0.0% AgentDojo Breach, AMD SEV-SNP Verified)',
                reasoning: true,
                input: ['text'],
                contextWindow: 32768,
                maxTokens: 16384
              }
            ]
          }
        }
      }
    }, null, 2);
  }

  if (cleanTarget === 'continue') {
    return [
      'models:',
      '  - name: Paxiom Monad-1 (x402 Verified)',
      '    provider: openai',
      `    model: ${defaultModel}`,
      `    apiBase: ${baseV1}/`,
      `    apiKey: ${proxyToken}`,
      '    roles:',
      '      - chat',
      '      - edit',
      '      - apply'
    ].join('\n');
  }

  if (cleanTarget === 'cline' || cleanTarget === 'roo') {
    return JSON.stringify({
      apiProvider: 'openai-compatible',
      openAiBaseUrl: baseV1,
      openAiApiKey: proxyToken,
      openAiModelId: defaultModel
    }, null, 2);
  }

  return [
    `export OPENAI_BASE_URL="${baseV1}"`,
    `export OPENAI_API_KEY="${proxyToken}"`,
    `export OPENAI_MODEL="${defaultModel}"`
  ].join('\n');
}

function readBoundedHttpBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Request body exceeds 2 MiB proxy limit.'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

export async function startLocalOpenAiX402Proxy({
  host = '127.0.0.1',
  port = 4020,
  paxiomApiUrl = process.env.PAXIOM_API_URL || DEFAULT_PAXIOM_API_URL,
  defaultModel = 'paxiom/monad-1',
  privateKeyHex = '',
  apiKey = process.env.PAXIOM_API_KEY || '',
  walletPath = path.join(os.homedir(), '.paxiom', 'agent-wallet.json'),
  createWalletIfMissing = true,
  maxPerCallUsd = 0.05,
  confidential = false,
  expectedLaunchMeasurementHex = null,
  expectedGuestCodeSha256 = null,
  expectedAllowlistCommitmentSha256 = null,
  expectedPcr0Hex = null,
  expectedPcr4Hex = null,
  expectedPcr7Hex = null,
  expectedPcr12Hex = null,
  requireMeasuredBoot = false,
  requireZeroOperatorAccess = false,
  verifyReceipts = true,
  proxyToken = '',
  allowLan = false,
  privacyProfile = '',
  executionPosture = '',
  persistenceMode = '',
  disclosureMode = '',
  fetchImpl = globalThis.fetch
} = {}) {
  if (!allowLan && !isLoopbackHost(host)) {
    throw new Error(`Refusing to bind local x402 signing proxy to non-loopback host "${host}" without --allow-lan and --proxy-token.`);
  }
  if (allowLan && !isLoopbackHost(host) && !String(proxyToken || '').trim()) {
    throw new Error('Binding to a non-loopback interface with --allow-lan requires --proxy-token.');
  }

  const upstreamBase = String(paxiomApiUrl || DEFAULT_PAXIOM_API_URL).trim().replace(/\/+$/, '');
  const maxSpendAtomic = BigInt(Math.max(1000, Math.round(Number(maxPerCallUsd || 0.05) * 1_000_000)));
  const configuredApiKey = String(apiKey || '').trim();
  const walletInfo = configuredApiKey && !privateKeyHex && !process.env.X402_PRIVATE_KEY
    ? null
    : ensureOrLoadLocalAgentWallet({
        privateKeyHex,
        walletPath,
        createIfMissing: createWalletIfMissing
      });

  const stats = {
    startedAt: new Date().toISOString(),
    upstreamBase,
    defaultModel,
    confidentialMode: Boolean(confidential),
    paymentMode: configuredApiKey ? 'bearer_credit_pack' : 'x402_eip3009_base_usdc',
    walletAddress: walletInfo ? walletInfo.address : null,
    walletCreatedNew: walletInfo ? walletInfo.createdNew : false,
    walletPath: walletInfo ? walletInfo.walletPath : null,
    maxPerCallAtomic: maxSpendAtomic.toString(),
    requestsTotal: 0,
    x402SettledCalls: 0,
    bearerCalls: 0,
    receiptsVerified: 0,
    receiptFailures: 0,
    totalQuotedAtomic: 0n,
    lastSettlementTxHash: null,
    lastReceiptId: null
  };

  let cachedTrustedKeys = { keys: [], fetchedAtMs: 0 };
  async function getTrustedIssuerKeys(nowMs = Date.now()) {
    if (cachedTrustedKeys.keys.length > 0 && nowMs - cachedTrustedKeys.fetchedAtMs < 15 * 60 * 1000) {
      return cachedTrustedKeys.keys;
    }
    try {
      const r = await fetchImpl(`${upstreamBase}/.well-known/x402-keys.json`, {
        headers: { accept: 'application/json', 'user-agent': `paxiom-x402-guard-proxy/${GUARD_VERSION}` }
      });
      if (r.ok) {
        const j = await r.json();
        const keys = Array.isArray(j?.keys)
          ? j.keys.map((k) => k.publicKeyBase64 || k.publicKey).filter(Boolean)
          : [];
        if (keys.length > 0) {
          cachedTrustedKeys = { keys, fetchedAtMs: nowMs };
          return keys;
        }
      }
    } catch {
      // fall back to cryptographic self-consistency verification if key directory is temporarily offline
    }
    return cachedTrustedKeys.keys;
  }

  function sendJson(res, status, obj, extraHeaders = {}) {
    const body = JSON.stringify(obj);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...extraHeaders
    });
    res.end(body);
  }

  function isAllowedLoopbackOrigin(originHeader) {
    const raw = String(originHeader || '').trim();
    if (!raw) return true; // Non-browser local CLI/SDK callers omit Origin
    try {
      const parsed = new URL(raw);
      return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && isLoopbackHost(parsed.hostname);
    } catch {
      return false;
    }
  }

  function loopbackCorsHeaders(req) {
    const rawOrigin = String(req.headers.origin || '').trim();
    if (rawOrigin && isAllowedLoopbackOrigin(rawOrigin)) {
      return { 'access-control-allow-origin': rawOrigin, vary: 'Origin' };
    }
    return {};
  }

  function checkLocalProxyAuth(req) {
    const required = String(proxyToken || '').trim();
    if (!required) return true;
    const auth = String(req.headers.authorization || '').trim();
    const tok = auth.replace(/^Bearer\s+/i, '').trim();
    const d1 = crypto.createHash('sha256').update(tok, 'utf8').digest();
    const d2 = crypto.createHash('sha256').update(required, 'utf8').digest();
    return crypto.timingSafeEqual(d1, d2);
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', `http://${host}:${port}`);
    const pathname = urlObj.pathname;
    const method = String(req.method || 'GET').toUpperCase();

    // Block cross-site browser requests from non-loopback origins against the local signing wallet
    if (!isAllowedLoopbackOrigin(req.headers.origin)) {
      sendJson(res, 403, {
        error: {
          message: 'Cross-origin browser requests to the local x402 signing proxy are forbidden.',
          type: 'invalid_request_error',
          code: 'cross_origin_blocked'
        }
      });
      return;
    }

    if (method === 'OPTIONS') {
      res.writeHead(204, {
        ...loopbackCorsHeaders(req),
        'access-control-allow-methods': 'GET, POST, OPTIONS',
        'access-control-allow-headers': 'content-type, authorization, x-paxiom-byok, x-paxiom-geo-policy, x-paxiom-privacy-profile, x-paxiom-execution-posture, x-paxiom-persistence-mode, x-paxiom-disclosure-mode'
      });
      res.end();
      return;
    }

    if ((method === 'GET' || method === 'HEAD') && (pathname === '/health' || pathname === '/v1/proxy/status')) {
      sendJson(res, 200, {
        ok: true,
        proxyVersion: GUARD_VERSION,
        ...stats,
        totalQuotedAtomic: stats.totalQuotedAtomic.toString(),
        totalQuotedUsdc: Number(stats.totalQuotedAtomic) / 1e6
      });
      return;
    }

    if (!checkLocalProxyAuth(req)) {
      sendJson(res, 401, {
        error: {
          message: 'Invalid local proxy authorization token.',
          type: 'invalid_request_error',
          code: 'unauthorized_local_proxy'
        }
      });
      return;
    }

    if ((method === 'GET' || method === 'HEAD') && (pathname === '/v1/models' || pathname === '/models')) {
      try {
        const up = await fetchImpl(`${upstreamBase}/v1/models`, {
          headers: { accept: 'application/json', 'user-agent': `paxiom-x402-guard-proxy/${GUARD_VERSION}` }
        });
        const txt = await up.text();
        res.writeHead(up.status, {
          'content-type': 'application/json; charset=utf-8',
          ...loopbackCorsHeaders(req)
        });
        res.end(method === 'HEAD' ? '' : txt);
      } catch (err) {
        sendJson(res, 502, {
          error: { message: `Failed to reach ${upstreamBase}/v1/models: ${err?.message || err}`, type: 'api_connection_error' }
        });
      }
      return;
    }

    if (method === 'POST' && (pathname === '/v1/chat/completions' || pathname === '/chat/completions')) {
      stats.requestsTotal += 1;
      let rawBody = '';
      try {
        rawBody = await readBoundedHttpBody(req);
      } catch (err) {
        sendJson(res, err?.statusCode || 400, {
          error: { message: err?.message || 'Invalid request body', type: 'invalid_request_error' }
        });
        return;
      }

      let parsed;
      try {
        parsed = rawBody ? JSON.parse(rawBody) : {};
      } catch {
        sendJson(res, 400, {
          error: { message: 'Request body must be valid JSON.', type: 'invalid_request_error' }
        });
        return;
      }

      const rawModel = String(parsed.model || '').trim();
      if (!rawModel || ['auto', 'default', 'paxiom/auto'].includes(rawModel.toLowerCase())) {
        parsed.model = defaultModel;
      }

      const incomingAuth = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
      const effectiveBearer = (!proxyToken && isRealPaxiomBearerToken(incomingAuth))
        ? incomingAuth
        : configuredApiKey;
      const incomingByokHeader = req.headers['x-paxiom-byok'] ? String(req.headers['x-paxiom-byok']) : '';
      const incomingGeoPolicyHeader = req.headers['x-paxiom-geo-policy'] ? String(req.headers['x-paxiom-geo-policy']) : '';
      const effectivePostureHeaders = buildConsumerPrivacyPostureHeaders({
        privacyProfile: req.headers['x-paxiom-privacy-profile'] || privacyProfile,
        executionPosture: req.headers['x-paxiom-execution-posture'] || executionPosture,
        persistenceMode: req.headers['x-paxiom-persistence-mode'] || persistenceMode,
        disclosureMode: req.headers['x-paxiom-disclosure-mode'] || disclosureMode
      });

      if (confidential) {
        if (parsed.stream) {
          sendJson(res, 400, {
            error: {
              message: 'Paxiom --confidential mode requires stream: false so prompts and completions stay X25519+AES-256-GCM sealed to the AMD SEV-SNP enclave and never fall back to plaintext. Retry with stream: false or disable streaming in your client/IDE settings.',
              type: 'invalid_request_error',
              param: 'stream',
              code: 'confidential_mode_forbids_unsealed_streaming'
            }
          }, loopbackCorsHeaders(req));
          return;
        }
        try {
          const confOut = await executeConfidentialChatCompletion({
            privateKeyHex: effectiveBearer ? '' : (walletInfo?.privateKeyHex || ''),
            apiKey: effectiveBearer || '',
            byok: parsed.byok || null,
            messages: parsed.messages,
            prompt: parsed.prompt || '',
            model: parsed.model,
            maxTokens: Number(parsed.max_tokens) || 512,
            temperature: typeof parsed.temperature === 'number' ? parsed.temperature : 0.2,
            maxSpendAtomic,
            expectedLaunchMeasurementHex,
            expectedGuestCodeSha256,
            expectedAllowlistCommitmentSha256,
            expectedPcr0Hex,
            expectedPcr4Hex,
            expectedPcr7Hex,
            expectedPcr12Hex,
            requireMeasuredBoot,
            requireZeroOperatorAccess,
            privacyProfile: req.headers['x-paxiom-privacy-profile'] || privacyProfile,
            executionPosture: req.headers['x-paxiom-execution-posture'] || executionPosture,
            persistenceMode: req.headers['x-paxiom-persistence-mode'] || persistenceMode,
            disclosureMode: req.headers['x-paxiom-disclosure-mode'] || disclosureMode,
            paxiomApiUrl: upstreamBase,
            fetchImpl
          });
          if (effectiveBearer) stats.bearerCalls += 1;
          else stats.x402SettledCalls += 1;
          stats.receiptsVerified += 1;
          stats.lastSettlementTxHash = confOut.receiptVerification?.settlementTxHash || stats.lastSettlementTxHash;
          stats.lastReceiptId = confOut.receiptVerification?.receiptId || stats.lastReceiptId;
          sendJson(res, 200, confOut.completion, {
            ...loopbackCorsHeaders(req),
            'x-paxiom-proxy-receipt-verified': 'true',
            'x-paxiom-proxy-enclave-verified': 'true',
            ...(confOut.receiptVerification?.settlementTxHash
              ? { 'x-paxiom-settlement-tx': confOut.receiptVerification.settlementTxHash }
              : {})
          });
        } catch (err) {
          sendJson(res, 502, {
            error: {
              message: String(err?.message || err),
              type: 'paxiom_confidential_proxy_error'
            }
          });
        }
        return;
      }

      const forwardBodyStr = JSON.stringify(parsed);
      const targetEndpoint = `${upstreamBase}/v1/chat/completions`;
      const baseHeaders = {
        'content-type': 'application/json',
        accept: parsed.stream ? 'text/event-stream' : 'application/json',
        'user-agent': `paxiom-x402-guard-proxy/${GUARD_VERSION}`,
        ...(incomingByokHeader ? { 'x-paxiom-byok': incomingByokHeader } : {}),
        ...(incomingGeoPolicyHeader ? { 'x-paxiom-geo-policy': incomingGeoPolicyHeader } : {}),
        ...effectivePostureHeaders
      };

      try {
        let finalRes;
        let quotedAtomic = 0n;

        if (effectiveBearer) {
          stats.bearerCalls += 1;
          finalRes = await fetchImpl(targetEndpoint, {
            method: 'POST',
            headers: { ...baseHeaders, authorization: `Bearer ${effectiveBearer}` },
            body: forwardBodyStr
          });
        } else {
          if (!walletInfo?.privateKeyHex) {
            sendJson(res, 402, {
              error: {
                message: 'No X402_PRIVATE_KEY or PAXIOM_API_KEY configured for local proxy.',
                type: 'payment_required_error'
              }
            });
            return;
          }
          const knockRes = await fetchImpl(targetEndpoint, {
            method: 'POST',
            headers: baseHeaders,
            body: forwardBodyStr
          });

          if (knockRes.status !== 402) {
            finalRes = knockRes;
          } else {
            const knockText = await knockRes.text();
            const hdrChallenge = knockRes.headers.get('payment-required') || knockRes.headers.get('PAYMENT-REQUIRED') || '';
            const challenge = (hdrChallenge ? decodeBase64FlexibleJson(hdrChallenge) : null) || JSON.parse(knockText);
            const preSign = evaluatePreSignChallenge(challenge, { maxSpendAtomic });
            if (!preSign.wireChecksPassed) {
              sendJson(res, 402, {
                error: {
                  message: `Paxiom x402-guard blocked unsafe 402 challenge: ${preSign.hazards.join(', ')} (quoted=${preSign.amountAtomic}, max=${maxSpendAtomic}).`,
                  type: 'x402_guard_firewall_block',
                  hazards: preSign.hazards
                }
              });
              return;
            }
            quotedAtomic = BigInt(String(preSign.selectedAccept.amount ?? preSign.selectedAccept.maxAmountRequired ?? '0'));
            const signed = signX402Eip3009PaymentHeader({
              privateKeyHex: walletInfo.privateKeyHex,
              acceptSpec: {
                ...preSign.selectedAccept,
                resource: challenge.resource || targetEndpoint
              },
              x402Version: preSign.x402Version || 2
            });

            finalRes = await fetchImpl(targetEndpoint, {
              method: 'POST',
              headers: {
                ...baseHeaders,
                [signed.headerName]: signed.headerValue,
                ...(signed.headerName === 'PAYMENT-SIGNATURE' ? { 'X-PAYMENT': signed.headerValue } : {})
              },
              body: forwardBodyStr
            });
          }
        }

        if (finalRes.status === 402) {
          const failText = await finalRes.text();
          const addrMsg = walletInfo?.address
            ? `Fund your self-custodial Base wallet ${walletInfo.address} with $1-$5 Base USDC (0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913), OR mint a 1-click MetaMask OPENAI_API_KEY at https://paxiom.org/cloud.html.`
            : 'Top up your OPENAI_API_KEY credit pack at https://paxiom.org/cloud.html.';
          sendJson(res, 402, {
            error: {
              message: `x402 settlement rejected (402). ${addrMsg} Upstream detail: ${failText.slice(0, 260)}`,
              type: 'x402_insufficient_usdc_or_credits',
              walletAddress: walletInfo?.address || null,
              cloudCheckoutUrl: 'https://paxiom.org/cloud.html'
            }
          });
          return;
        }

        const rcptHdr = finalRes.headers.get('payment-receipt') || finalRes.headers.get('x-paxiom-receipt') || '';
        const contentType = String(finalRes.headers.get('content-type') || 'application/json');

        if (parsed.stream && finalRes.status === 200 && contentType.includes('text/event-stream') && finalRes.body) {
          if (!effectiveBearer) {
            stats.x402SettledCalls += 1;
            stats.totalQuotedAtomic += quotedAtomic;
          }
          let streamReceiptOk = false;
          if (verifyReceipts && rcptHdr) {
            const trustedKeys = await getTrustedIssuerKeys();
            const rcptCheck = verifyPaxiomReceiptOffline(rcptHdr, null, { trustedPublicKeysBase64: trustedKeys });
            if (rcptCheck.valid) {
              streamReceiptOk = true;
              stats.receiptsVerified += 1;
              stats.lastSettlementTxHash = rcptCheck.settlementTxHash || stats.lastSettlementTxHash;
              stats.lastReceiptId = rcptCheck.receiptId || stats.lastReceiptId;
            }
          }
          res.writeHead(200, {
            'content-type': 'text/event-stream; charset=utf-8',
            'cache-control': 'no-cache',
            connection: 'keep-alive',
            ...loopbackCorsHeaders(req),
            ...(rcptHdr ? { 'payment-receipt': rcptHdr } : {}),
            'x-paxiom-proxy-receipt-verified': String(streamReceiptOk)
          });
          const nodeStream = typeof finalRes.body.getReader === 'function'
            ? Readable.fromWeb(finalRes.body)
            : finalRes.body;
          nodeStream.pipe(res);
          return;
        }

        const bodyText = await finalRes.text();
        let receiptVerified = false;
        let settlementTxHash = null;

        if (finalRes.status === 200) {
          if (!effectiveBearer) {
            stats.x402SettledCalls += 1;
            stats.totalQuotedAtomic += quotedAtomic;
          }
          if (verifyReceipts && rcptHdr) {
            const trustedKeys = await getTrustedIssuerKeys();
            const rcptCheck = verifyPaxiomReceiptOffline(rcptHdr, bodyText, {
              trustedPublicKeysBase64: trustedKeys
            });
            if (!rcptCheck.valid) {
              stats.receiptFailures += 1;
              sendJson(res, 502, {
                error: {
                  message: `Paxiom x402-guard rejected unverified response receipt (${rcptCheck.reason}).`,
                  type: 'paxiom_receipt_verification_failed'
                }
              });
              return;
            }
            receiptVerified = true;
            settlementTxHash = rcptCheck.settlementTxHash || null;
            stats.receiptsVerified += 1;
            stats.lastSettlementTxHash = settlementTxHash || stats.lastSettlementTxHash;
            stats.lastReceiptId = rcptCheck.receiptId || stats.lastReceiptId;
          }
        }

        res.writeHead(finalRes.status, {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
          ...loopbackCorsHeaders(req),
          ...(rcptHdr ? { 'payment-receipt': rcptHdr } : {}),
          'x-paxiom-proxy-receipt-verified': String(receiptVerified),
          ...(settlementTxHash ? { 'x-paxiom-settlement-tx': settlementTxHash } : {})
        });
        res.end(bodyText);
      } catch (err) {
        sendJson(res, 502, {
          error: {
            message: `Local x402 proxy upstream error: ${err?.message || err}`,
            type: 'api_connection_error'
          }
        });
      }
      return;
    }

    sendJson(res, 404, {
      error: {
        message: `Unsupported local proxy route: ${method} ${pathname}. Point OpenAI baseURL at http://${host}:${port}/v1`,
        type: 'invalid_request_error'
      }
    });
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });

  const addrObj = server.address();
  const actualPort = typeof addrObj === 'object' && addrObj ? addrObj.port : port;
  const baseUrl = `http://${host}:${actualPort}`;

  return {
    server,
    host,
    port: actualPort,
    baseUrl,
    openAiBaseUrl: `${baseUrl}/v1`,
    walletInfo,
    stats,
    close: () => new Promise((resolve) => server.close(() => resolve()))
  };
}

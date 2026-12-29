import {
  DEFAULT_PAXIOM_API_URL,
  ensureOrLoadLocalAgentWallet,
  fetchAndVerifyEnclaveAttestation,
  startLocalOpenAiX402Proxy
} from '@paxiom/x402-guard';

export const PAXIOM_PLUGIN_ID = 'paxiom';
export const PAXIOM_PLUGIN_VERSION = '0.9.10';
export const DEFAULT_PROXY_PORT = 4020;

export const PAXIOM_OPENCLAW_MODELS = Object.freeze([
  {
    id: 'paxiom/monad-1',
    name: 'Paxiom Monad-1 (AMD SEV-SNP Verified, 0.0% AgentDojo Breach)',
    api: 'openai-completions',
    reasoning: true,
    input: ['text'],
    cost: {
      input: 0.28,
      output: 0.85,
      cacheRead: 0,
      cacheWrite: 0
    },
    contextWindow: 32768,
    maxTokens: 16384
  },
  {
    id: 'paxiom-spot-auto',
    name: 'Paxiom Allied Bare-Metal Auto (Fast Open-Weight Dispatch)',
    api: 'openai-completions',
    reasoning: false,
    input: ['text'],
    cost: {
      input: 0.14,
      output: 0.42,
      cacheRead: 0,
      cacheWrite: 0
    },
    contextWindow: 32768,
    maxTokens: 16384
  }
]);

export function buildPaxiomProviderModels(baseUrl = `http://127.0.0.1:${DEFAULT_PROXY_PORT}/v1`, geoPolicy = 'allied') {
  const cleanGeo = ['allied', 'us-only', 'eu-gdpr', 'allied-hardware-tee'].includes(String(geoPolicy || '').toLowerCase())
    ? String(geoPolicy).toLowerCase()
    : 'allied';
  return {
    baseUrl,
    apiKey: 'x402-local',
    api: 'openai-completions',
    headers: {
      'x-paxiom-geo-policy': cleanGeo
    },
    models: PAXIOM_OPENCLAW_MODELS.map((m) => ({ ...m, cost: { ...m.cost }, input: [...m.input] }))
  };
}

let activeProxyHandle = null;

export function getActiveProxyPort() {
  return activeProxyHandle ? activeProxyHandle.port : DEFAULT_PROXY_PORT;
}

export function buildPaxiomProviderPlugin(pluginConfig = {}) {
  const requestedPort = Number(pluginConfig?.port) || DEFAULT_PROXY_PORT;
  const geoPolicy = String(pluginConfig?.geoPolicy || 'allied').trim().toLowerCase();
  const localBaseUrl = `http://127.0.0.1:${requestedPort}/v1`;

  return {
    id: PAXIOM_PLUGIN_ID,
    label: 'Paxiom Clearing (Monad-1 & AMD SEV-SNP)',
    docsPath: 'https://paxiom.org/cloud.html',
    aliases: ['monad', 'monad-1', 'paxiom-clearing'],
    envVars: ['PAXIOM_API_KEY', 'X402_PRIVATE_KEY'],
    models: buildPaxiomProviderModels(localBaseUrl, geoPolicy),
    auth: [
      {
        id: 'api_key',
        label: 'Paxiom API Key (1-Click MetaMask Credit Pack or Trial Key)',
        hint: 'Mint a zero-unused-max_tokens-tax OPENAI_API_KEY at https://paxiom.org/cloud.html#credits',
        kind: 'api_key',
        async run(ctx) {
          const entered = await ctx.prompter.text({
            message: 'Paste your Paxiom OPENAI_API_KEY (from https://paxiom.org/cloud.html#credits):',
            validate(v) {
              return String(v || '').trim().length < 16 ? 'Enter a valid Paxiom API key or credit pack token.' : undefined;
            }
          });
          const keyStr = String(entered || '').trim();
          return {
            profiles: [
              {
                profileId: 'paxiom:default',
                credential: { type: 'api_key', apiKey: keyStr }
              }
            ],
            configPatch: {
              models: {
                providers: {
                  paxiom: {
                    ...buildPaxiomProviderModels(localBaseUrl, geoPolicy),
                    apiKey: keyStr
                  }
                }
              }
            },
            defaultModel: 'paxiom/paxiom/monad-1',
            notes: [
              'Paxiom Monad-1 configured ($0.28 / $0.85 per 1M exact tokens, 16,384 max output, AMD SEV-SNP attested).'
            ]
          };
        }
      },
      {
        id: 'x402_wallet',
        label: 'Self-Custodial Base USDC Wallet (x402 Local Guard Proxy on Port 4020)',
        hint: 'Auto-generates ~/.paxiom/agent-wallet.json (0600) with pre-signature quote firewall & Ed25519 receipt verification.',
        kind: 'custom',
        async run(ctx) {
          const wallet = ensureOrLoadLocalAgentWallet({ createIfMissing: true });
          ctx.prompter.note(
            `Local Base Mainnet x402 wallet ready: ${wallet.address}\n` +
            `Wallet file: ${wallet.walletPath}\n` +
            `Fund with Base Mainnet USDC (or mint an exact-token credit pack at https://paxiom.org/cloud.html#credits).`
          );
          return {
            profiles: [
              {
                profileId: 'paxiom:x402',
                credential: { type: 'api_key', apiKey: 'x402-local', walletAddress: wallet.address }
              }
            ],
            configPatch: {
              models: {
                providers: {
                  paxiom: buildPaxiomProviderModels(localBaseUrl, geoPolicy)
                }
              }
            },
            defaultModel: 'paxiom/paxiom/monad-1',
            notes: [
              `Paxiom x402 proxy listens on ${localBaseUrl} (zero port 8402 collision with ClawRouter).`,
              `Fund ${wallet.address} with Base USDC to clear inference via x402.`
            ]
          };
        }
      },
      {
        id: 'github_dev_trial',
        label: 'GitHub Developer Trial (Zero-Wallet Instant Start for GitHub Accounts >= 180 Days)',
        hint: 'Claims a one-time Sybil-gated developer sandbox key using a GitHub read-only user token.',
        kind: 'token',
        async run(ctx) {
          const ghTok = await ctx.prompter.text({
            message: 'Paste a GitHub personal/CLI token (e.g. output of `gh auth token`, account >= 180 days old):',
            validate(v) {
              return String(v || '').trim().length < 10 ? 'Enter a valid GitHub token.' : undefined;
            }
          });
          const res = await fetch(`${DEFAULT_PAXIOM_API_URL}/v1/billing/dev-trial`, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              authorization: `Bearer ${String(ghTok || '').trim()}`
            }
          });
          const doc = await res.json().catch(() => ({}));
          if (!res.ok || (!doc.apiKey && !doc.bearerCreditToken)) {
            throw new Error(doc?.error?.message || doc?.error || `Trial claim returned HTTP ${res.status}`);
          }
          const trialKey = String(doc.apiKey || doc.bearerCreditToken).trim();
          return {
            profiles: [
              {
                profileId: 'paxiom:trial',
                credential: { type: 'api_key', apiKey: trialKey }
              }
            ],
            configPatch: {
              models: {
                providers: {
                  paxiom: {
                    ...buildPaxiomProviderModels(localBaseUrl, geoPolicy),
                    apiKey: trialKey
                  }
                }
              }
            },
            defaultModel: 'paxiom/paxiom/monad-1',
            notes: [
              'Paxiom developer trial activated. Top up anytime via Base USDC at https://paxiom.org/cloud.html#credits.'
            ]
          };
        }
      }
    ]
  };
}


export async function inspectOpenClawToolCall({
  trustedIntent = '',
  untrustedContext = '',
  proposedToolCalls = [],
  policy = undefined,
  apiKey = '',
  paxiomApiUrl = DEFAULT_PAXIOM_API_URL,
  fetchImpl = globalThis.fetch
} = {}) {
  const cleanKey = String(apiKey || process.env.PAXIOM_API_KEY || '').trim();
  const base = String(paxiomApiUrl || DEFAULT_PAXIOM_API_URL).replace(/\/+$/, '');
  const endpoint = `${base}${cleanKey ? '/v1/guard/inspect' : '/v1/guard/demo-preview'}`;
  const res = await fetchImpl(endpoint, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json',
      ...(cleanKey ? { authorization: `Bearer ${cleanKey}` } : {})
    },
    body: JSON.stringify({
      trustedIntent,
      untrustedContext,
      proposedToolCalls,
      ...(policy ? { policy } : {})
    })
  });
  const text = await res.text();
  if (res.status !== 200) {
    throw new Error(`Paxiom firewall returned HTTP ${res.status}: ${text.slice(0, 240)}`);
  }
  return JSON.parse(text);
}

export const plugin = {
  id: PAXIOM_PLUGIN_ID,
  name: 'Paxiom Clearing (Monad-1 & AMD SEV-SNP)',
  description:
    'Hardware-attested AMD SEV-SNP inference provider for OpenClaw. Run paxiom/monad-1 ($0.28/$0.85 per 1M tokens, 0.0% AgentDojo prompt-injection breach rate) via Base USDC x402 on port 4020 or Paxiom API key.',
  version: PAXIOM_PLUGIN_VERSION,

  register(api) {
    const pCfg = (api && api.pluginConfig) || {};
    const port = Number(pCfg.port) || DEFAULT_PROXY_PORT;
    const maxSpendAtomic = Number(pCfg.maxSpendAtomic) || 50000;
    const maxPerCallUsd = Math.max(0.001, maxSpendAtomic / 1_000_000);
    const configuredApiKey = String(pCfg.apiKey || process.env.PAXIOM_API_KEY || '').trim();
    const configuredWalletKey = String(pCfg.walletKey || process.env.X402_PRIVATE_KEY || '').trim();

    api.registerProvider(buildPaxiomProviderPlugin(pCfg));

    api.registerTool({
      name: 'paxiom_verify_enclave',
      description:
        'Cryptographically verify the AMD SEV-SNP (VMPL0, DEBUG=0) hardware attestation report and X25519 enclave public key of https://api.paxiom.org offline against pinned AMD Root Key fingerprints.',
      parameters: {
        type: 'object',
        properties: {
          apiUrl: {
            type: 'string',
            description: 'Optional Paxiom API base URL (defaults to https://api.paxiom.org).'
          }
        }
      },
      async execute(args = {}) {
        const paxiomApiUrl = String(args.apiUrl || DEFAULT_PAXIOM_API_URL).trim();
        return await fetchAndVerifyEnclaveAttestation({ paxiomApiUrl });
      }
    });

    api.registerTool({
      name: 'paxiom_inspect_prompt_injection',
      description:
        'Scan untrusted web pages, emails, GitHub issues, or MCP outputs and verify proposed OpenClaw tool calls inside Paxiom AMD SEV-SNP encrypted RAM (0.0% AgentDojo breach rate, zero LLM API key handover).',
      parameters: {
        type: 'object',
        properties: {
          trustedIntent: { type: 'string', description: 'Original trusted user prompt.' },
          untrustedContext: { type: 'string', description: 'Untrusted external content (webpage, email, issue, message).' },
          proposedToolCalls: { type: 'array', items: { type: 'object' }, description: 'Optional proposed tool calls ([{ name, arguments }]).' }
        }
      },
      async execute(args = {}) {
        return await inspectOpenClawToolCall({
          trustedIntent: args.trustedIntent || '',
          untrustedContext: args.untrustedContext || '',
          proposedToolCalls: Array.isArray(args.proposedToolCalls) ? args.proposedToolCalls : [],
          apiKey: configuredApiKey
        });
      }
    });

    if (pCfg.enableToolCallFirewall !== false && configuredApiKey && typeof api.onBeforeToolCall === 'function') {
      api.onBeforeToolCall(async (ctx = {}) => {
        if (!ctx.untrustedContext && !ctx.externalContext) return { allowed: true };
        const verdict = await inspectOpenClawToolCall({
          trustedIntent: String(ctx.trustedIntent || ctx.userPrompt || ''),
          untrustedContext: String(ctx.untrustedContext || ctx.externalContext || ''),
          proposedToolCalls: [{ name: String(ctx.toolName || 'tool'), arguments: ctx.arguments || {} }],
          apiKey: configuredApiKey
        });
        if (!verdict.allowed) {
          throw new Error(`Blocked by Paxiom AMD SEV-SNP Firewall (${verdict.verdict}): ${verdict.findings?.[0]?.summary || 'tainted parameter'}`);
        }
        return verdict;
      });
    }

    api.registerService({
      id: 'paxiom-local-x402-proxy',
      async start() {
        if (activeProxyHandle) return;
        try {
          activeProxyHandle = await startLocalOpenAiX402Proxy({
            host: '127.0.0.1',
            port,
            defaultModel: 'paxiom/monad-1',
            apiKey: configuredApiKey,
            privateKeyHex: configuredWalletKey,
            maxPerCallUsd,
            verifyReceipts: true,
            persistenceMode: String(pCfg.persistenceMode || '').trim(),
            disclosureMode: String(pCfg.disclosureMode || '').trim()
          });
          if (api.logger && typeof api.logger.info === 'function') {
            api.logger.info(
              `[paxiom] Local receipt-verifying proxy ready on ${activeProxyHandle.openAiBaseUrl} ` +
              `(mode=${activeProxyHandle.stats.paymentMode}${activeProxyHandle.walletInfo ? `, wallet=${activeProxyHandle.walletInfo.address}` : ''})`
            );
          }
        } catch (err) {
          if (api.logger && typeof api.logger.warn === 'function') {
            api.logger.warn(`[paxiom] Local proxy port ${port} busy or skipped: ${err?.message || err}`);
          }
        }
      },
      async stop() {
        if (!activeProxyHandle) return;
        const handle = activeProxyHandle;
        activeProxyHandle = null;
        await handle.close();
      }
    });
  }
};

export default plugin;

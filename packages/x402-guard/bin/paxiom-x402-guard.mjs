#!/usr/bin/env node
// Copyright 2026 Driftbound Labs LLC (https://paxiom.org) - Apache-2.0

import readline from 'node:readline';
import {
  DEFAULT_PAXIOM_API_URL,
  GUARD_VERSION,
  executeConfidentialChatCompletion,
  executePaxiomAgentHandshake,
  fetchAndVerifyEnclaveAttestation,
  preflightX402Endpoint,
  verifyPaxiomReceiptOffline
} from '../src/index.mjs';

function startMcpStdioServer() {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  const send = (obj) => process.stdout.write(JSON.stringify(obj) + '\n');

  rl.on('line', async (line) => {
    if (!line.trim()) return;
    let msg;
    try { msg = JSON.parse(line); } catch { return; }
    const { id, method, params } = msg;

    if (method === 'initialize') {
      return send({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2025-03-26',
          capabilities: { tools: {} },
          serverInfo: { name: '@paxiom/x402-guard', version: GUARD_VERSION }
        }
      });
    }
    if (method === 'notifications/initialized') return;
    if (method === 'tools/list') {
      return send({
        jsonrpc: '2.0',
        id,
        result: {
          tools: [
            {
              name: 'paxiom_preflight_x402',
              description: 'Audit an x402 URL before signing EIP-3009 USDC: blocks 18-decimal (10^16) quote bombs, Permit2 allowances, spoofed USDC contracts, and checks pinned Ed25519 receipt keys.',
              inputSchema: {
                type: 'object',
                properties: {
                  url: { type: 'string' },
                  method: { type: 'string', default: 'GET' },
                  maxSpendUsd: { type: 'number', default: 0.1 }
                },
                required: ['url']
              }
            },
            {
              name: 'paxiom_verify_enclave_attestation',
              description: 'Fetch and verify Paxiom Ed25519 authority signature plus AMD SEV-SNP physical silicon attestation report (ARK -> ASK -> VLEK, VMPL0, DEBUG=0, SHA-512 REPORT_DATA key binding) offline.',
              inputSchema: {
                type: 'object',
                properties: {
                  paxiomApiUrl: { type: 'string', default: DEFAULT_PAXIOM_API_URL }
                }
              }
            },
            {
              name: 'paxiom_verify_receipt',
              description: 'Verify a paxiom.receipt.v0 Payment-Receipt header and response body hash offline using Ed25519 + RFC 8785 JCS.',
              inputSchema: {
                type: 'object',
                properties: {
                  receiptHeader: { type: 'string' },
                  responseBody: { type: 'string' }
                },
                required: ['receiptHeader', 'responseBody']
              }
            }
          ]
        }
      });
    }
    if (method === 'tools/call') {
      try {
        if (params?.name === 'paxiom_preflight_x402') {
          const maxAtomic = BigInt(Math.round((Number(params.arguments?.maxSpendUsd) || 0.1) * 1e6));
          const out = await preflightX402Endpoint(params.arguments.url, {
            method: params.arguments.method || 'GET',
            maxSpendAtomic: maxAtomic
          });
          return send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }] } });
        }
        if (params?.name === 'paxiom_verify_enclave_attestation') {
          const out = await fetchAndVerifyEnclaveAttestation({
            paxiomApiUrl: params.arguments?.paxiomApiUrl || DEFAULT_PAXIOM_API_URL
          });
          const compact = { ...out };
          delete compact.descriptor;
          return send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(compact, null, 2) }] } });
        }
        if (params?.name === 'paxiom_verify_receipt') {
          const out = verifyPaxiomReceiptOffline(params.arguments.receiptHeader, params.arguments.responseBody);
          return send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }] } });
        }
        return send({ jsonrpc: '2.0', id, error: { code: -32601, message: 'Unknown tool' } });
      } catch (err) {
        return send({ jsonrpc: '2.0', id, error: { code: -32000, message: String(err?.message || err) } });
      }
    }
  });
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes('--mcp') || args[0] === 'mcp') {
    return startMcpStdioServer();
  }
  const cmd = args[0];
  if (!cmd || cmd === '--help' || cmd === '-h') {
    console.log(`@paxiom/x402-guard v${GUARD_VERSION} - Pre-sign x402 wire firewall, AMD SEV-SNP verifier & paxiom.receipt.v0 verifier
Usage:
  npx @paxiom/x402-guard verify-enclave [https://api.paxiom.org]
  npx @paxiom/x402-guard preflight <https://endpoint> [--method GET|POST] [--max-usd 0.10]
  npx @paxiom/x402-guard confidential-chat "<prompt>"  (reads X402_PRIVATE_KEY from env)
  npx @paxiom/x402-guard attest [--agent-id my-agent] [--origin https://my-api.com --pay-to 0x...]  (reads X402_PRIVATE_KEY from env)
  npx @paxiom/x402-guard --mcp`);
    return;
  }

  if (cmd === 'verify-enclave') {
    const apiUrl = args[1] || process.env.PAXIOM_API_URL || DEFAULT_PAXIOM_API_URL;
    const out = await fetchAndVerifyEnclaveAttestation({ paxiomApiUrl: apiUrl });
    const summary = {
      valid: out.valid,
      enclaveKeyId: out.enclaveKeyId,
      keyStorage: out.keyStorage,
      x25519PublicKeyBase64: out.x25519PublicKeyBase64,
      authoritySignatureVerification: out.authoritySignatureVerification,
      hardwareTeeVerification: out.hardwareTeeVerification,
      claimBoundary: out.claimBoundary
    };
    console.log(JSON.stringify(summary, null, 2));
    process.exit(out.valid ? 0 : 2);
  }

  if (cmd === 'preflight') {
    const url = args[1];
    if (!url) {
      console.error('Error: supply target URL');
      process.exit(1);
    }
    const mIdx = args.indexOf('--method');
    const method = mIdx >= 0 ? args[mIdx + 1] : 'GET';
    const maxIdx = args.indexOf('--max-usd');
    const maxUsd = maxIdx >= 0 ? Number(args[maxIdx + 1]) : 0.10;
    const verdict = await preflightX402Endpoint(url, {
      method,
      maxSpendAtomic: BigInt(Math.round(maxUsd * 1e6))
    });
    console.log(JSON.stringify(verdict, null, 2));
    process.exit(verdict.safe ? 0 : 2);
  }

  if (cmd === 'confidential-chat') {
    const pk = process.env.X402_PRIVATE_KEY || '';
    if (!pk) {
      console.error('Error: set X402_PRIVATE_KEY in environment (never pass private keys on CLI argv).');
      process.exit(1);
    }
    const prompt = args[1];
    if (!prompt) {
      console.error('Error: supply prompt string.');
      process.exit(1);
    }
    const out = await executeConfidentialChatCompletion({
      privateKeyHex: pk,
      messages: [{ role: 'user', content: prompt }],
      paxiomApiUrl: process.env.PAXIOM_API_URL || DEFAULT_PAXIOM_API_URL
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'attest') {
    const pk = process.env.X402_PRIVATE_KEY || '';
    if (!pk) {
      console.error('Error: set X402_PRIVATE_KEY in environment (never pass private keys on CLI argv).');
      process.exit(1);
    }
    const idIdx = args.indexOf('--agent-id');
    const oIdx = args.indexOf('--origin');
    const pIdx = args.indexOf('--pay-to');
    const res = await executePaxiomAgentHandshake({
      privateKeyHex: pk,
      agentId: idIdx >= 0 ? args[idIdx + 1] : 'paxiom-x402-guard-cli',
      subjectOrigin: oIdx >= 0 ? args[oIdx + 1] : null,
      subjectPayTo: pIdx >= 0 ? args[pIdx + 1] : null,
      paxiomApiUrl: process.env.PAXIOM_API_URL || DEFAULT_PAXIOM_API_URL
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  process.exit(1);
}

main().catch((err) => {
  console.error('Error:', err?.message || err);
  process.exit(1);
});

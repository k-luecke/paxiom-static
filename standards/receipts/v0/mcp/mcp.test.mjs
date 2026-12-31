import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { handleJsonRpcMessage } from './server.mjs';
import { generateReceiptKeyPair } from '../src/issue.mjs';
import { verifyReceipt } from '../src/verify.mjs';

const EX = new URL('../examples/', import.meta.url);
const validReceipt = JSON.parse(readFileSync(new URL('valid.receipt.json', EX), 'utf8'));
const validOutput = JSON.parse(readFileSync(new URL('valid.output.json', EX), 'utf8'));

test('MCP initialize + tools/list exposes offline and live x402 buyer tools', () => {
  const init = handleJsonRpcMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(init.result.serverInfo.name, 'paxiom-receipt-mcp');
  assert.equal(init.result.serverInfo.version, '0.10.0');

  const list = handleJsonRpcMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  const names = list.result.tools.map((t) => t.name);
  assert.deepEqual(names, [
    'verify_receipt',
    'explain_receipt',
    'issue_receipt',
    'preflight_x402_seller',
    'verify_receipt_live',
    'verify_trust_attestation',
    'check_seller_reputation',
    'submit_fraud_proof'
  ]);

  // Non-conforming JSON-RPC id (object / array / boolean) returns -32600 with id: null
  const badId = handleJsonRpcMessage({ jsonrpc: '2.0', id: { nested: [1] }, method: 'ping' });
  assert.equal(badId.id, null);
  assert.equal(badId.error.code, -32600);
});

test('MCP preflight_x402_seller and verify_receipt_live work with injectable fetchImpl', async () => {
  const mockFetch = async (url, init) => {
    assert.equal(init.headers['x-api-key'], 'pax_mcp_test_key');
    if (url.endsWith('/v1/x402/preflight')) {
      return new Response(JSON.stringify({
        ok: true,
        verdict: 'proceed',
        riskLevel: 'low',
        checks: { canonicalUsdcAsset: 'pass' }
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (url.endsWith('/v1/receipt/verify-live')) {
      return new Response(JSON.stringify({
        valid: true,
        trustState: 'verified',
        onchainSettlement: { settled: true }
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected URL ${url}`);
  };

  const preflightMsg = await handleJsonRpcMessage(
    {
      jsonrpc: '2.0',
      id: 21,
      method: 'tools/call',
      params: {
        name: 'preflight_x402_seller',
        arguments: { url: 'https://seller.example/v1/query', maxBudgetAtomic: '5000' }
      }
    },
    { PAXIOM_API_KEY: 'pax_mcp_test_key' },
    { fetchImpl: mockFetch }
  );
  assert.equal(preflightMsg.result.isError, false);
  assert.equal(preflightMsg.result.structuredContent.ok, true);
  assert.equal(preflightMsg.result.structuredContent.verdict, 'proceed');

  const liveMsg = await handleJsonRpcMessage(
    {
      jsonrpc: '2.0',
      id: 22,
      method: 'tools/call',
      params: {
        name: 'verify_receipt_live',
        arguments: {
          receipt: validReceipt,
          output: validOutput,
          expectedPayTo: '0x1111111111111111111111111111111111111111'
        }
      }
    },
    { PAXIOM_API_KEY: 'pax_mcp_test_key' },
    { fetchImpl: mockFetch }
  );
  assert.equal(liveMsg.result.isError, false);
  assert.equal(liveMsg.result.structuredContent.ok, true);
  assert.equal(liveMsg.result.structuredContent.trustState, 'verified');
});

test('MCP verify_receipt and issue_receipt round-trip', () => {
  const kp = generateReceiptKeyPair({ keyId: 'mcp-k1' });
  const issued = handleJsonRpcMessage(
    {
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: {
        name: 'issue_receipt',
        arguments: {
          issuerName: 'MCP Test Seller',
          keyId: kp.keyId,
          resource: 'https://mcp.example.com/tool',
          output: { answer: 'hello-agent' }
        }
      }
    },
    { PAXIOM_ISSUER_PRIVATE_KEY_PEM: kp.privateKeyPem }
  );
  assert.equal(issued.result.isError, false);
  const { receipt } = issued.result.structuredContent;
  assert.equal(verifyReceipt(receipt, { output: { answer: 'hello-agent' } }).trustState, 'verified');

  const verified = handleJsonRpcMessage({
    jsonrpc: '2.0',
    id: 11,
    method: 'tools/call',
    params: {
      name: 'verify_receipt',
      arguments: { receipt: validReceipt, output: validOutput }
    }
  });
  assert.equal(verified.result.isError, false);
  assert.equal(verified.result.structuredContent.trustState, 'verified');
});

test('MCP stdio transport processes newline-delimited JSON-RPC messages over child process', async () => {
  const serverPath = new URL('./server.mjs', import.meta.url).pathname;
  const child = spawn(process.execPath, [serverPath], { stdio: ['pipe', 'pipe', 'pipe'] });

  const lines = [];
  let buf = '';
  child.stdout.on('data', (chunk) => {
    buf += chunk.toString('utf8');
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (line) lines.push(JSON.parse(line));
    }
  });

  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) + '\n');
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
  child.stdin.write(JSON.stringify({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'explain_receipt', arguments: { receipt: validReceipt, output: validOutput } }
  }) + '\n');
  child.stdin.end();

  await new Promise((resolve) => child.on('close', resolve));
  assert.equal(lines.length, 2);
  assert.equal(lines[0].id, 1);
  assert.equal(lines[1].id, 2);
  assert.match(lines[1].result.content[0].text, /VERIFIED/);
});

test('MCP stdio entrypoint runs when invoked via npm/npx .bin symlink', async () => {
  const realServerPath = fileURLToPath(new URL('./server.mjs', import.meta.url));
  const dir = mkdtempSync(join(tmpdir(), 'paxiom-mcp-bin-'));
  const binLink = join(dir, 'paxiom-receipt-mcp');
  symlinkSync(realServerPath, binLink);
  try {
    const child = spawn(process.execPath, [binLink], { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    child.stdout.on('data', (c) => { out += c.toString('utf8'); });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'initialize', params: {} }) + '\n');
    child.stdin.end();
    await new Promise((resolve) => child.on('close', resolve));
    const msg = JSON.parse(out.trim());
    assert.equal(msg.id, 99);
    assert.equal(msg.result.serverInfo.name, 'paxiom-receipt-mcp');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('MCP verify_trust_attestation and check_seller_reputation tools work offline and with injectable fetchImpl', async () => {
  const validAttestation = JSON.parse(readFileSync(new URL('valid.attestation.json', EX), 'utf8'));
  const attRes = handleJsonRpcMessage({
    jsonrpc: '2.0',
    id: 50,
    method: 'tools/call',
    params: {
      name: 'verify_trust_attestation',
      arguments: {
        attestation: validAttestation,
        expectedOrigin: 'https://api.seller.example',
        expectedPayTo: '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4',
        expectedNetwork: 'eip155:8453',
        trustedAttesterPublicKeys: [validAttestation.signature.publicKey],
        nowMs: Date.parse('2026-12-11T00:30:00Z')
      }
    }
  });
  assert.equal(attRes.result.isError, false);
  assert.equal(attRes.result.structuredContent.valid, true);
  assert.equal(attRes.result.structuredContent.code, 'verified');

  const repMsg = await handleJsonRpcMessage(
    {
      jsonrpc: '2.0',
      id: 51,
      method: 'tools/call',
      params: {
        name: 'check_seller_reputation',
        arguments: { origin: 'https://api.seller.example/v1/tool' }
      }
    },
    { PAXIOM_API_KEY: 'pax_rep_key', PAXIOM_API_URL: 'https://api.paxiom.org' },
    {
      fetchImpl: async (url, init) => {
        assert.equal(url, 'https://api.paxiom.org/v1/reputation?origin=https%3A%2F%2Fapi.seller.example');
        assert.equal(init.method, 'GET');
        assert.equal(init.headers['x-api-key'], 'pax_rep_key');
        return new Response(
          JSON.stringify({
            origin: 'https://api.seller.example',
            tier: 'verified',
            organicScore: 94,
            fulfillmentBps: 9994
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
    }
  );
  assert.equal(repMsg.result.isError, false);
  assert.equal(repMsg.result.structuredContent.ok, true);
  assert.equal(repMsg.result.structuredContent.tier, 'verified');
  assert.equal(repMsg.result.structuredContent.organicScore, 94);

  const fraudMsg = await handleJsonRpcMessage(
    {
      jsonrpc: '2.0',
      id: 52,
      method: 'tools/call',
      params: {
        name: 'submit_fraud_proof',
        arguments: {
          origin: 'https://api.seller.example',
          receipt: validReceipt,
          observedOutput: { tampered: true },
          buyerRecipient: '0x2222222222222222222222222222222222222222',
          apiUrl: 'http://127.0.0.1:19876'
        }
      }
    },
    { PAXIOM_API_KEY: 'pax_fraud_key' },
    {
      fetchImpl: async (url, init) => {
        assert.equal(url, 'http://127.0.0.1:19876/v1/reputation/fraud-proof');
        assert.equal(init.method, 'POST');
        assert.equal(init.headers['x-api-key'], 'pax_fraud_key');
        const sent = JSON.parse(init.body);
        assert.equal(sent.origin, 'https://api.seller.example');
        assert.equal(sent.buyerRecipient, '0x2222222222222222222222222222222222222222');
        assert.deepEqual(sent.observedOutput, { tampered: true });
        return new Response(
          JSON.stringify({
            ok: true,
            slashed: true,
            refundVoucher: {
              voucherId: 'vch_01',
              buyer: '0x2222222222222222222222222222222222222222',
              amountAtomic: '25000'
            }
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
    }
  );
  assert.equal(fraudMsg.result.isError, false);
  assert.equal(fraudMsg.result.structuredContent.ok, true);
  assert.equal(fraudMsg.result.structuredContent.slashed, true);
  assert.equal(fraudMsg.result.structuredContent.refundVoucher.voucherId, 'vch_01');
});

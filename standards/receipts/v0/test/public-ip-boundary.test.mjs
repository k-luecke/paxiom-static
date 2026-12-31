import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { canonicalize } from '../src/canonicalize.mjs';
import {
  ATTESTATION_SCHEMA,
  encodeAttestationHeader,
  validateAttestationSchema,
  verifyTrustAttestationSync,
  verifyTrustAttestation
} from '../src/attestation.mjs';
import {
  extractTrustAttestationInput,
  inspectTrustAttestationInput,
  parseReceiptInput
} from '../../../../verify-inspector.mjs';

if (!globalThis.crypto) {
  globalThis.crypto = crypto.webcrypto;
}

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const STANDARDS_V0_DIR = path.resolve(TEST_DIR, '..');
const REPO_ROOT = path.resolve(STANDARDS_V0_DIR, '../../..');
const STANDARDS_DIR = path.join(REPO_ROOT, 'standards');
const RUNTIME_DIR = path.join(REPO_ROOT, 'runtime');

const SKIP_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.pytest_cache', '.venv', 'venv']);
const BINARY_EXTS = new Set([
  '.woff',
  '.woff2',
  '.ttf',
  '.otf',
  '.eot',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.pyc',
  '.pyo',
  '.pdf',
  '.zip',
  '.gz'
]);

function collectTextFiles(rootDir) {
  const results = [];
  if (!statSync(rootDir, { throwIfNoEntry: false })) return results;

  function walk(dir) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(path.join(dir, entry.name));
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (BINARY_EXTS.has(ext)) continue;
        results.push(path.join(dir, entry.name));
      }
    }
  }

  walk(rootDir);
  return results;
}

function isTestPath(absPath) {
  const rel = path.relative(REPO_ROOT, absPath).replace(/\\/g, '/');
  const base = path.basename(rel);
  return (
    /(?:^|\/)(?:test|tests)(?:\/|$)/.test(rel) ||
    /\.test\.[a-z]+$/i.test(base) ||
    /^test_.*\.py$/i.test(base)
  );
}

test('[IP-BOUNDARY-A] Zero CA attestation-issuance or EIP-712 voucher-issuance functions exist anywhere in paxiom-static', () => {
  const bannedFnNames = [
    ['issue', 'Trust', 'Attestation'].join(''),
    ['issue', '_trust_', 'attestation'].join(''),
    ['issue', 'Eip712', 'Refund', 'Voucher'].join(''),
    ['issue', '_eip712_', 'refund_', 'voucher'].join('')
  ];
  const files = collectTextFiles(REPO_ROOT);
  assert.ok(files.length > 40, 'Expected full paxiom-static repository scan');

  const violations = [];
  for (const file of files) {
    const text = readFileSync(file, 'utf8');
    for (const fnName of bannedFnNames) {
      if (text.includes(fnName)) {
        const rel = path.relative(REPO_ROOT, file).replace(/\\/g, '/');
        violations.push(`${rel} contains banned symbol "${fnName}"`);
      }
    }
  }
  assert.deepEqual(violations, []);
});

test('[IP-BOUNDARY-B] Zero proprietary Sybil engine or Sprint 2 authority modules exist anywhere in paxiom-static', () => {
  const bannedModules = [
    ['paxiom', '-authority'].join(''),
    ['sybil', '-graph-engine'].join(''),
    ['ca', '-issuer'].join(''),
    ['bond-oracle', '-and-voucher'].join(''),
    ['directory', '-feeds'].join(''),
    ['Paxiom', 'Seller', 'Bond', 'Vault'].join('')
  ];
  const allFiles = collectTextFiles(REPO_ROOT);
  assert.ok(allFiles.length > 40, 'Expected full paxiom-static repository scan');

  const violations = [];
  for (const file of allFiles) {
    const text = readFileSync(file, 'utf8');
    for (const modName of bannedModules) {
      if (text.includes(modName)) {
        const rel = path.relative(REPO_ROOT, file).replace(/\\/g, '/');
        violations.push(`${rel} references proprietary module "${modName}"`);
      }
    }
  }
  assert.deepEqual(violations, []);
});

test('[IP-BOUNDARY-C] Zero unencrypted PEM private keys exist in non-test source, HTML, or JSON files', () => {
  const pemBegin = ['-----BEGIN ', 'PRIVATE KEY-----'].join('');
  const realPemKeyBlockRe = new RegExp(
    '-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----(?:\\r?\\n|\\\\n)[A-Za-z0-9+/=\\r\\n\\\\]{32,}-----END (?:[A-Z0-9]+ )?PRIVATE KEY-----'
  );
  const strictStaticExts = new Set(['.html', '.json', '.md', '.txt', '.yaml', '.yml', '.toml']);

  const nonTestFiles = collectTextFiles(REPO_ROOT).filter((f) => !isTestPath(f));
  assert.ok(nonTestFiles.length > 30, 'Expected non-test repository files to be scanned');

  const violations = [];
  for (const file of nonTestFiles) {
    const rel = path.relative(REPO_ROOT, file).replace(/\\/g, '/');
    const ext = path.extname(file).toLowerCase();
    const text = readFileSync(file, 'utf8');

    if (realPemKeyBlockRe.test(text)) {
      violations.push(`${rel} contains an embedded PEM private key block`);
    }
    if ((strictStaticExts.has(ext) || rel === 'verify-inspector.mjs') && text.includes(pemBegin)) {
      violations.push(`${rel} contains unexpected PEM private key armor header`);
    }
  }
  assert.deepEqual(violations, []);
});

test('[IP-BOUNDARY-D] paxiom.attestation.v0.schema.json matches ATTESTATION_SCHEMA byte-for-byte and examples/valid.attestation.json verifies sync & async', async () => {
  const schemaPath = path.join(STANDARDS_V0_DIR, 'paxiom.attestation.v0.schema.json');
  const schemaJson = JSON.parse(readFileSync(schemaPath, 'utf8'));
  assert.equal(
    canonicalize(ATTESTATION_SCHEMA),
    canonicalize(schemaJson),
    'ATTESTATION_SCHEMA in src/attestation.mjs must match paxiom.attestation.v0.schema.json canonically byte-for-byte'
  );

  const validAttPath = path.join(STANDARDS_V0_DIR, 'examples', 'valid.attestation.json');
  const validAtt = JSON.parse(readFileSync(validAttPath, 'utf8'));

  const schemaCheck = validateAttestationSchema(validAtt);
  assert.equal(schemaCheck.valid, true, `Schema errors: ${schemaCheck.errors.join('; ')}`);
  assert.deepEqual(schemaCheck.errors, []);

  const verifyOpts = {
    expectedOrigin: 'https://api.seller.example',
    expectedPayTo: '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4',
    expectedNetwork: 'eip155:8453',
    trustedAttesterPublicKeys: [validAtt.signature.publicKey],
    nowMs: Date.parse('2026-12-11T00:30:00Z')
  };

  const syncVerdict = verifyTrustAttestationSync(validAtt, verifyOpts);
  assert.equal(syncVerdict.valid, true);
  assert.equal(syncVerdict.code, 'verified');

  const asyncVerdict = await verifyTrustAttestation(validAtt, verifyOpts);
  assert.equal(asyncVerdict.valid, true);
  assert.equal(asyncVerdict.code, 'verified');

  // Encoded base64url header token round-trip
  const token = encodeAttestationHeader(validAtt);
  assert.equal(verifyTrustAttestationSync(token, verifyOpts).valid, true);
  assert.equal((await verifyTrustAttestation(token, verifyOpts)).valid, true);

  // Negative checks: untrusted attester key, expired TTL, origin mismatch, payTo mismatch
  assert.equal(
    verifyTrustAttestationSync(validAtt, { ...verifyOpts, trustedAttesterPublicKeys: undefined }).code,
    'untrusted_attester_key'
  );
  assert.equal(
    verifyTrustAttestationSync(validAtt, { ...verifyOpts, nowMs: Date.parse('2026-12-11T01:00:01Z') }).code,
    'attestation_expired'
  );
  assert.equal(
    verifyTrustAttestationSync(validAtt, { ...verifyOpts, expectedOrigin: 'https://evil.example' }).code,
    'attestation_origin_mismatch'
  );
  assert.equal(
    verifyTrustAttestationSync(validAtt, {
      ...verifyOpts,
      expectedPayTo: '0x1111111111111111111111111111111111111111'
    }).code,
    'attestation_payto_mismatch'
  );
});

test('[IP-BOUNDARY-E] verify.html preserves strict CSP connect-src \'none\' and verify-inspector.mjs verifies 402 Payment-Required, WWW-Authenticate, and standalone Trust Badges offline', async () => {
  const verifyHtmlPath = path.join(REPO_ROOT, 'verify.html');
  const html = readFileSync(verifyHtmlPath, 'utf8');

  const cspMatch = html.match(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"\s*>/i);
  assert.ok(cspMatch, 'verify.html must include a <meta http-equiv="Content-Security-Policy"> tag');
  const csp = cspMatch[1];
  const directives = Object.fromEntries(
    csp
      .split(';')
      .map((d) => d.trim())
      .filter(Boolean)
      .map((d) => {
        const parts = d.split(/\s+/);
        return [parts[0].toLowerCase(), parts.slice(1).join(' ')];
      })
  );

  assert.equal(directives['connect-src'], "'none'");
  assert.equal(directives['script-src'], "'self'");
  assert.equal(directives['default-src'], "'self'");
  assert.equal(directives['base-uri'], "'none'");
  assert.equal(directives['form-action'], "'none'");

  // Ensure zero inline executable scripts in verify.html and zero Node-only globals in verify-inspector.mjs
  const scriptTags = [...html.matchAll(/<script\b[^>]*>/gi)].map((m) => m[0]);
  assert.deepEqual(scriptTags, ['<script type="module" src="/verify-inspector.mjs">']);

  const inspectorSrc = readFileSync(path.join(REPO_ROOT, 'verify-inspector.mjs'), 'utf8');
  assert.equal(/\bnode:[a-z_]+/i.test(inspectorSrc), false, 'verify-inspector.mjs must have zero node:* imports');
  assert.equal(/\bBuffer\b/.test(inspectorSrc), false, 'verify-inspector.mjs must have zero Buffer references');
  assert.equal(/\binnerHTML\b/.test(inspectorSrc), false, 'verify-inspector.mjs must never assign innerHTML');

  // Verify public OpenAPI & MCP discovery card v0.10.0 schemas
  const v0OpenApiRaw = readFileSync(path.join(STANDARDS_V0_DIR, 'openapi.json'), 'utf8');
  const rootOpenApiRaw = readFileSync(path.join(REPO_ROOT, 'openapi.json'), 'utf8');
  assert.equal(rootOpenApiRaw, v0OpenApiRaw, 'Root /openapi.json must match standards/receipts/v0/openapi.json byte-for-byte');
  const openApi = JSON.parse(v0OpenApiRaw);
  assert.equal(openApi.info.version, '0.10.0');
  assert.ok(openApi.components.schemas.TrustAttestationV0);
  assert.ok(openApi.components.schemas.SellerReputationSummary);
  assert.ok(openApi.components.schemas.RefundVoucherV0);
  assert.ok(openApi.components.schemas.DeliveryWitnessV0);
  assert.ok(
    openApi.paths['/v1/reputation/fraud-proof']?.post?.responses?.['200']?.content?.['application/json']?.schema
      ?.properties?.refundVoucher
  );
  assert.ok(openApi.paths['/v1/reputation/fraud-proof']?.post?.responses?.['202']);
  assert.ok(openApi.paths['/v1/witness/relay']?.post);
  assert.ok(openApi.paths['/v1/attestation/renew']?.post);
  assert.ok(openApi.paths['/v1/reputation/fraud-proof']?.post);
  assert.ok(openApi.paths['/v1/reputation']?.get);
  assert.ok(openApi.paths['/v1/reputation/leaderboard']?.get);
  assert.ok(openApi.paths['/v1/bonds/status']?.get);
  assert.ok(openApi.paths['/v1/bonds/sync']?.post);
  assert.ok(openApi.paths['/v1/directory/feed']?.get);
  assert.ok(openApi.paths['/v1/badge.svg']?.get);

  const mcpCard = JSON.parse(readFileSync(path.join(REPO_ROOT, '.well-known', 'mcp.json'), 'utf8'));
  assert.equal(mcpCard.version, '0.10.0');
  const toolNames = new Set(mcpCard.tools.map((t) => t.name));
  assert.ok(toolNames.has('verify_trust_attestation'));
  assert.ok(toolNames.has('check_seller_reputation'));
  assert.ok(toolNames.has('submit_fraud_proof'));

  const rootServerCard = JSON.parse(readFileSync(path.join(REPO_ROOT, 'server.json'), 'utf8'));
  assert.equal(rootServerCard.version, '0.10.0');
  assert.equal(rootServerCard.packages[0].version, '0.10.0');

  const v0ServerCard = JSON.parse(readFileSync(path.join(STANDARDS_V0_DIR, 'server.json'), 'utf8'));
  assert.equal(v0ServerCard.version, '0.10.0');
  assert.equal(v0ServerCard.packages[0].version, '0.10.0');

  // Offline browser inspector extraction & verification across all 4 carriages
  const validAtt = JSON.parse(
    readFileSync(path.join(STANDARDS_V0_DIR, 'examples', 'valid.attestation.json'), 'utf8')
  );
  const token = encodeAttestationHeader(validAtt);
  const fixedNowMs = Date.parse('2026-12-11T00:30:00Z');
  const commonInspectOpts = {
    expectedOrigin: 'https://api.seller.example',
    customAttesterPublicKeys: [validAtt.signature.publicKey],
    nowMs: fixedNowMs
  };

  // 1. HTTP 402 Payment-Required header (base64) + JSON
  const paymentRequiredObj = {
    x402Version: 2,
    accepts: [
      {
        scheme: 'exact',
        network: 'eip155:8453',
        asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
        amount: '15000',
        payTo: validAtt.payload.payTo
      }
    ],
    extensions: {
      'delivery-receipt': {
        attestation: token
      }
    }
  };
  const prHeader = `Payment-Required: ${Buffer.from(JSON.stringify(paymentRequiredObj), 'utf8').toString('base64')}`;
  const resPr = await inspectTrustAttestationInput(prHeader, commonInspectOpts);
  assert.equal(resPr.valid, true);
  assert.equal(resPr.code, 'verified');
  assert.equal(resPr.attestation.payload.tier, 'verified');
  assert.equal(resPr.attestation.payload.organicScore, 94);
  assert.equal(resPr.attestation.payload.fulfillmentBps, 9994);

  // Bait-and-switch payTo in 402 challenge must be caught automatically via challengePayTo binding
  const spoofedPayToChallenge = structuredClone(paymentRequiredObj);
  spoofedPayToChallenge.accepts[0].payTo = '0x2222222222222222222222222222222222222222';
  const resSpoof = await inspectTrustAttestationInput(JSON.stringify(spoofedPayToChallenge), commonInspectOpts);
  assert.equal(resSpoof.valid, false);
  assert.equal(resSpoof.code, 'attestation_payto_mismatch');

  // 2. WWW-Authenticate: Payment ..., paxiom_attestation="<token>"
  const mppReqB64 = Buffer.from(
    JSON.stringify({
      method: 'tempo',
      network: 'eip155:8453',
      asset: 'USDC',
      amountAtomic: '5000',
      payTo: validAtt.payload.payTo
    }),
    'utf8'
  ).toString('base64url');
  const wwwHeader = `WWW-Authenticate: Payment id="mpp_01", method="tempo", request="${mppReqB64}", paxiom_attestation="${token}"`;
  const resWww = await inspectTrustAttestationInput(wwwHeader, commonInspectOpts);
  assert.equal(resWww.valid, true);
  assert.equal(resWww.code, 'verified');

  // 3. Standalone X-Paxiom-Attestation token & standalone JSON
  const resStandaloneToken = await inspectTrustAttestationInput(`X-Paxiom-Attestation: ${token}`, commonInspectOpts);
  assert.equal(resStandaloneToken.valid, true);
  const resStandaloneJson = await inspectTrustAttestationInput(JSON.stringify(validAtt), commonInspectOpts);
  assert.equal(resStandaloneJson.valid, true);

  // 4. MCP tools/list _meta.paxiom.attestation
  const mcpListJson = JSON.stringify({
    tools: [{ name: 'paid_query', _meta: { paxiom: { attestation: token } } }]
  });
  const resMcp = await inspectTrustAttestationInput(mcpListJson, commonInspectOpts);
  assert.equal(resMcp.valid, true);

  // 5. Regular paxiom.receipt.v0 JSON returns null from extractTrustAttestationInput so parseReceiptInput handles it
  const validReceipt = JSON.parse(
    readFileSync(path.join(STANDARDS_V0_DIR, 'examples', 'valid.receipt.json'), 'utf8')
  );
  assert.equal(extractTrustAttestationInput(JSON.stringify(validReceipt)), null);
  assert.equal(parseReceiptInput(JSON.stringify(validReceipt)).receipt.receiptVersion, 'paxiom.receipt.v0');
});

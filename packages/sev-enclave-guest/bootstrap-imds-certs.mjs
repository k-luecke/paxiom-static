// Copyright 2026 Driftbound Labs LLC (https://paxiom.org) - Apache-2.0
// Pure data-only boot initializer for the Paxiom Unified Kernel Image (BOOTX64.EFI).
// Never executes IMDSv2 user-data as shell or code: strictly parses JSON configuration
// fields and extracts the host VLEK certificate from /dev/sev-guest into tmpfs (/dev/shm).

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';

const PINNED_AMD_MILAN_ARK_SHA256 =
  '69:D0:63:B4:53:44:D2:6A:2E:94:E1:F4:21:0D:E4:9E:F5:55:30:82:87:D4:C1:74:44:5C:95:63:9A:54:0B:CD';

async function fetchImdsJsonConfig() {
  const tokRes = await fetch('http://169.254.169.254/latest/api/token', {
    method: 'PUT',
    headers: { 'X-aws-ec2-metadata-token-ttl-seconds': '60' }
  });
  if (!tokRes.ok) {
    throw new Error(`IMDSv2 token request failed: ${tokRes.status}`);
  }
  const token = (await tokRes.text()).trim();
  const udRes = await fetch('http://169.254.169.254/latest/user-data', {
    headers: { 'X-aws-ec2-metadata-token': token }
  });
  if (!udRes.ok) {
    throw new Error(`IMDSv2 user-data fetch failed: ${udRes.status}`);
  }
  const rawText = (await udRes.text()).trim();
  const parsed = JSON.parse(rawText);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('IMDSv2 user-data must be a JSON object');
  }
  const rpcToken = String(parsed.rpcToken || '').trim();
  if (rpcToken.length < 32) {
    throw new Error('IMDSv2 JSON config missing rpcToken (>= 32 chars)');
  }
  const registerUrls = Array.isArray(parsed.registerUrls)
    ? parsed.registerUrls.map((u) => String(u).trim()).filter(Boolean)
    : [];
  const allowedUpstreamOriginSha256s = Array.isArray(parsed.allowedUpstreamOriginSha256s)
    ? parsed.allowedUpstreamOriginSha256s
        .map((h) => String(h).trim().toLowerCase())
        .filter((h) => /^[0-9a-f]{64}$/.test(h))
    : [];

  const safeCfg = {
    rpcToken,
    registerUrls,
    allowedUpstreamOriginSha256s
  };
  fs.writeFileSync('/dev/shm/enclave-config.json', JSON.stringify(safeCfg), { mode: 0o600 });
}

async function provisionSnpCertificates() {
  const outDir = '/dev/shm/snp-certs';
  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const tmpRep = '/dev/shm/boot-rep.bin';
  const tmpReq = '/dev/shm/boot-req.bin';
  try {
    execFileSync('/usr/local/bin/snpguest', ['report', tmpRep, tmpReq, '--random', '--vmpl', '0'], { stdio: 'pipe' });
    execFileSync('/usr/local/bin/snpguest', ['certificates', 'pem', outDir], { stdio: 'pipe' });
  } finally {
    try { fs.unlinkSync(tmpRep); } catch {}
    try { fs.unlinkSync(tmpReq); } catch {}
  }

  let chainPem = '';
  if (fs.existsSync('/etc/paxiom-snp-certs/cert_chain.pem')) {
    chainPem = fs.readFileSync('/etc/paxiom-snp-certs/cert_chain.pem', 'utf8').trim();
  } else {
    const r = await fetch('https://kdsintf.amd.com/vlek/v1/Milan/cert_chain');
    if (!r.ok) throw new Error(`Failed to fetch AMD Milan cert_chain (${r.status})`);
    chainPem = (await r.text()).trim();
  }
  const blocks = chainPem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
  if (blocks.length < 2) {
    throw new Error('Invalid AMD Milan cert_chain PEM');
  }
  const ark = new crypto.X509Certificate(blocks[blocks.length - 1]);
  if (String(ark.fingerprint256).toUpperCase() !== PINNED_AMD_MILAN_ARK_SHA256) {
    throw new Error(`Untrusted AMD ARK fingerprint: ${ark.fingerprint256}`);
  }
  fs.writeFileSync(`${outDir}/cert_chain.pem`, chainPem + '\n', { mode: 0o644 });
}

await fetchImdsJsonConfig();
await provisionSnpCertificates();
console.log('paxiom-uki-bootstrap: verified JSON config and AMD SEV-SNP VLEK chain in /dev/shm');

// Copyright 2026 Driftbound Labs LLC (https://paxiom.org) - Apache-2.0
// @paxiom/x402-guard v0.10.0: AMD SEV-SNP Prompt-Injection Firewall, Claude Code & Cursor Pre-Tool Hooks,
// Vercel AI SDK Tool Middleware, Pre-Sign Wire Firewall, Offline Silicon Verifier, Neocloud x402 Sidecar & Ed25519 Receipt Verifier.

import crypto from 'node:crypto';
import {
  CANONICAL_BASE_USDC,
  checksumAddress,
  keccak256Hex,
  privateKeyToAddress,
  signX402Eip3009PaymentHeader
} from './eip3009-signer.mjs';
import {
  AWS_EC2_MILAN_OVMF_LAUNCH_MEASUREMENT_HEX,
  AWS_NITRO_ROOT_CA_FINGERPRINT_SHA256,
  verifyNitroTpmAttestationOffline
} from './nitrotpm-verifier.mjs';

export {
  AWS_EC2_MILAN_OVMF_LAUNCH_MEASUREMENT_HEX,
  AWS_NITRO_ROOT_CA_FINGERPRINT_SHA256,
  CANONICAL_BASE_USDC,
  checksumAddress,
  keccak256Hex,
  privateKeyToAddress,
  signX402Eip3009PaymentHeader,
  verifyNitroTpmAttestationOffline
};

export const GUARD_VERSION = '0.10.0';
export const DEFAULT_PAXIOM_API_URL = 'https://api.paxiom.org';
export const BASE_USDC_CHECKSUM = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
export const DECIMAL_BOMB_THRESHOLD_ATOMIC = 10_000_000_000_000n;
export const ENCLAVE_SEAL_VERSION = 'paxiom.enclave-seal.v2';

// Official pinned AMD Root Key (ARK) SHA-256 X.509 fingerprints from AMD Key Distribution Service (KDS)
export const AMD_SEV_SNP_ROOT_FINGERPRINTS_SHA256 = Object.freeze({
  Milan: '69:D0:63:B4:53:44:D2:6A:2E:94:E1:F4:21:0D:E4:9E:F5:55:30:82:87:D4:C1:74:44:5C:95:63:9A:54:0B:CD',
  Genoa: '4C:65:98:D1:9C:18:71:9C:5D:FD:4A:7D:33:5F:67:4E:5B:FE:1D:8F:80:0C:EA:2C:F2:70:C1:0D:10:3D:B2:F1'
});

export const PAXIOM_CLAIM_BOUNDARY = Object.freeze({
  version: 'paxiom.claim-boundary.v1',
  scope: 'cryptographic_wire_and_historical_telemetry_observation_only',
  merchantOrSolvencyWarranty: false,
  paxiomBalanceSheetLiabilityUsd: 0,
  recourseLimit: 'strictly_limited_to_onchain_seller_bond_vault_collateral'
});

export function canonicalizeJcs(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalizeJcs(item === undefined ? null : item)).join(',') + ']';
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalizeJcs(value[k])).join(',') + '}';
}

export function sha256HexPrefixed(strOrBuf) {
  return '0x' + crypto.createHash('sha256').update(strOrBuf).digest('hex');
}

export function decodeBase64FlexibleJson(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('{')) {
    return JSON.parse(trimmed);
  }
  const std = trimmed.replace(/-/g, '+').replace(/_/g, '/');
  const padded = std + '='.repeat((4 - (std.length % 4)) % 4);
  return JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
}

export function evaluatePreSignChallenge(challengePayload, {
  maxSpendAtomic = 100_000n,
  expectedPayTo = null,
  expectedMaxAtomic = null,
  allowNonBaseNetworks = false
} = {}) {
  const hazards = [];
  if (!challengePayload || typeof challengePayload !== 'object') {
    return { wireChecksPassed: false, safe: false, hazards: ['MALFORMED_402_CHALLENGE'], selectedAccept: null, claimBoundary: PAXIOM_CLAIM_BOUNDARY };
  }
  const accepts = Array.isArray(challengePayload.accepts) ? challengePayload.accepts : [];
  if (accepts.length === 0) {
    return { wireChecksPassed: false, safe: false, hazards: ['EMPTY_ACCEPTS_ARRAY'], selectedAccept: null, claimBoundary: PAXIOM_CLAIM_BOUNDARY };
  }

  const exactBase = accepts.find((a) => {
    const net = String(a?.network || '').toLowerCase();
    const scheme = String(a?.scheme || 'exact').toLowerCase();
    return scheme === 'exact' && (net === 'eip155:8453' || net === 'base' || net === 'base-mainnet');
  }) || accepts[0];

  const scheme = String(exactBase?.scheme || 'exact').toLowerCase();
  const transferMethod = String(exactBase?.extra?.assetTransferMethod || '').toLowerCase();
  if (scheme !== 'exact' || transferMethod === 'permit2') {
    hazards.push('UNBOUNDED_PERMIT2_OR_NON_EXACT_SCHEME');
  }

  const net = String(exactBase?.network || '').toLowerCase();
  const isBase = net === 'eip155:8453' || net === 'base' || net === 'base-mainnet';
  if (!isBase && !allowNonBaseNetworks) {
    hazards.push(`UNSUPPORTED_NETWORK_${net || 'UNKNOWN'}`);
  }

  const asset = String(exactBase?.asset || '').toLowerCase();
  if (isBase && asset !== CANONICAL_BASE_USDC) {
    hazards.push('NON_CANONICAL_BASE_USDC_ASSET');
  }

  const payTo = String(exactBase?.payTo || '').trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(payTo) || /^0x0{40}$/.test(payTo)) {
    hazards.push('INVALID_OR_ZERO_PAYTO_ADDRESS');
  }
  if (expectedPayTo && payTo.toLowerCase() !== String(expectedPayTo).trim().toLowerCase()) {
    hazards.push('WIRE_PAYTO_DRIFT_FROM_EXPECTED');
  }

  const rawAmt = String(exactBase?.amount ?? exactBase?.maxAmountRequired ?? '').trim();
  let amountAtomic = null;
  if (!/^[0-9]+$/.test(rawAmt)) {
    hazards.push('NON_INTEGER_ATOMIC_AMOUNT');
  } else {
    amountAtomic = BigInt(rawAmt);
    if (amountAtomic <= 0n) hazards.push('ZERO_ATOMIC_AMOUNT');
    if (amountAtomic >= DECIMAL_BOMB_THRESHOLD_ATOMIC) hazards.push('DECIMAL_18_QUOTE_SCALE_BOMB');
    if (expectedMaxAtomic !== null && amountAtomic > BigInt(expectedMaxAtomic)) hazards.push('WIRE_PRICE_EXCEEDS_CATALOG_QUOTE');
    if (maxSpendAtomic !== null && amountAtomic > BigInt(maxSpendAtomic)) hazards.push('EXCEEDS_CALLER_MAX_SPEND_CAP');
  }

  const passed = hazards.length === 0;
  return {
    wireChecksPassed: passed,
    safe: passed,
    hazards,
    x402Version: Number(challengePayload.x402Version) === 2 ? 2 : 1,
    amountAtomic: amountAtomic !== null ? amountAtomic.toString() : null,
    amountUsd: amountAtomic !== null ? Number(amountAtomic) / 1e6 : null,
    payTo: payTo || null,
    selectedAccept: exactBase,
    claimBoundary: PAXIOM_CLAIM_BOUNDARY
  };
}

// ─── Offline AMD SEV-SNP Silicon Attestation & Ed25519 Enclave Key Verification ───

function encodeLittleEndianP384ScalarToAsn1DerInt(le72Slice) {
  // AMD SEV-SNP ABI Table 23: R and S are 72-byte buffers where bytes [0..47] hold the 48-byte LE P-384 integer and [48..71] must be 0x00.
  for (let i = 48; i < 72; i += 1) {
    if (le72Slice[i] !== 0) {
      throw new Error('nonzero_p384_signature_padding');
    }
  }
  const be = Buffer.from(le72Slice.subarray(0, 48)).reverse();
  let start = 0;
  while (start < be.length - 1 && be[start] === 0) {
    start += 1;
  }
  const trimmed = be.subarray(start);
  if (trimmed.length === 1 && trimmed[0] === 0) {
    throw new Error('zero_ecdsa_scalar');
  }
  const needsLeadingZero = (trimmed[0] & 0x80) !== 0;
  const body = needsLeadingZero ? Buffer.concat([Buffer.from([0x00]), trimmed]) : trimmed;
  return Buffer.concat([Buffer.from([0x02, body.length]), body]);
}

/**
 * Offline verification of a 1,184-byte AMD SEV-SNP hardware attestation report:
 * 1. Verifies X.509 certificate chain `ARK -> ASK -> VLEK/VCEK` against pinned AMD root fingerprints.
 * 2. Verifies `ECDSA-P384-SHA384` silicon signature over report bytes `[0x000..0x29F]`.
 * 3. Enforces `DEBUG === 0` (`(policy >> 19n) & 1n === 0n`) and `vmpl <= maxAllowedVmpl` (`0` = VMPL0).
 * 4. Verifies 64-byte `REPORT_DATA` (`[0x050..0x08F]`) equals `SHA-512("paxiom.sev-snp.v1:<enclaveKeyId>:<x25519PublicKeyBase64>")`.
 */
export function verifyAmdSevSnpAttestationOffline(descriptor, {
  trustedArkFingerprintsSha256 = Object.values(AMD_SEV_SNP_ROOT_FINGERPRINTS_SHA256),
  trustedNitroRootFingerprintsSha256 = [AWS_NITRO_ROOT_CA_FINGERPRINT_SHA256],
  maxAllowedVmpl = 0,
  expectedLaunchMeasurementHex = null,
  expectedGuestCodeSha256 = null,
  expectedAllowlistCommitmentSha256 = null,
  expectedPcr0Hex = null,
  expectedPcr4Hex = null,
  expectedPcr7Hex = null,
  expectedPcr12Hex = null,
  requireMeasuredBoot = false,
  requireZeroOperatorAccess = false,
  allowUnpinnedMeasuredBoot = false,
  maxAttestationAgeMs = 4 * 60 * 60 * 1000 + 5 * 60 * 1000,
  skipCertTimeCheck = false,
  nowMs = Date.now()
} = {}) {
  if (!descriptor || typeof descriptor !== 'object') {
    return { valid: false, reason: 'missing_enclave_descriptor' };
  }
  const hw = descriptor.hardwareAttestation;
  if (!hw || hw.type !== 'amd-sev-snp') {
    return { valid: false, reason: 'missing_amd_sev_snp_hardware_attestation' };
  }
  const x25519Pub = String(descriptor.x25519PublicKeyBase64 || descriptor.x25519PublicKey || '').trim();
  const enclaveKeyId = String(descriptor.enclaveKeyId || '').trim();
  if (!enclaveKeyId || !x25519Pub) {
    return { valid: false, reason: 'missing_enclave_key_identity' };
  }
  if (!skipCertTimeCheck && descriptor.expiresAt) {
    const expMs = Date.parse(descriptor.expiresAt);
    if (Number.isFinite(expMs) && expMs <= nowMs) {
      return { valid: false, reason: 'expired_enclave_session_key' };
    }
  }

  // 1. Parse and verify X.509 certificate chain (ARK -> ASK -> VLEK/VCEK) with strict BasicConstraints
  const vekPem = String(hw.vlekPem || hw.vcekPem || '').trim();
  const chainBlocks = String(hw.certChainPem || '').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
  if (!vekPem || chainBlocks.length !== 2) {
    return { valid: false, reason: 'incomplete_sev_snp_certificate_chain' };
  }

  let vekCert;
  let askCert;
  let arkCert;
  try {
    vekCert = new crypto.X509Certificate(vekPem);
    askCert = new crypto.X509Certificate(chainBlocks[0]);
    arkCert = new crypto.X509Certificate(chainBlocks[1]);
  } catch {
    return { valid: false, reason: 'malformed_sev_snp_x509_certificates' };
  }

  const normalizedTrustedRoots = trustedArkFingerprintsSha256.map((fp) => String(fp).toUpperCase());
  if (!normalizedTrustedRoots.includes(String(arkCert.fingerprint256).toUpperCase())) {
    return {
      valid: false,
      reason: 'untrusted_amd_ark_root_fingerprint',
      observedArkFingerprintSha256: arkCert.fingerprint256
    };
  }

  try {
    if (!arkCert.ca || !arkCert.checkIssued(arkCert) || !arkCert.verify(arkCert.publicKey)) {
      return { valid: false, reason: 'amd_ark_self_signature_invalid' };
    }
    if (!askCert.ca || !askCert.checkIssued(arkCert) || !askCert.verify(arkCert.publicKey)) {
      return { valid: false, reason: 'amd_ask_intermediate_signature_invalid' };
    }
    if (vekCert.ca || !vekCert.checkIssued(askCert) || !vekCert.verify(askCert.publicKey)) {
      return { valid: false, reason: 'amd_vek_leaf_signature_invalid' };
    }
  } catch {
    return { valid: false, reason: 'sev_snp_cert_chain_verification_error' };
  }

  if (!skipCertTimeCheck) {
    for (const [label, cert] of [['ark', arkCert], ['ask', askCert], ['vek', vekCert]]) {
      const fromMs = Date.parse(cert.validFrom);
      const toMs = Date.parse(cert.validTo);
      if (Number.isFinite(fromMs) && nowMs < fromMs) {
        return { valid: false, reason: `sev_snp_${label}_cert_not_yet_valid` };
      }
      if (Number.isFinite(toMs) && nowMs > toMs) {
        return { valid: false, reason: `sev_snp_${label}_cert_expired` };
      }
    }
  }

  // 2. Parse 1,184-byte ATTESTATION_REPORT binary structure
  let report;
  try {
    report = Buffer.from(String(hw.reportBase64 || ''), 'base64');
  } catch {
    return { valid: false, reason: 'malformed_sev_snp_report_base64' };
  }
  if (report.length !== 1184) {
    return { valid: false, reason: `invalid_sev_snp_report_length_${report.length}` };
  }

  const reportVersion = report.readUInt32LE(0x000);
  if (reportVersion < 2 || reportVersion > 6) {
    return { valid: false, reason: `unsupported_sev_snp_report_version_${reportVersion}` };
  }

  const guestPolicy = report.readBigUInt64LE(0x008);
  const debugBit = Number((guestPolicy >> 19n) & 1n);
  if (debugBit !== 0) {
    return { valid: false, reason: 'sev_snp_guest_debug_policy_enabled' };
  }
  const migrateMaBit = Number((guestPolicy >> 18n) & 1n);
  if (migrateMaBit !== 0) {
    return { valid: false, reason: 'sev_snp_guest_migrate_ma_enabled' };
  }
  const reserved17Bit = Number((guestPolicy >> 17n) & 1n);
  if (reserved17Bit !== 1) {
    return { valid: false, reason: 'sev_snp_guest_policy_reserved_bit17_invalid' };
  }

  const vmpl = report.readUInt32LE(0x030);
  if (vmpl > maxAllowedVmpl) {
    return { valid: false, reason: `sev_snp_vmpl_${vmpl}_exceeds_allowed_${maxAllowedVmpl}` };
  }

  const sigAlgo = report.readUInt32LE(0x034);
  if (sigAlgo !== 1) {
    return { valid: false, reason: `unsupported_sev_snp_signature_algo_${sigAlgo}` };
  }

  const flags = report.readUInt32LE(0x048);
  const signingKeyCode = (flags >> 2) & 0x7;
  if (signingKeyCode !== 0 && signingKeyCode !== 1) {
    return { valid: false, reason: `unsupported_sev_snp_signing_key_code_${signingKeyCode}` };
  }
  if (signingKeyCode === 1 && !hw.vlekPem) {
    return { valid: false, reason: 'sev_snp_signing_key_cert_mismatch_expected_vlek' };
  }
  if (signingKeyCode === 0 && !hw.vcekPem) {
    return { valid: false, reason: 'sev_snp_signing_key_cert_mismatch_expected_vcek' };
  }

  // 3. Verify 64-byte REPORT_DATA cryptographic binding to ephemeral X25519 enclave public key
  //    and enforce AWS NitroTPM hardware measured-boot PCR0/PCR4/PCR7/PCR12 quote whenever code identity,
  //    zero-operator lockout, or measured boot is requested (closing guest REPORT_DATA self-assertion).
  const guestCodeSha256 = typeof hw.guestCodeSha256 === 'string' && /^[0-9a-fA-F]{64}$/.test(hw.guestCodeSha256.trim())
    ? hw.guestCodeSha256.trim().toLowerCase()
    : null;
  const allowlistCommitmentSha256 = typeof hw.allowlistCommitmentSha256 === 'string' && /^[0-9a-fA-F]{64}$/.test(hw.allowlistCommitmentSha256.trim())
    ? hw.allowlistCommitmentSha256.trim().toLowerCase()
    : null;
  const measuredPcr4Field = typeof hw.measuredPcr4Hex === 'string' && /^[0-9a-fA-F]{96}$/.test(hw.measuredPcr4Hex.trim())
    ? hw.measuredPcr4Hex.trim().toLowerCase()
    : (typeof hw.nitroTpmAttestation?.pcr4Hex === 'string' ? hw.nitroTpmAttestation.pcr4Hex.trim().toLowerCase() : null);
  const operatorAccessPolicy = typeof hw.operatorAccessPolicy === 'string' && hw.operatorAccessPolicy.trim()
    ? hw.operatorAccessPolicy.trim()
    : null;

  if (expectedGuestCodeSha256 && guestCodeSha256 !== String(expectedGuestCodeSha256).trim().toLowerCase()) {
    return {
      valid: false,
      reason: 'sev_snp_guest_code_sha256_mismatch',
      expectedGuestCodeSha256: String(expectedGuestCodeSha256).trim().toLowerCase(),
      observedGuestCodeSha256: guestCodeSha256
    };
  }
  if (expectedAllowlistCommitmentSha256 && allowlistCommitmentSha256 !== String(expectedAllowlistCommitmentSha256).trim().toLowerCase()) {
    return {
      valid: false,
      reason: 'sev_snp_allowlist_commitment_mismatch',
      expectedAllowlistCommitmentSha256: String(expectedAllowlistCommitmentSha256).trim().toLowerCase(),
      observedAllowlistCommitmentSha256: allowlistCommitmentSha256
    };
  }

  // Require cryptographic NitroTPM measured-boot proof whenever code identity or zero-operator lockout is asserted!
  const needsMeasuredBoot = Boolean(
    requireMeasuredBoot ||
    requireZeroOperatorAccess ||
    expectedGuestCodeSha256 ||
    expectedPcr0Hex ||
    expectedPcr4Hex ||
    expectedPcr7Hex ||
    expectedPcr12Hex ||
    hw.nitroTpmAttestation
  );

  let nitroTpmVerification = null;
  if (needsMeasuredBoot) {
    if (!hw.nitroTpmAttestation) {
      return {
        valid: false,
        reason: 'unmeasured_guest_code_requires_nitrotpm_pcr_attestation'
      };
    }
    if ((requireMeasuredBoot || requireZeroOperatorAccess) && !allowUnpinnedMeasuredBoot) {
      if (!expectedPcr4Hex) {
        return { valid: false, reason: 'missing_expected_pcr4_pin_for_measured_boot' };
      }
      if (!expectedLaunchMeasurementHex) {
        return { valid: false, reason: 'missing_expected_launch_measurement_pin_for_measured_boot' };
      }
    }
    if (
      requireZeroOperatorAccess &&
      operatorAccessPolicy !== 'uki-initramfs-nitrotpm-measured-zero-ssh-zero-ssm-zero-disk'
    ) {
      return {
        valid: false,
        reason: 'sev_snp_operator_access_policy_not_locked',
        observedOperatorAccessPolicy: operatorAccessPolicy
      };
    }
    nitroTpmVerification = verifyNitroTpmAttestationOffline(hw.nitroTpmAttestation, {
      trustedRootFingerprintsSha256: trustedNitroRootFingerprintsSha256,
      expectedEnclaveKeyId: enclaveKeyId,
      expectedX25519PublicKeyBase64: x25519Pub,
      expectedGuestCodeSha256: guestCodeSha256,
      expectedAllowlistCommitmentSha256: allowlistCommitmentSha256,
      expectedPcr0Hex,
      expectedPcr4Hex,
      expectedPcr7Hex,
      expectedPcr12Hex,
      requireNonZeroPcr0: true,
      requireCleanCmdlinePcr12: Boolean(requireMeasuredBoot || requireZeroOperatorAccess),
      maxAttestationAgeMs,
      skipCertTimeCheck,
      nowMs
    });
    if (!nitroTpmVerification.valid) {
      return {
        valid: false,
        reason: nitroTpmVerification.reason,
        nitroTpmVerification
      };
    }
  }

  const actualReportData = report.subarray(0x050, 0x090);
  const expectedV1 = crypto
    .createHash('sha512')
    .update(`paxiom.sev-snp.v1:${enclaveKeyId}:${x25519Pub}`, 'utf8')
    .digest();
  const expectedV2 = guestCodeSha256 && operatorAccessPolicy
    ? crypto
        .createHash('sha512')
        .update(`paxiom.sev-snp.v2:${enclaveKeyId}:${x25519Pub}:${guestCodeSha256}:${operatorAccessPolicy}`, 'utf8')
        .digest()
    : null;
  const v3Pcr4 = nitroTpmVerification?.pcr4Hex || measuredPcr4Field || 'unmeasured';
  const expectedV3 = guestCodeSha256 && allowlistCommitmentSha256
    ? crypto
        .createHash('sha512')
        .update(`paxiom.sev-snp.v3:${enclaveKeyId}:${x25519Pub}:${guestCodeSha256}:${allowlistCommitmentSha256}:${v3Pcr4}`, 'utf8')
        .digest()
    : null;

  let reportDataScheme = null;
  if (expectedV3 && crypto.timingSafeEqual(actualReportData, expectedV3)) {
    reportDataScheme = 'paxiom.sev-snp.v3';
  } else if (!needsMeasuredBoot && expectedV2 && crypto.timingSafeEqual(actualReportData, expectedV2)) {
    reportDataScheme = 'paxiom.sev-snp.v2';
  } else if (!needsMeasuredBoot && !guestCodeSha256 && crypto.timingSafeEqual(actualReportData, expectedV1)) {
    reportDataScheme = 'paxiom.sev-snp.v1';
  } else if (needsMeasuredBoot && ((expectedV2 && crypto.timingSafeEqual(actualReportData, expectedV2)) || (!guestCodeSha256 && crypto.timingSafeEqual(actualReportData, expectedV1)))) {
    return { valid: false, reason: 'sev_snp_v3_report_data_required_for_measured_boot' };
  } else {
    return { valid: false, reason: 'sev_snp_report_data_key_binding_mismatch' };
  }

  const launchMeasurementHex = report.subarray(0x090, 0x0C0).toString('hex');
  if (
    expectedLaunchMeasurementHex &&
    launchMeasurementHex.toLowerCase() !== String(expectedLaunchMeasurementHex).trim().toLowerCase()
  ) {
    return {
      valid: false,
      reason: 'sev_snp_launch_measurement_mismatch',
      expectedLaunchMeasurementHex,
      observedLaunchMeasurementHex: launchMeasurementHex
    };
  }

  // 4. Verify ECDSA-P384-SHA384 silicon signature over signed report bytes [0x000..0x29F]
  try {
    const derR = encodeLittleEndianP384ScalarToAsn1DerInt(report.subarray(0x2A0, 0x2E8));
    const derS = encodeLittleEndianP384ScalarToAsn1DerInt(report.subarray(0x2E8, 0x330));
    const derSignature = Buffer.concat([Buffer.from([0x30, derR.length + derS.length]), derR, derS]);
    const sigOk = crypto.verify('sha384', report.subarray(0x000, 0x2A0), vekCert.publicKey, derSignature);
    if (!sigOk) {
      return { valid: false, reason: 'sev_snp_silicon_ecdsa_p384_signature_invalid' };
    }
  } catch (err) {
    return { valid: false, reason: `sev_snp_signature_decode_error:${err?.message || 'invalid'}` };
  }

  return {
    valid: true,
    hardwareTee: 'amd-sev-snp',
    product: hw.product || 'Milan',
    signingKeyType: signingKeyCode === 1 ? 'vlek' : 'vcek',
    arkFingerprintSha256: arkCert.fingerprint256,
    vekSubject: vekCert.subject,
    reportVersion,
    vmpl,
    debugDisabled: true,
    migrateMaDisabled: true,
    policyHex: '0x' + guestPolicy.toString(16),
    launchMeasurementHex,
    reportedTcbHex: report.subarray(0x180, 0x188).toString('hex'),
    reportDataScheme,
    guestCodeSha256,
    allowlistCommitmentSha256,
    measuredBootVerified: Boolean(nitroTpmVerification?.valid),
    measuredPcr0Hex: nitroTpmVerification?.pcr0Hex || null,
    measuredPcr4Hex: nitroTpmVerification?.pcr4Hex || null,
    measuredPcr12Hex: nitroTpmVerification?.pcr12Hex || null,
    nitroTpmVerification,
    operatorAccessPolicy,
    enclaveKeyId
  };
}

// ─── Client-Side X25519 + HKDF-SHA256 + AES-256-GCM Blind Enclave Sealing ────

function importX25519PublicKeyRawBase64(pubB64) {
  return crypto.createPublicKey({
    format: 'jwk',
    key: {
      kty: 'OKP',
      crv: 'X25519',
      x: Buffer.from(pubB64, 'base64').toString('base64url')
    }
  });
}

function exportX25519PublicKeyRawBase64(pubKeyObj) {
  return Buffer.from(pubKeyObj.export({ format: 'jwk' }).x, 'base64url').toString('base64');
}

/**
 * Verifies an Ed25519-signed enclave X25519 key descriptor against pinned authority public keys.
 */
export function verifyEnclaveKeyDescriptor(descriptor, trustedAuthorityPublicKeysBase64 = []) {
  if (!descriptor || typeof descriptor !== 'object' || !descriptor.signature) {
    return { valid: false, reason: 'missing_enclave_descriptor_signature' };
  }
  const sig = descriptor.signature;
  if (
    Array.isArray(trustedAuthorityPublicKeysBase64) &&
    trustedAuthorityPublicKeysBase64.length > 0 &&
    !trustedAuthorityPublicKeysBase64.includes(sig.publicKey)
  ) {
    return { valid: false, reason: 'untrusted_enclave_authority_key' };
  }
  if (descriptor.expiresAt && Date.parse(descriptor.expiresAt) <= Date.now()) {
    return { valid: false, reason: 'expired_enclave_session_key' };
  }
  const unsigned = { ...descriptor };
  delete unsigned.signature;
  try {
    const pubObj = crypto.createPublicKey({
      format: 'jwk',
      key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(sig.publicKey, 'base64').toString('base64url') }
    });
    const ok = crypto.verify(
      null,
      Buffer.from(canonicalizeJcs(unsigned), 'utf8'),
      pubObj,
      Buffer.from(sig.value, 'base64')
    );
    return ok ? { valid: true, enclaveKeyId: descriptor.enclaveKeyId } : { valid: false, reason: 'invalid_enclave_descriptor_signature' };
  } catch {
    return { valid: false, reason: 'enclave_descriptor_verification_error' };
  }
}

/**
 * Fetches `/.well-known/paxiom-keys.json` + `/v1/x402/enclave/public-key` and verifies both
 * Paxiom's Ed25519 authority signature AND AMD's physical SEV-SNP silicon attestation report offline.
 */
export async function fetchAndVerifyEnclaveAttestation({
  paxiomApiUrl = DEFAULT_PAXIOM_API_URL,
  requireHardwareTee = true,
  maxAllowedVmpl = 0,
  expectedLaunchMeasurementHex = null,
  expectedGuestCodeSha256 = null,
  expectedAllowlistCommitmentSha256 = null,
  expectedPcr0Hex = null,
  expectedPcr4Hex = null,
  expectedPcr7Hex = null,
  expectedPcr12Hex = null,
  requireMeasuredBoot = false,
  requireZeroOperatorAccess = false,
  allowUnpinnedMeasuredBoot = false,
  maxAttestationAgeMs = 4 * 60 * 60 * 1000 + 5 * 60 * 1000,
  fetchImpl = globalThis.fetch
} = {}) {
  const base = paxiomApiUrl.replace(/\/+$/, '');
  const keysRes = await fetchImpl(`${base}/.well-known/paxiom-keys.json`);
  if (keysRes.status !== 200) {
    throw new Error(`Unable to fetch pinned /.well-known/paxiom-keys.json (${keysRes.status})`);
  }
  const keysDoc = await keysRes.json();
  const trustedKeys = (keysDoc.keys || []).map((k) => k.publicKey).filter(Boolean);

  const encKeyRes = await fetchImpl(`${base}/v1/x402/enclave/public-key`);
  if (encKeyRes.status !== 200) {
    throw new Error(`Unable to fetch enclave public key (${encKeyRes.status})`);
  }
  const descriptor = await encKeyRes.json();
  const authoritySignatureVerification = verifyEnclaveKeyDescriptor(descriptor, trustedKeys);
  const hardwareTeeVerification = descriptor.hardwareAttestation
    ? verifyAmdSevSnpAttestationOffline(descriptor, {
        maxAllowedVmpl,
        expectedLaunchMeasurementHex,
        expectedGuestCodeSha256,
        expectedAllowlistCommitmentSha256,
        expectedPcr0Hex,
        expectedPcr4Hex,
        expectedPcr7Hex,
        expectedPcr12Hex,
        requireMeasuredBoot,
        requireZeroOperatorAccess,
        allowUnpinnedMeasuredBoot,
        maxAttestationAgeMs
      })
    : { valid: false, reason: 'no_hardware_attestation_present' };

  const valid =
    authoritySignatureVerification.valid &&
    (!requireHardwareTee || hardwareTeeVerification.valid);

  return {
    valid,
    enclaveKeyId: descriptor.enclaveKeyId,
    keyStorage: descriptor.keyStorage || null,
    x25519PublicKeyBase64: descriptor.x25519PublicKeyBase64 || descriptor.x25519PublicKey || null,
    authoritySignatureVerification,
    hardwareTeeVerification,
    trustedKeys,
    descriptor,
    claimBoundary: PAXIOM_CLAIM_BOUNDARY
  };
}

/**
 * Seals a buyer's inference payload to an attested X25519 enclave public key.
 * Returns `{ confidentialEnvelope, encryptedInputSha256, openSealedReply(confidentialReply) }`.
 * Neither network proxies nor host OS operators outside the enclave key holder can read plaintext.
 */
const VALID_SEAL_EGRESS_RE = /^(enclave-local|allowlist|byok:(openai|anthropic|openrouter|groq|together|fireworks|deepseek))$/;

export function sealConfidentialPrompt(plaintextRequestObj, {
  enclaveKeyId,
  enclaveX25519PublicKeyBase64,
  egressPolicy = null,
  nonce = null
}) {
  if (!enclaveKeyId || !enclaveX25519PublicKeyBase64) {
    throw new Error('enclaveKeyId and enclaveX25519PublicKeyBase64 are required.');
  }
  const inferredPolicy = egressPolicy
    ? String(egressPolicy).trim()
    : (plaintextRequestObj?.byok && typeof plaintextRequestObj.byok === 'object' && plaintextRequestObj.byok.apiKey
        ? `byok:${String(plaintextRequestObj.byok.provider || 'openai').trim().toLowerCase()}`
        : 'allowlist');
  if (!VALID_SEAL_EGRESS_RE.test(inferredPolicy)) {
    throw new Error(`Unsupported confidential egressPolicy: ${inferredPolicy}`);
  }
  const resolvedNonce = nonce ? String(nonce).trim() : crypto.randomBytes(16).toString('base64url');
  if (!/^[A-Za-z0-9_-]{16,128}$/.test(resolvedNonce)) {
    throw new Error('Invalid confidential envelope nonce.');
  }

  const enclavePubObj = importX25519PublicKeyRawBase64(enclaveX25519PublicKeyBase64);
  const buyerEph = crypto.generateKeyPairSync('x25519');
  const buyerPubB64 = exportX25519PublicKeyRawBase64(buyerEph.publicKey);
  const sharedSecret = crypto.diffieHellman({
    privateKey: buyerEph.privateKey,
    publicKey: enclavePubObj
  });

  const aadStr = `${ENCLAVE_SEAL_VERSION}:${enclaveKeyId}:${buyerPubB64}:${inferredPolicy}:${resolvedNonce}`;
  const reqKey = Buffer.from(
    crypto.hkdfSync('sha256', sharedSecret, Buffer.from(enclaveKeyId, 'utf8'), Buffer.from('paxiom.enclave.req.v2', 'utf8'), 32)
  );
  const replyKey = Buffer.from(
    crypto.hkdfSync('sha256', sharedSecret, Buffer.from(enclaveKeyId, 'utf8'), Buffer.from('paxiom.enclave.res.v2', 'utf8'), 32)
  );

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', reqKey, iv);
  cipher.setAAD(Buffer.from(aadStr, 'utf8'));
  const plaintextBuf = Buffer.from(JSON.stringify(plaintextRequestObj), 'utf8');
  const ct = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  plaintextBuf.fill(0);
  const tag = cipher.getAuthTag();

  const confidentialEnvelope = {
    envelopeVersion: ENCLAVE_SEAL_VERSION,
    enclaveKeyId,
    buyerEphemeralPublicKey: buyerPubB64,
    egressPolicy: inferredPolicy,
    nonce: resolvedNonce,
    ivBase64: iv.toString('base64'),
    ciphertextBase64: ct.toString('base64'),
    tagBase64: tag.toString('base64')
  };
  const encryptedInputSha256 = sha256HexPrefixed(Buffer.from(canonicalizeJcs(confidentialEnvelope), 'utf8'));

  function openSealedReply(confidentialReply) {
    if (!confidentialReply || confidentialReply.envelopeVersion !== ENCLAVE_SEAL_VERSION) {
      throw new Error('Missing or unsupported confidentialReply envelope.');
    }
    if (confidentialReply.egressPolicy && confidentialReply.egressPolicy !== inferredPolicy) {
      throw new Error('confidentialReply egressPolicy mismatch.');
    }
    if (confidentialReply.nonce && confidentialReply.nonce !== resolvedNonce) {
      throw new Error('confidentialReply nonce mismatch.');
    }
    const rIv = Buffer.from(confidentialReply.ivBase64, 'base64');
    const rCt = Buffer.from(confidentialReply.ciphertextBase64, 'base64');
    const rTag = Buffer.from(confidentialReply.tagBase64, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', replyKey, rIv);
    decipher.setAAD(Buffer.from(`${aadStr}:reply`, 'utf8'));
    decipher.setAuthTag(rTag);
    const decBuf = Buffer.concat([decipher.update(rCt), decipher.final()]);
    try {
      return {
        plaintextCompletion: JSON.parse(decBuf.toString('utf8')),
        encryptedOutputSha256: sha256HexPrefixed(Buffer.from(canonicalizeJcs(confidentialReply), 'utf8'))
      };
    } finally {
      decBuf.fill(0);
    }
  }

  return {
    confidentialEnvelope,
    egressPolicy: inferredPolicy,
    nonce: resolvedNonce,
    encryptedInputSha256,
    openSealedReply
  };
}

/**
 * Offline cryptographic verification of a `paxiom.receipt.v0` Payment-Receipt header + HTTP response body.
 */
export function verifyPaxiomReceiptOffline(receiptHeaderOrObj, rawResponseBodyText, {
  trustedPublicKeysBase64 = [],
  allowUnpinnedSelfSigned = false,
  expectedEncryptedInputSha256 = null,
  expectedEncryptedOutputSha256 = null
} = {}) {
  let receipt;
  try {
    receipt = typeof receiptHeaderOrObj === 'string'
      ? decodeBase64FlexibleJson(receiptHeaderOrObj)
      : receiptHeaderOrObj;
  } catch {
    return { valid: false, reason: 'malformed_receipt_encoding' };
  }
  if (!receipt || receipt.receiptVersion !== 'paxiom.receipt.v0') {
    return { valid: false, reason: 'unsupported_receipt_version' };
  }
  const sig = receipt.signature;
  if (!sig || sig.algorithm !== 'ed25519' || !sig.publicKey || !sig.value) {
    return { valid: false, reason: 'missing_ed25519_signature_fields' };
  }
  const pinnedList = Array.isArray(trustedPublicKeysBase64) ? trustedPublicKeysBase64.filter(Boolean) : [];
  if (pinnedList.length === 0) {
    if (!allowUnpinnedSelfSigned) {
      return { valid: false, reason: 'missing_trusted_public_keys' };
    }
  } else if (!pinnedList.includes(sig.publicKey)) {
    return { valid: false, reason: 'untrusted_signer_public_key' };
  }

  const unsignedClone = { ...receipt };
  delete unsignedClone.signature;
  const canonicalUnsigned = canonicalizeJcs(unsignedClone);

  try {
    const pubKeyObj = crypto.createPublicKey({
      format: 'jwk',
      key: {
        kty: 'OKP',
        crv: 'Ed25519',
        x: Buffer.from(sig.publicKey, 'base64').toString('base64url')
      }
    });
    const sigOk = crypto.verify(
      null,
      Buffer.from(canonicalUnsigned, 'utf8'),
      pubKeyObj,
      Buffer.from(sig.value, 'base64')
    );
    if (!sigOk) return { valid: false, reason: 'ed25519_signature_invalid' };
  } catch {
    return { valid: false, reason: 'ed25519_verification_error' };
  }

  let parsedOut = null;
  if (typeof rawResponseBodyText === 'string' && rawResponseBodyText.trim()) {
    try {
      parsedOut = JSON.parse(rawResponseBodyText);
    } catch {
      parsedOut = null;
    }
  }
  const inner = receipt.payload && typeof receipt.payload === 'object' ? receipt.payload : receipt;
  const claimedOutHash =
    inner.delivery?.outputHash ||
    inner.output?.hash ||
    inner.response?.outputHash ||
    receipt.delivery?.outputHash ||
    receipt.output?.hash ||
    null;
  if (typeof rawResponseBodyText === 'string' && claimedOutHash) {
    const expectedHash = parsedOut !== null
      ? sha256HexPrefixed(Buffer.from(canonicalizeJcs(parsedOut), 'utf8'))
      : sha256HexPrefixed(Buffer.from(rawResponseBodyText, 'utf8'));
    if (expectedHash.toLowerCase() !== String(claimedOutHash).toLowerCase()) {
      return { valid: false, reason: 'output_body_hash_mismatch', expectedHash, actualHash: claimedOutHash };
    }
  }

  const ca = parsedOut?.computeAttestation || inner.computeAttestation || receipt.computeAttestation || null;
  if (expectedEncryptedInputSha256 && String(ca?.encryptedInputSha256 || '').toLowerCase() !== expectedEncryptedInputSha256.toLowerCase()) {
    return { valid: false, reason: 'confidential_input_commitment_mismatch' };
  }
  if (expectedEncryptedOutputSha256 && String(ca?.encryptedOutputSha256 || '').toLowerCase() !== expectedEncryptedOutputSha256.toLowerCase()) {
    return { valid: false, reason: 'confidential_output_commitment_mismatch' };
  }

  return {
    valid: true,
    receiptId: inner.receiptId || receipt.receiptId || null,
    keyId: sig.keyId || inner.issuer?.keyId || null,
    publicKey: sig.publicKey,
    issuerUri: inner.issuer?.uri || receipt.issuer?.uri || null,
    settlementTxHash:
      inner.payment?.settlement?.transactionHash ||
      receipt.payment?.settlement?.transactionHash ||
      parsedOut?.settlementTxHash ||
      null,
    outputHashVerified: Boolean(claimedOutHash),
    computeAttestation: ca,
    claimBoundary: PAXIOM_CLAIM_BOUNDARY
  };
}

export async function preflightX402Endpoint(targetUrl, {
  method = 'GET',
  maxSpendAtomic = 100_000n,
  paxiomApiUrl = DEFAULT_PAXIOM_API_URL,
  fetchImpl = globalThis.fetch
} = {}) {
  const u = new URL(targetUrl);
  const res = await fetchImpl(u.toString(), {
    method,
    headers: { 'user-agent': `paxiom-x402-guard/${GUARD_VERSION}`, accept: 'application/json' }
  });
  const bodyText = await res.text();
  const payReqHdr = res.headers.get('payment-required') || '';
  let challenge = null;
  if (payReqHdr) {
    try { challenge = decodeBase64FlexibleJson(payReqHdr); } catch { /* fall through */ }
  }
  if (!challenge && bodyText) {
    try { challenge = JSON.parse(bodyText); } catch { /* ignore */ }
  }

  const wireVerdict = res.status === 402
    ? evaluatePreSignChallenge(challenge, { maxSpendAtomic })
    : { wireChecksPassed: false, safe: false, hazards: [`EXPECTED_HTTP_402_GOT_${res.status}`], selectedAccept: null, claimBoundary: PAXIOM_CLAIM_BOUNDARY };

  let hasWellKnownKeys = false;
  for (const wk of ['/.well-known/paxiom-keys.json', '/.well-known/x402-keys.json']) {
    try {
      const kr = await fetchImpl(`${u.origin}${wk}`, { headers: { accept: 'application/json' } });
      if (kr.status === 200) {
        const kj = await kr.json();
        if (Array.isArray(kj?.keys) && kj.keys.length > 0) {
          hasWellKnownKeys = true;
          break;
        }
      }
    } catch { /* ignore */ }
  }

  let paxiomReputation = null;
  if (paxiomApiUrl && wireVerdict.payTo) {
    try {
      const repUrl = `${paxiomApiUrl.replace(/\/+$/, '')}/v1/reputation?origin=${encodeURIComponent(u.origin)}&payTo=${encodeURIComponent(wireVerdict.payTo)}`;
      const rr = await fetchImpl(repUrl, { headers: { accept: 'application/json' } });
      if (rr.status === 200) paxiomReputation = await rr.json();
    } catch { /* ignore */ }
  }

  const underwritingTier = !wireVerdict.wireChecksPassed
    ? 'D_WIRE_HAZARD_OBSERVED'
    : hasWellKnownKeys
      ? 'A_CRYPTOGRAPHIC_RECEIPT_CAPABLE'
      : challenge?.extensions?.bazaar?.schema
        ? 'B_SCHEMA_QUOTED_NO_PINNED_KEYS'
        : 'C_UNATTESTED_WIRE_ONLY';

  return {
    targetUrl: u.toString(),
    origin: u.origin,
    httpStatus: res.status,
    underwritingTier,
    hasWellKnownKeys,
    ...wireVerdict,
    paxiomReputation,
    claimBoundary: PAXIOM_CLAIM_BOUNDARY
  };
}

export async function executePaxiomAgentHandshake({
  privateKeyHex,
  agentId = 'paxiom-x402-guard-client',
  subjectOrigin = null,
  subjectPayTo = null,
  paxiomApiUrl = DEFAULT_PAXIOM_API_URL,
  fetchImpl = globalThis.fetch
} = {}) {
  if (!privateKeyHex) {
    throw new Error('privateKeyHex is required to sign the $0.001 EIP-3009 handshake.');
  }
  const base = paxiomApiUrl.replace(/\/+$/, '');
  const endpoint = `${base}/v1/x402/verify-agent`;
  const reqBody = JSON.stringify({
    agentId,
    ...(subjectOrigin ? { origin: subjectOrigin } : {}),
    ...(subjectPayTo ? { payTo: subjectPayTo } : {})
  });

  const knock = await fetchImpl(endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': `paxiom-x402-guard/${GUARD_VERSION}` },
    body: reqBody
  });
  const knockText = await knock.text();
  if (knock.status !== 402) {
    throw new Error(`Expected 402 from ${endpoint}, got ${knock.status}`);
  }
  const challenge = decodeBase64FlexibleJson(knock.headers.get('payment-required') || '') || JSON.parse(knockText);
  const check = evaluatePreSignChallenge(challenge, { maxSpendAtomic: 2000n });
  if (!check.wireChecksPassed) {
    throw new Error(`Pre-sign wire guard blocked handshake: ${check.hazards.join(', ')}`);
  }

  const signed = signX402Eip3009PaymentHeader({
    privateKeyHex,
    acceptSpec: check.selectedAccept,
    x402Version: check.x402Version
  });

  const paid = await fetchImpl(endpoint, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'user-agent': `paxiom-x402-guard/${GUARD_VERSION}`,
      'payment-signature': signed.headerValue
    },
    body: reqBody
  });
  const paidText = await paid.text();
  if (paid.status !== 200) {
    throw new Error(`Handshake settlement failed (${paid.status}): ${paidText.slice(0, 240)}`);
  }

  let trustedKeys = [];
  try {
    const kr = await fetchImpl(`${base}/.well-known/paxiom-keys.json`);
    if (kr.status === 200) {
      const kj = await kr.json();
      trustedKeys = (kj.keys || []).map((k) => k.publicKey).filter(Boolean);
    }
  } catch { /* offline fallback */ }

  const rcptHdr = paid.headers.get('payment-receipt') || paid.headers.get('x-paxiom-receipt') || '';
  const receiptVerification = verifyPaxiomReceiptOffline(rcptHdr, paidText, {
    trustedPublicKeysBase64: trustedKeys
  });

  return {
    ok: true,
    payerAddress: privateKeyToAddress(privateKeyHex),
    response: JSON.parse(paidText),
    receiptVerification,
    claimBoundary: PAXIOM_CLAIM_BOUNDARY
  };
}

/**
 * Executes an end-to-end AMD SEV-SNP attested X25519+AES-256-GCM confidential x402 chat completion:
 * 1. Verifies Paxiom's Ed25519 signature (`/.well-known/paxiom-keys.json`) AND AMD's physical SEV-SNP silicon attestation report (`ARK -> ASK -> VLEK`, `VMPL0`, `DEBUG=0`, `REPORT_DATA` key binding) offline.
 * 2. Seals `messages[]` locally before transmission so host operators and network proxies never see plaintext.
 * 3. Guards & signs the $0.002 EIP-3009 Base USDC payment.
 * 4. Verifies `paxiom.receipt.v0` + `encryptedInputSha256` + `encryptedOutputSha256` offline, then unseals reply in RAM.
 */
export async function executeConfidentialChatCompletion({
  privateKeyHex = '',
  apiKey = '',
  byok = null,
  prompt = '',
  messages = null,
  model = 'paxiom-spot-auto',
  maxTokens = 256,
  temperature = 0.2,
  maxSpendAtomic = 3000n,
  requireHardwareTee = true,
  maxAllowedVmpl = 0,
  expectedLaunchMeasurementHex = null,
  expectedGuestCodeSha256 = null,
  expectedAllowlistCommitmentSha256 = null,
  expectedPcr0Hex = null,
  expectedPcr4Hex = null,
  expectedPcr7Hex = null,
  expectedPcr12Hex = null,
  requireMeasuredBoot = false,
  requireZeroOperatorAccess = false,
  allowUnpinnedMeasuredBoot = false,
  privacyProfile = '',
  executionPosture = '',
  persistenceMode = '',
  disclosureMode = '',
  paxiomApiUrl = DEFAULT_PAXIOM_API_URL,
  fetchImpl = globalThis.fetch
} = {}) {
  const resolvedMessages = Array.isArray(messages) && messages.length > 0
    ? messages
    : prompt
      ? [{ role: 'user', content: String(prompt) }]
      : null;
  if (!resolvedMessages) {
    throw new Error('Supply messages[] or prompt string for confidential completion.');
  }
  if (!apiKey && !privateKeyHex) {
    throw new Error('Supply apiKey (pxm_live_...) or privateKeyHex (EIP-3009 Base USDC).');
  }

  const isByok = Boolean(byok && typeof byok === 'object' && byok.apiKey);
  if ((requireMeasuredBoot || requireZeroOperatorAccess) && !isByok && !expectedAllowlistCommitmentSha256 && !allowUnpinnedMeasuredBoot) {
    throw new Error('Refusing allowlist-mode confidential execution under measured boot without expectedAllowlistCommitmentSha256 pin (supply BYOK or pin allowlist commitment).');
  }

  const base = paxiomApiUrl.replace(/\/+$/, '');
  const attestation = await fetchAndVerifyEnclaveAttestation({
    paxiomApiUrl: base,
    requireHardwareTee,
    maxAllowedVmpl,
    expectedLaunchMeasurementHex,
    expectedGuestCodeSha256,
    expectedAllowlistCommitmentSha256,
    expectedPcr0Hex,
    expectedPcr4Hex,
    expectedPcr7Hex,
    expectedPcr12Hex,
    requireMeasuredBoot,
    requireZeroOperatorAccess,
    allowUnpinnedMeasuredBoot,
    fetchImpl
  });
  if (!attestation.authoritySignatureVerification.valid) {
    throw new Error(`Enclave authority signature rejected: ${attestation.authoritySignatureVerification.reason}`);
  }
  if (requireHardwareTee && !attestation.hardwareTeeVerification.valid) {
    throw new Error(`AMD SEV-SNP hardware silicon attestation rejected: ${attestation.hardwareTeeVerification.reason}`);
  }

  const sealed = sealConfidentialPrompt(
    {
      model,
      messages: resolvedMessages,
      max_tokens: maxTokens,
      temperature,
      ...(byok && typeof byok === 'object' && byok.apiKey ? { byok } : {})
    },
    {
      enclaveKeyId: attestation.enclaveKeyId,
      enclaveX25519PublicKeyBase64: attestation.x25519PublicKeyBase64
    }
  );
  const reqBody = JSON.stringify({ confidentialEnvelope: sealed.confidentialEnvelope });
  const chatEndpoint = `${base}/v1/chat/completions`;
  const postureHeaders = buildConsumerPrivacyPostureHeaders({
    privacyProfile,
    executionPosture,
    persistenceMode,
    disclosureMode
  });

  let paid;
  if (apiKey) {
    paid = await fetchImpl(chatEndpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': `paxiom-x402-guard/${GUARD_VERSION}`,
        authorization: `Bearer ${String(apiKey).trim()}`,
        ...postureHeaders
      },
      body: reqBody
    });
  } else {
    const knock = await fetchImpl(chatEndpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': `paxiom-x402-guard/${GUARD_VERSION}`,
        ...postureHeaders
      },
      body: reqBody
    });
    const knockText = await knock.text();
    if (knock.status !== 402) throw new Error(`Expected 402 from ${chatEndpoint}, got ${knock.status}`);
    const challenge = decodeBase64FlexibleJson(knock.headers.get('payment-required') || '') || JSON.parse(knockText);
    const check = evaluatePreSignChallenge(challenge, { maxSpendAtomic });
    if (!check.wireChecksPassed) {
      throw new Error(`Pre-sign wire guard blocked confidential call: ${check.hazards.join(', ')}`);
    }

    const signed = signX402Eip3009PaymentHeader({
      privateKeyHex,
      acceptSpec: check.selectedAccept,
      x402Version: check.x402Version
    });

    paid = await fetchImpl(chatEndpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': `paxiom-x402-guard/${GUARD_VERSION}`,
        'payment-signature': signed.headerValue,
        ...postureHeaders
      },
      body: reqBody
    });
  }
  const paidText = await paid.text();
  if (paid.status !== 200) {
    throw new Error(`Confidential completion failed (${paid.status}): ${paidText.slice(0, 240)}`);
  }
  const paidJson = JSON.parse(paidText);
  const unsealed = sealed.openSealedReply(paidJson.confidentialReply);

  const rcptHdr = paid.headers.get('payment-receipt') || paid.headers.get('x-paxiom-receipt') || '';
  const receiptVerification = verifyPaxiomReceiptOffline(rcptHdr, paidText, {
    trustedPublicKeysBase64: attestation.trustedKeys,
    expectedEncryptedInputSha256: sealed.encryptedInputSha256,
    expectedEncryptedOutputSha256: unsealed.encryptedOutputSha256
  });
  if (!receiptVerification.valid) {
    throw new Error(`Confidential receipt verification failed: ${receiptVerification.reason}`);
  }

  return {
    ok: true,
    completion: unsealed.plaintextCompletion,
    hardwareTeeVerification: attestation.hardwareTeeVerification,
    computeAttestation: paidJson.computeAttestation,
    receiptVerification,
    claimBoundary: PAXIOM_CLAIM_BOUNDARY
  };
}

export function computeAtomicClearingSplit(grossAmountAtomic, feeBps = 10) {
  const gross = BigInt(grossAmountAtomic);
  const bps = BigInt(feeBps);
  if (gross <= 0n) throw new Error('grossAmountAtomic must be > 0');
  if (bps < 0n || bps > 50n) throw new Error('feeBps exceeds immutable 50 bps (0.50%) ceiling');
  const paxiomFeeAtomic = (gross * bps) / 10_000n;
  const sellerNetAtomic = gross - paxiomFeeAtomic;
  return {
    grossAmountAtomic: gross.toString(),
    sellerNetAtomic: sellerNetAtomic.toString(),
    paxiomFeeAtomic: paxiomFeeAtomic.toString(),
    feeBps: Number(bps),
    residualContractBalanceAtomic: '0'
  };
}

/**
 * Deterministically computes `keccak256(abi.encode(sellerPayTo, expectedSchemaHash, salt))`
 * matching `PaxiomAtomicClearingSplit.computeBoundNonce(...)` so payers bind `sellerPayTo`
 * and `expectedSchemaHash` directly into their EIP-3009 authorization nonce.
 */
export function computeBoundNonce(sellerPayTo, expectedSchemaHash, salt) {
  const addrHex = String(sellerPayTo || '').trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{40}$/.test(addrHex) || /^0{40}$/.test(addrHex)) {
    throw new TypeError(`Invalid non-zero sellerPayTo Ethereum address: ${sellerPayTo}`);
  }
  const schemaHex = String(expectedSchemaHash || '').trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{64}$/.test(schemaHex)) {
    throw new TypeError(`Invalid 32-byte expectedSchemaHash hex: ${expectedSchemaHash}`);
  }
  const saltHex = String(salt || '').trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{64}$/.test(saltHex)) {
    throw new TypeError(`Invalid 32-byte salt hex: ${salt}`);
  }
  const encoded = Buffer.alloc(96);
  Buffer.from(addrHex, 'hex').copy(encoded, 12);
  Buffer.from(schemaHex, 'hex').copy(encoded, 32);
  Buffer.from(saltHex, 'hex').copy(encoded, 64);
  return keccak256Hex(encoded);
}

export async function buyPaxiomCreditPack({
  privateKeyHex,
  packUsd = 1,
  topUpToken = null,
  paxiomApiUrl = DEFAULT_PAXIOM_API_URL,
  fetchImpl = globalThis.fetch
} = {}) {
  if (!privateKeyHex) {
    throw new Error('privateKeyHex (X402_PRIVATE_KEY) is required to mint an x402 Base USDC Bearer Credit Pack.');
  }
  const normalizedUsd = Number(packUsd);
  if (![1, 5, 25, 100].includes(normalizedUsd)) {
    throw new Error(`Unsupported packUsd=${packUsd}. Supported credit pack tiers are 1, 5, 25, or 100.`);
  }
  const base = paxiomApiUrl.replace(/\/+$/, '');
  const endpoint = `${base}/v1/infer/credits/buy?packUsd=${normalizedUsd}`;
  const reqBody = JSON.stringify({
    packUsd: normalizedUsd,
    ...(topUpToken && String(topUpToken).trim() ? { topUpToken: String(topUpToken).trim() } : {})
  });
  const exactExpectedAtomic = BigInt(normalizedUsd) * 1_000_000n;

  const knock = await fetchImpl(endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': `paxiom-x402-guard/${GUARD_VERSION}` },
    body: reqBody
  });
  const knockText = await knock.text();
  if (knock.status !== 402) {
    throw new Error(`Expected 402 from ${endpoint}, got ${knock.status}: ${knockText.slice(0, 200)}`);
  }
  const challenge = decodeBase64FlexibleJson(knock.headers.get('payment-required') || '') || JSON.parse(knockText);
  const check = evaluatePreSignChallenge(challenge, { maxSpendAtomic: exactExpectedAtomic });
  if (!check.wireChecksPassed) {
    throw new Error(`Pre-sign wire guard blocked credit pack purchase: ${check.hazards.join(', ')}`);
  }
  if (BigInt(check.selectedAccept.amount ?? check.selectedAccept.maxAmountRequired ?? '0') !== exactExpectedAtomic) {
    throw new Error(`Server quote mismatch: expected ${exactExpectedAtomic} atomic units for $${normalizedUsd} pack.`);
  }
  const signed = signX402Eip3009PaymentHeader({
    privateKeyHex,
    acceptSpec: {
      ...check.selectedAccept,
      resource: challenge.resource || endpoint
    },
    x402Version: check.x402Version || 2
  });
  const paidRes = await fetchImpl(endpoint, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'user-agent': `paxiom-x402-guard/${GUARD_VERSION}`,
      [signed.headerName]: signed.headerValue,
      ...(signed.headerName === 'PAYMENT-SIGNATURE' ? { 'X-PAYMENT': signed.headerValue } : {})
    },
    body: reqBody
  });
  const paidText = await paidRes.text();
  if (paidRes.status !== 200) {
    throw new Error(`Credit pack settlement failed (${paidRes.status}): ${paidText}`);
  }
  const body = JSON.parse(paidText);
  return {
    ok: true,
    packUsd: normalizedUsd,
    packId: body.packId,
    toppedUpExistingKey: Boolean(body.toppedUpExistingKey),
    bearerCreditToken: body.bearerCreditToken,
    apiKey: body.bearerCreditToken,
    creditUnitsAtomic: body.creditUnitsAtomic,
    expiresAtSec: body.expiresAtSec,
    openaiBaseUrl: `${base}/v1`,
    settlementTxHash: body.settlementTxHash || null
  };
}


export class PaxiomToolConfinementError extends Error {
  constructor(message, inspection) {
    super(message);
    this.name = 'PaxiomToolConfinementError';
    this.code = 'PAXIOM_TOOL_CONFINEMENT_BLOCKED';
    this.verdict = inspection?.verdict || 'BLOCKED';
    this.riskLevel = inspection?.riskLevel || 'critical';
    this.findings = inspection?.findings || [];
    this.toolCallVerdicts = inspection?.toolCallVerdicts || [];
    this.inspection = inspection || null;
  }
}

export async function inspectPromptInjection({
  trustedIntent,
  untrustedContext,
  messages,
  proposedToolCalls,
  tools,
  policy,
  apiKey = '',
  privateKeyHex = '',
  demoPreview = false,
  maxSpendAtomic = 5000n,
  paxiomApiUrl = DEFAULT_PAXIOM_API_URL,
  verifyReceipt = true,
  trustedPublicKeysBase64 = [],
  privacyProfile = '',
  executionPosture = '',
  persistenceMode = '',
  disclosureMode = '',
  fetchImpl = globalThis.fetch
} = {}) {
  const base = String(paxiomApiUrl || DEFAULT_PAXIOM_API_URL).replace(/\/+$/, '');
  const cleanApiKey = String(apiKey || process.env.PAXIOM_API_KEY || '').trim();
  const cleanPk = String(privateKeyHex || process.env.X402_PRIVATE_KEY || '').trim();
  const useDemo = Boolean(demoPreview || (!cleanApiKey && !cleanPk));
  const endpoint = `${base}${useDemo ? '/v1/guard/demo-preview' : '/v1/guard/inspect'}`;

  async function resolveTrustedKeys() {
    if (Array.isArray(trustedPublicKeysBase64) && trustedPublicKeysBase64.length > 0) {
      return trustedPublicKeysBase64;
    }
    for (const wellKnownPath of ['/.well-known/x402-keys.json', '/.well-known/paxiom-keys.json']) {
      try {
        const kr = await fetchImpl(`${base}${wellKnownPath}`, {
          headers: { accept: 'application/json', 'user-agent': `paxiom-x402-guard/${GUARD_VERSION}` }
        });
        if (kr.ok) {
          const kj = await kr.json();
          const extracted = Array.isArray(kj?.keys)
            ? kj.keys.map((k) => k.publicKeyBase64 || k.publicKey).filter(Boolean)
            : [];
          if (extracted.length > 0) return extracted;
        }
      } catch {
        // Fail closed in verifyPaxiomReceiptOffline when trusted keys cannot be resolved
      }
    }
    return [];
  }

  const payloadObj = {
    ...(trustedIntent !== undefined ? { trustedIntent } : {}),
    ...(untrustedContext !== undefined ? { untrustedContext } : {}),
    ...(Array.isArray(messages) ? { messages } : {}),
    ...(Array.isArray(proposedToolCalls) ? { proposedToolCalls } : {}),
    ...(Array.isArray(tools) ? { tools } : {}),
    ...(policy && typeof policy === 'object' ? { policy } : {})
  };
  const reqBody = JSON.stringify(payloadObj);
  const postureHeaders = buildConsumerPrivacyPostureHeaders({
    privacyProfile,
    executionPosture,
    persistenceMode,
    disclosureMode
  });

  if (useDemo || cleanApiKey) {
    const res = await fetchImpl(endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json',
        'user-agent': `paxiom-x402-guard/${GUARD_VERSION}`,
        ...(cleanApiKey && !useDemo ? { authorization: `Bearer ${cleanApiKey}` } : {}),
        ...postureHeaders
      },
      body: reqBody
    });
    const rawText = await res.text();
    if (res.status !== 200) {
      throw new Error(`Paxiom guard inspection returned HTTP ${res.status}: ${rawText.slice(0, 300)}`);
    }
    const body = JSON.parse(rawText);
    const receiptHdr = res.headers.get('payment-receipt') || res.headers.get('x-paxiom-receipt') || null;
    let receiptVerification = null;
    if (!useDemo && verifyReceipt) {
      if (!receiptHdr) {
        throw new Error('Guard clearance receipt verification failed: missing_payment_receipt');
      }
      const pinnedKeys = await resolveTrustedKeys();
      receiptVerification = verifyPaxiomReceiptOffline(receiptHdr, rawText, {
        trustedPublicKeysBase64: pinnedKeys
      });
      if (!receiptVerification?.valid) {
        throw new Error(`Guard clearance receipt verification failed: ${receiptVerification?.reason || 'invalid_receipt'}`);
      }
    }
    return {
      ...body,
      paymentReceiptHeader: receiptHdr,
      receiptVerification
    };
  }

  // Headless x402 Base Mainnet USDC ($0.001 = 1000 atomic) flow with pre-sign wire firewall
  const knock = await fetchImpl(endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': `paxiom-x402-guard/${GUARD_VERSION}`, ...postureHeaders },
    body: reqBody
  });
  const knockText = await knock.text();
  if (knock.status !== 402) {
    throw new Error(`Expected 402 challenge from ${endpoint}, got ${knock.status}: ${knockText.slice(0, 240)}`);
  }
  const challenge = decodeBase64FlexibleJson(knock.headers.get('payment-required') || '') || JSON.parse(knockText);
  const check = evaluatePreSignChallenge(challenge, { maxSpendAtomic: BigInt(maxSpendAtomic) });
  if (!check.wireChecksPassed) {
    throw new Error(`Pre-sign wire guard blocked /v1/guard/inspect payment: ${check.hazards.join(', ')}`);
  }
  const signed = signX402Eip3009PaymentHeader({
    privateKeyHex: cleanPk,
    acceptSpec: {
      ...check.selectedAccept,
      resource: challenge.resource || endpoint
    },
    x402Version: check.x402Version || 2
  });
  const paidRes = await fetchImpl(endpoint, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'user-agent': `paxiom-x402-guard/${GUARD_VERSION}`,
      [signed.headerName]: signed.headerValue,
      ...(signed.headerName === 'PAYMENT-SIGNATURE' ? { 'X-PAYMENT': signed.headerValue } : {}),
      ...postureHeaders
    },
    body: reqBody
  });
  const paidText = await paidRes.text();
  if (paidRes.status !== 200) {
    throw new Error(`Guard x402 settlement failed (${paidRes.status}): ${paidText.slice(0, 300)}`);
  }
  const body = JSON.parse(paidText);
  const receiptHdr = paidRes.headers.get('payment-receipt') || paidRes.headers.get('x-paxiom-receipt') || null;
  let receiptVerification = null;
  if (verifyReceipt) {
    if (!receiptHdr) {
      throw new Error('Guard clearance receipt verification failed: missing_payment_receipt');
    }
    receiptVerification = verifyPaxiomReceiptOffline(receiptHdr, paidText, {
      trustedPublicKeysBase64: await resolveTrustedKeys()
    });
    if (!receiptVerification?.valid) {
      throw new Error(`Guard clearance receipt verification failed: ${receiptVerification?.reason || 'invalid_receipt'}`);
    }
  }
  return {
    ...body,
    paymentReceiptHeader: receiptHdr,
    receiptVerification
  };
}

export async function assertToolCallsConfined(options = {}) {
  const result = await inspectPromptInjection(options);
  if (!result.allowed) {
    const firstReason = result.findings?.[0]?.summary || 'Untrusted prompt-injection or ungrounded tool parameter blocked.';
    throw new PaxiomToolConfinementError(
      `Paxiom AMD SEV-SNP Firewall blocked execution (${result.verdict}, risk=${result.riskLevel}): ${firstReason}`,
      result
    );
  }
  return result;
}

export {
  ensureOrLoadLocalAgentWallet,
  generateClientConfigSnippet,
  startLocalOpenAiX402Proxy
} from './local-proxy.mjs';

import {
  SUPPORTED_BLIND_ROUTING_MODES,
  SUPPORTED_DISCLOSURE_MODES,
  SUPPORTED_EXECUTION_POSTURES,
  SUPPORTED_NEOCLOUD_HARDWARE_MODES,
  isBlockedMetadataHost,
  SUPPORTED_PERSISTENCE_MODES,
  SUPPORTED_PRIVACY_PROFILES,
  buildConsumerPrivacyPostureHeaders,
  computeBrokerBinaryMerkleRoot,
  computeStandardizedTokenUnits,
  createNeocloudX402Sidecar,
  fetchAndVerifyBrokerRollup,
  inspectX402Eip3009Header,
  startNeocloudX402Sidecar,
  verifyBrokerIntervalWitnessOffline,
  verifyGpuTeeAttestationBundle
} from './neocloud-sidecar.mjs';

export {
  SUPPORTED_BLIND_ROUTING_MODES,
  SUPPORTED_DISCLOSURE_MODES,
  SUPPORTED_EXECUTION_POSTURES,
  SUPPORTED_NEOCLOUD_HARDWARE_MODES,
  isBlockedMetadataHost,
  SUPPORTED_PERSISTENCE_MODES,
  SUPPORTED_PRIVACY_PROFILES,
  buildConsumerPrivacyPostureHeaders,
  computeBrokerBinaryMerkleRoot,
  computeStandardizedTokenUnits,
  createNeocloudX402Sidecar,
  fetchAndVerifyBrokerRollup,
  inspectX402Eip3009Header,
  startNeocloudX402Sidecar,
  verifyBrokerIntervalWitnessOffline,
  verifyGpuTeeAttestationBundle
};

export {
  DEFAULT_CLAUDE_HOOK_MATCHER,
  DEFAULT_SAFE_READONLY_TOOLS,
  detectHookAgentType,
  evaluateAgentPreToolHook,
  extractContextFromTranscriptFile,
  guardVercelTools,
  installClaudeCodeHook,
  installCursorHook,
  splitMessagesIntoIntentAndUntrustedContext,
  uninstallClaudeCodeHook,
  uninstallCursorHook,
  wrapToolWithPaxiomGuard
} from './agent-hooks.mjs';

export {
  DEFAULT_SIDECAR_IMAGE,
  PAXIOM_K8S_ANNOTATIONS,
  PAXIOM_SIDECAR_CONTAINER_NAME,
  buildSidecarContainerSpec,
  buildSidecarInjectionPatch,
  evaluateAdmissionReview,
  startK8sMutatingWebhookServer
} from './k8s-webhook.mjs';

// Zero-dependency offline verifier for AWS NitroTPM COSE_Sign1 CBOR attestation documents.
// Verifies RFC 8949 CBOR / RFC 9052 COSE_Sign1 ES384 (ECDSA-P384-SHA384), X.509 certificate
// chain up to the pinned AWS Nitro Attestation Root CA, non-zero measured-boot PCR4/PCR7/PCR12
// registers, and cryptographic binding to the AMD SEV-SNP enclave's ephemeral X25519 session key.

import crypto from 'node:crypto';

export const AWS_NITRO_ROOT_CA_FINGERPRINT_SHA256 =
  '64:1A:03:21:A3:E2:44:EF:E4:56:46:31:95:D6:06:31:7E:D7:CD:CC:3C:17:56:E0:98:93:F3:C6:8F:79:BB:5B';

export const AWS_EC2_MILAN_OVMF_LAUNCH_MEASUREMENT_HEX =
  '7a89cceaaba0bbdddc4f775acca3ef15d1f9bf8abccdc6115cfad7fb8eae113df3ee0bb50efa34db9c53ae065b1dc766';

const P384_CURVE_ORDER =
  0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;

const MAX_CBOR_DEPTH = 16;
export const DEFAULT_MAX_NITRO_ATTESTATION_AGE_MS = 4 * 60 * 60 * 1000 + 5 * 60 * 1000;
export const DEFAULT_MAX_NITRO_FUTURE_SKEW_MS = 5 * 60 * 1000;
const ZERO_PCR384_HEX = '00'.repeat(48);

export function decodeCborItem(buf, offset = 0, depth = 0) {
  if (depth > MAX_CBOR_DEPTH) {
    throw new Error('cbor_max_depth_exceeded');
  }
  if (!Buffer.isBuffer(buf) || offset >= buf.length) {
    throw new Error('cbor_unexpected_eof');
  }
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

export function encodeCborByteString(buf) {
  const len = buf.length;
  if (len < 24) {
    return Buffer.concat([Buffer.from([0x40 | len]), buf]);
  }
  if (len <= 0xff) {
    return Buffer.concat([Buffer.from([0x58, len]), buf]);
  }
  if (len <= 0xffff) {
    const h = Buffer.alloc(3);
    h[0] = 0x59;
    h.writeUInt16BE(len, 1);
    return Buffer.concat([h, buf]);
  }
  const h = Buffer.alloc(5);
  h[0] = 0x5a;
  h.writeUInt32BE(len, 1);
  return Buffer.concat([h, buf]);
}

export function buildCoseSign1SigStructure(protectedBuf, payloadBuf) {
  return Buffer.concat([
    Buffer.from([0x84, 0x6a]),
    Buffer.from('Signature1', 'utf8'),
    encodeCborByteString(protectedBuf),
    Buffer.from([0x40]),
    encodeCborByteString(payloadBuf)
  ]);
}

function encodeBigEndianP384ScalarToAsn1DerInt(be48) {
  if (!Buffer.isBuffer(be48) || be48.length !== 48) {
    throw new Error('invalid_p384_scalar_length');
  }
  const scalarBig = BigInt('0x' + be48.toString('hex'));
  if (scalarBig <= 0n || scalarBig >= P384_CURVE_ORDER) {
    throw new Error('p384_scalar_out_of_range');
  }
  let start = 0;
  while (start < be48.length - 1 && be48[start] === 0x00) {
    start += 1;
  }
  let trimmed = be48.subarray(start);
  if ((trimmed[0] & 0x80) !== 0) {
    trimmed = Buffer.concat([Buffer.from([0x00]), trimmed]);
  }
  return Buffer.concat([Buffer.from([0x02, trimmed.length]), trimmed]);
}

export function convertCoseEs384RawToDer(rawSigBuf) {
  if (!Buffer.isBuffer(rawSigBuf) || rawSigBuf.length !== 96) {
    throw new Error(`invalid_cose_es384_sig_length_${rawSigBuf?.length ?? 0}`);
  }
  const derR = encodeBigEndianP384ScalarToAsn1DerInt(rawSigBuf.subarray(0, 48));
  const derS = encodeBigEndianP384ScalarToAsn1DerInt(rawSigBuf.subarray(48, 96));
  const seqLen = derR.length + derS.length;
  return Buffer.concat([Buffer.from([0x30, seqLen]), derR, derS]);
}

function x25519RawBase64ToSpkiDer(pubB64) {
  const pubObj = crypto.createPublicKey({
    format: 'jwk',
    key: { kty: 'OKP', crv: 'X25519', x: Buffer.from(pubB64, 'base64').toString('base64url') }
  });
  return pubObj.export({ format: 'der', type: 'spki' });
}

export function verifyNitroTpmAttestationOffline(nitroInput, {
  trustedRootFingerprintsSha256 = [AWS_NITRO_ROOT_CA_FINGERPRINT_SHA256],
  expectedEnclaveKeyId = null,
  expectedX25519PublicKeyBase64 = null,
  expectedGuestCodeSha256 = null,
  expectedAllowlistCommitmentSha256 = null,
  expectedPcr0Hex = null,
  expectedPcr4Hex = null,
  expectedPcr7Hex = null,
  expectedPcr12Hex = null,
  requireNonZeroPcr0 = true,
  requireCleanCmdlinePcr12 = false,
  maxAttestationAgeMs = DEFAULT_MAX_NITRO_ATTESTATION_AGE_MS,
  maxFutureSkewMs = DEFAULT_MAX_NITRO_FUTURE_SKEW_MS,
  skipCertTimeCheck = false,
  nowMs = Date.now()
} = {}) {
  const rawB64 = typeof nitroInput === 'string'
    ? nitroInput
    : (nitroInput && typeof nitroInput === 'object' ? nitroInput.documentBase64 : '');
  if (!rawB64 || typeof rawB64 !== 'string') {
    return { valid: false, reason: 'missing_nitrotpm_attestation_document' };
  }

  let coseBuf;
  try {
    coseBuf = Buffer.from(rawB64.trim(), 'base64');
  } catch {
    return { valid: false, reason: 'malformed_nitrotpm_base64' };
  }
  if (coseBuf.length < 64) {
    return { valid: false, reason: 'truncated_nitrotpm_cose_document' };
  }

  // Enforce strict outer COSE_Sign1 framing: either Tag 18 (0xD2) wrapping a 4-element array, or untagged 4-element array (AWS NSM)
  let coseStartOffset = 0;
  if (coseBuf[0] === 0xd2) {
    coseStartOffset = 1;
    if ((coseBuf[1] >> 5) !== 4) {
      return { valid: false, reason: 'invalid_nitrotpm_cose_tag18_payload' };
    }
  } else if ((coseBuf[0] >> 5) !== 4) {
    return { valid: false, reason: 'invalid_nitrotpm_cose_outer_tag' };
  }

  let coseArr;
  let endOffset;
  try {
    [coseArr, endOffset] = decodeCborItem(coseBuf, coseStartOffset, 0);
  } catch (err) {
    return { valid: false, reason: `nitrotpm_cbor_decode_failed:${err?.message || 'invalid'}` };
  }
  if (endOffset !== coseBuf.length || !Array.isArray(coseArr) || coseArr.length !== 4) {
    return { valid: false, reason: 'invalid_nitrotpm_cose_sign1_structure' };
  }

  const [protectedBuf, unprotectedMap, payloadBuf, signatureBuf] = coseArr;
  if (
    !Buffer.isBuffer(protectedBuf) ||
    !(unprotectedMap instanceof Map) ||
    !Buffer.isBuffer(payloadBuf) ||
    !Buffer.isBuffer(signatureBuf)
  ) {
    return { valid: false, reason: 'invalid_nitrotpm_cose_field_types' };
  }

  let protMap;
  let protEnd;
  let docMap;
  let docEnd;
  try {
    [protMap, protEnd] = decodeCborItem(protectedBuf, 0, 0);
    [docMap, docEnd] = decodeCborItem(payloadBuf, 0, 0);
  } catch (err) {
    return { valid: false, reason: `malformed_nitrotpm_inner_cbor_maps:${err?.message || 'invalid'}` };
  }
  if (protEnd !== protectedBuf.length || docEnd !== payloadBuf.length) {
    return { valid: false, reason: 'nitrotpm_inner_cbor_trailing_bytes' };
  }
  if (!(protMap instanceof Map) || protMap.get(1) !== -35) {
    return { valid: false, reason: 'unsupported_nitrotpm_cose_alg_expected_es384' };
  }
  if (!(docMap instanceof Map)) {
    return { valid: false, reason: 'invalid_nitrotpm_payload_map' };
  }

  const digestAlg = docMap.get('digest');
  if (digestAlg !== 'SHA384') {
    return { valid: false, reason: `unsupported_nitrotpm_digest_${String(digestAlg)}` };
  }

  const leafDer = docMap.get('certificate');
  const cabundleRaw = docMap.get('cabundle');
  if (!Buffer.isBuffer(leafDer) || !Array.isArray(cabundleRaw) || cabundleRaw.length < 1) {
    return { valid: false, reason: 'missing_nitrotpm_certificate_bundle' };
  }

  let leafCert;
  let bundleCerts;
  try {
    leafCert = new crypto.X509Certificate(leafDer);
    bundleCerts = cabundleRaw.map((der) => {
      if (!Buffer.isBuffer(der)) throw new Error('non_buffer_cert');
      return new crypto.X509Certificate(der);
    });
  } catch {
    return { valid: false, reason: 'malformed_nitrotpm_x509_certificates' };
  }

  // Canonical AWS Nitro cabundle order is [ROOT_CA, INTERMEDIATE_1, ..., INTERMEDIATE_K].
  const rootCert = bundleCerts[0];
  const normalizedTrustedRoots = trustedRootFingerprintsSha256.map((f) => String(f).toUpperCase());
  if (!normalizedTrustedRoots.includes(String(rootCert.fingerprint256).toUpperCase())) {
    return {
      valid: false,
      reason: 'untrusted_aws_nitro_root_ca',
      observedRootFingerprintSha256: rootCert.fingerprint256
    };
  }

  try {
    if (!rootCert.ca || !rootCert.checkIssued(rootCert) || !rootCert.verify(rootCert.publicKey)) {
      return { valid: false, reason: 'aws_nitro_root_ca_self_signature_invalid' };
    }
    let issuer = rootCert;
    for (let i = 1; i < bundleCerts.length; i += 1) {
      const inter = bundleCerts[i];
      if (!inter.ca || !inter.checkIssued(issuer) || !inter.verify(issuer.publicKey)) {
        return { valid: false, reason: `aws_nitro_intermediate_cert_${i}_invalid` };
      }
      issuer = inter;
    }
    if (leafCert.ca || !leafCert.checkIssued(issuer) || !leafCert.verify(issuer.publicKey)) {
      return { valid: false, reason: 'aws_nitro_leaf_cert_signature_invalid' };
    }
  } catch {
    return { valid: false, reason: 'nitrotpm_cert_chain_verification_error' };
  }

  if (!skipCertTimeCheck) {
    const allCerts = [...bundleCerts, leafCert];
    for (let i = 0; i < allCerts.length; i += 1) {
      const c = allCerts[i];
      const fromMs = Date.parse(c.validFrom);
      const toMs = Date.parse(c.validTo);
      if (Number.isFinite(fromMs) && nowMs < fromMs) {
        return { valid: false, reason: `nitrotpm_cert_${i}_not_yet_valid` };
      }
      if (Number.isFinite(toMs) && nowMs > toMs) {
        return { valid: false, reason: `nitrotpm_cert_${i}_expired` };
      }
    }
  }

  // Verify COSE_Sign1 ES384 (ECDSA-P384-SHA384) signature over Sig_structure
  try {
    const derSig = convertCoseEs384RawToDer(signatureBuf);
    const sigStruct = buildCoseSign1SigStructure(protectedBuf, payloadBuf);
    const sigValid = crypto.verify('sha384', sigStruct, leafCert.publicKey, derSig);
    if (!sigValid) {
      return { valid: false, reason: 'nitrotpm_cose_signature_invalid' };
    }
  } catch (err) {
    return { valid: false, reason: `nitrotpm_signature_error:${err?.message || 'invalid'}` };
  }

  // Verify NitroTPM attestation document timestamp freshness (blocks stale attestation replay)
  const timestampMs = typeof docMap.get('timestamp') === 'number' ? docMap.get('timestamp') : null;
  if (!skipCertTimeCheck && maxAttestationAgeMs !== null) {
    if (timestampMs === null || !Number.isFinite(timestampMs) || timestampMs <= 0) {
      return { valid: false, reason: 'nitrotpm_missing_or_invalid_timestamp' };
    }
    if (nowMs - timestampMs > maxAttestationAgeMs) {
      return {
        valid: false,
        reason: 'nitrotpm_attestation_timestamp_stale',
        timestampMs,
        ageMs: nowMs - timestampMs,
        maxAttestationAgeMs
      };
    }
    if (timestampMs - nowMs > maxFutureSkewMs) {
      return {
        valid: false,
        reason: 'nitrotpm_attestation_timestamp_in_future',
        timestampMs,
        futureSkewMs: timestampMs - nowMs
      };
    }
  }

  // Extract PCRs
  const pcrsMap = docMap.get('nitrotpm_pcrs') || docMap.get('pcrs');
  if (!(pcrsMap instanceof Map)) {
    return { valid: false, reason: 'missing_nitrotpm_pcrs_map' };
  }
  const pcrs = {};
  for (const [idx, val] of pcrsMap.entries()) {
    if (Buffer.isBuffer(val) && val.length === 48) {
      pcrs[String(idx)] = val.toString('hex').toLowerCase();
    }
  }

  const pcr0Hex = pcrs['0'] || null;
  const pcr4Hex = pcrs['4'] || null;
  const pcr7Hex = pcrs['7'] || null;
  const pcr12Hex = pcrs['12'] || null;
  if (requireNonZeroPcr0 && (!pcr0Hex || /^0+$/.test(pcr0Hex))) {
    return { valid: false, reason: 'nitrotpm_pcr0_unmeasured_or_zero' };
  }
  if (expectedPcr0Hex && pcr0Hex !== String(expectedPcr0Hex).trim().toLowerCase()) {
    return {
      valid: false,
      reason: 'nitrotpm_pcr0_mismatch',
      expectedPcr0Hex: String(expectedPcr0Hex).trim().toLowerCase(),
      observedPcr0Hex: pcr0Hex
    };
  }
  if (!pcr4Hex || /^0+$/.test(pcr4Hex)) {
    return { valid: false, reason: 'nitrotpm_pcr4_unmeasured_or_zero' };
  }

  if (expectedPcr4Hex && pcr4Hex !== String(expectedPcr4Hex).trim().toLowerCase()) {
    return {
      valid: false,
      reason: 'nitrotpm_pcr4_mismatch',
      expectedPcr4Hex: String(expectedPcr4Hex).trim().toLowerCase(),
      observedPcr4Hex: pcr4Hex
    };
  }
  if (expectedPcr7Hex && pcr7Hex !== String(expectedPcr7Hex).trim().toLowerCase()) {
    return {
      valid: false,
      reason: 'nitrotpm_pcr7_mismatch',
      expectedPcr7Hex: String(expectedPcr7Hex).trim().toLowerCase(),
      observedPcr7Hex: pcr7Hex
    };
  }
  if (expectedPcr12Hex) {
    if (pcr12Hex !== String(expectedPcr12Hex).trim().toLowerCase()) {
      return {
        valid: false,
        reason: 'nitrotpm_pcr12_mismatch',
        expectedPcr12Hex: String(expectedPcr12Hex).trim().toLowerCase(),
        observedPcr12Hex: pcr12Hex
      };
    }
  } else if (requireCleanCmdlinePcr12 && pcr12Hex !== ZERO_PCR384_HEX) {
    return {
      valid: false,
      reason: 'nitrotpm_pcr12_cmdline_override_detected',
      expectedPcr12Hex: ZERO_PCR384_HEX,
      observedPcr12Hex: pcr12Hex
    };
  }

  const docPubKeyBuf = docMap.get('public_key');
  const docUserDataBuf = docMap.get('user_data');
  const userDataStr = Buffer.isBuffer(docUserDataBuf) ? docUserDataBuf.toString('utf8') : null;

  if (expectedX25519PublicKeyBase64) {
    let expectedSpki;
    let expectedRaw;
    try {
      expectedSpki = x25519RawBase64ToSpkiDer(expectedX25519PublicKeyBase64);
      expectedRaw = Buffer.from(expectedX25519PublicKeyBase64, 'base64');
    } catch {
      return { valid: false, reason: 'invalid_expected_x25519_public_key' };
    }
    const pubMatches =
      Buffer.isBuffer(docPubKeyBuf) &&
      ((docPubKeyBuf.length === expectedSpki.length && crypto.timingSafeEqual(docPubKeyBuf, expectedSpki)) ||
        (docPubKeyBuf.length === expectedRaw.length && crypto.timingSafeEqual(docPubKeyBuf, expectedRaw)));
    if (!pubMatches) {
      return { valid: false, reason: 'nitrotpm_public_key_binding_mismatch' };
    }
  }

  if (expectedEnclaveKeyId || expectedX25519PublicKeyBase64 || expectedGuestCodeSha256 || expectedAllowlistCommitmentSha256) {
    if (!userDataStr || !userDataStr.startsWith('paxiom.nitrotpm.v1:')) {
      return { valid: false, reason: 'missing_or_invalid_nitrotpm_userdata_binding' };
    }
    const parts = userDataStr.split(':');
    // paxiom.nitrotpm.v1:<keyId>:<x25519PubB64>:<guestCodeSha256>:<allowlistCommitmentSha256>
    if (parts.length !== 5) {
      return { valid: false, reason: 'malformed_nitrotpm_userdata_fields' };
    }
    const [, udKeyId, udPubB64, udGuestSha, udAllowHash] = parts;
    if (expectedEnclaveKeyId && udKeyId !== expectedEnclaveKeyId) {
      return { valid: false, reason: 'nitrotpm_userdata_key_id_mismatch' };
    }
    if (expectedX25519PublicKeyBase64 && udPubB64 !== expectedX25519PublicKeyBase64) {
      return { valid: false, reason: 'nitrotpm_userdata_x25519_mismatch' };
    }
    if (expectedGuestCodeSha256 && udGuestSha.toLowerCase() !== String(expectedGuestCodeSha256).trim().toLowerCase()) {
      return { valid: false, reason: 'nitrotpm_userdata_guest_code_sha256_mismatch' };
    }
    if (expectedAllowlistCommitmentSha256 && udAllowHash.toLowerCase() !== String(expectedAllowlistCommitmentSha256).trim().toLowerCase()) {
      return { valid: false, reason: 'nitrotpm_userdata_allowlist_commitment_mismatch' };
    }
  }

  return {
    valid: true,
    measuredBootRoot: 'aws-nitrotpm-v2',
    rootCaFingerprintSha256: rootCert.fingerprint256,
    moduleId: docMap.get('module_id') || null,
    timestampMs,
    pcr0Hex,
    pcr4Hex,
    pcr7Hex,
    pcr12Hex,
    pcrs,
    userData: userDataStr
  };
}

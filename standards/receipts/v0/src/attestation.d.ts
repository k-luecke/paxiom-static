export const ATTESTATION_VERSION: 'paxiom.attestation.v0';
export const PAXIOM_LIVE_ATTESTER_PUBLIC_KEY: string;
export const PAXIOM_ROOT_ATTESTER_PUBLIC_KEYS: readonly string[];
export const MAX_ATTESTATION_HEADER_CHARS: number;
export const MAX_ATTESTATION_TTL_MS: number;
export const ALLOWED_ATTESTATION_TIERS: readonly ('unverified' | 'verified' | 'bonded')[];
export const ATTESTATION_SCHEMA: Record<string, unknown>;

export type AttestationTier = 'unverified' | 'verified' | 'bonded';

export interface PaxiomTrustAttestationPayloadV0 {
  attestationId: string;
  origin: string;
  payTo: string;
  networks: string[];
  tier: AttestationTier;
  verifiedDeliveries30d: number;
  uniquePayers30d: number;
  organicScore: number;
  fulfillmentBps: number;
  bondedMaxPerCallAtomic: string;
  issuedAt: string;
  expiresAt: string;
  attester?: {
    name: string;
    uri?: string;
    keyId: string;
  };
}

export interface PaxiomTrustAttestationV0 {
  attestationVersion: 'paxiom.attestation.v0';
  payload: PaxiomTrustAttestationPayloadV0;
  signature: {
    algorithm: 'ed25519';
    keyId: string;
    publicKey: string;
    value: string;
  };
}

export interface VerifyTrustAttestationOptions {
  expectedOrigin?: string | null;
  expectedPayTo?: string | null;
  expectedNetwork?: string | null;
  trustedAttesterPublicKeys?: readonly string[] | ReadonlySet<string>;
  allowLoopbackHttp?: boolean;
  maxClockSkewMs?: number;
  nowMs?: number;
  crypto?: Crypto;
}

export interface VerifyTrustAttestationResult {
  valid: boolean;
  code:
    | 'verified'
    | 'malformed_attestation'
    | 'unsupported_attestation_version'
    | 'attestation_schema_invalid'
    | 'attestation_invalid_signature'
    | 'untrusted_attester_key'
    | 'attestation_invalid_ttl'
    | 'attestation_not_yet_valid'
    | 'attestation_expired'
    | 'attestation_origin_mismatch'
    | 'attestation_payto_mismatch'
    | 'attestation_network_mismatch';
  reason: string;
  attestation: PaxiomTrustAttestationV0 | null;
}

export function normalizeAttestationOrigin(
  rawOrigin: string,
  opts?: { allowLoopbackHttp?: boolean }
): string | null;
export function encodeAttestationHeader(attestation: PaxiomTrustAttestationV0): string;
export function decodeAttestationHeader(rawToken: string): Record<string, unknown> | null;
export function validateAttestationSchema(
  att: unknown,
  opts?: { allowLoopbackHttp?: boolean }
): { valid: boolean; unsupportedFormat?: boolean; errors: string[] };
export function verifyTrustAttestationSync(
  tokenOrObject: string | PaxiomTrustAttestationV0 | unknown,
  options?: VerifyTrustAttestationOptions
): VerifyTrustAttestationResult;
export function verifyTrustAttestation(
  tokenOrObject: string | PaxiomTrustAttestationV0 | unknown,
  options?: VerifyTrustAttestationOptions
): Promise<VerifyTrustAttestationResult>;

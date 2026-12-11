export const WITNESS_VERSION: 'paxiom.witness.v0';
export const MAX_WITNESS_TOKEN_CHARS: number;
export const DEFAULT_MAX_WITNESS_AGE_MS: number;
export const DEFAULT_MAX_WITNESS_CLOCK_SKEW_MS: number;
export const ALLOWED_WITNESS_METHODS: readonly ('GET' | 'POST')[];
export const WITNESS_SCHEMA: Record<string, unknown>;

export type WitnessHttpMethod = 'GET' | 'POST';

export interface PaxiomDeliveryWitnessPayloadV0 {
  witnessId: string;
  observedAt: string;
  request: {
    method: WitnessHttpMethod;
    url: string;
    requestBodySha256: string | null;
  };
  response: {
    status: number;
    contentType: string | null;
    byteLength: number;
    bodySha256: string;
  };
  receiptHash: string | null;
  witness: {
    name: string;
    uri?: string;
    keyId: string;
  };
}

export interface PaxiomDeliveryWitnessV0 {
  witnessVersion: 'paxiom.witness.v0';
  payload: PaxiomDeliveryWitnessPayloadV0;
  signature: {
    algorithm: 'ed25519';
    keyId: string;
    publicKey: string;
    value: string;
  };
}

export interface VerifyDeliveryWitnessOptions {
  trustedWitnessPublicKeys?: readonly string[] | ReadonlySet<string> | null;
  expectedReceiptHash?: string | null;
  expectedBodyBytes?: ArrayBufferView | ArrayBuffer | string | null;
  observedBodyBase64?: string | null;
  expectedBodySha256?: string | null;
  expectedUrl?: string | null;
  expectedMethod?: string | null;
  maxAgeMs?: number;
  maxClockSkewMs?: number;
  nowMs?: number;
  crypto?: Crypto;
}

export type DeliveryWitnessVerificationCode =
  | 'verified'
  | 'malformed_witness'
  | 'invalid_witness_signature'
  | 'untrusted_witness_key'
  | 'witness_expired'
  | 'witness_receipt_mismatch'
  | 'witness_body_mismatch'
  | 'witness_request_mismatch';

export interface VerifyDeliveryWitnessResult {
  valid: boolean;
  code: DeliveryWitnessVerificationCode;
  reason: string;
  witness: PaxiomDeliveryWitnessV0 | null;
}

export function encodeWitnessToken(witness: PaxiomDeliveryWitnessV0): string;
export function decodeWitnessToken(rawToken: string): Record<string, unknown> | null;
export function validateWitnessSchema(wit: unknown): {
  valid: boolean;
  unsupportedFormat?: boolean;
  errors: string[];
};
export function verifyDeliveryWitnessSync(
  tokenOrObject: string | PaxiomDeliveryWitnessV0 | unknown,
  options?: VerifyDeliveryWitnessOptions
): VerifyDeliveryWitnessResult;
export function verifyDeliveryWitness(
  tokenOrObject: string | PaxiomDeliveryWitnessV0 | unknown,
  options?: VerifyDeliveryWitnessOptions
): Promise<VerifyDeliveryWitnessResult>;

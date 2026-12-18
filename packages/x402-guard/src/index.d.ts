export const GUARD_VERSION: string;
export const DEFAULT_PAXIOM_API_URL: string;
export const BASE_USDC_CHECKSUM: string;
export const CANONICAL_BASE_USDC: string;
export const DECIMAL_BOMB_THRESHOLD_ATOMIC: bigint;
export const ENCLAVE_SEAL_VERSION: string;

export const AMD_SEV_SNP_ROOT_FINGERPRINTS_SHA256: Readonly<{
  Milan: string;
  Genoa: string;
}>;

export const PAXIOM_CLAIM_BOUNDARY: Readonly<{
  version: string;
  scope: string;
  merchantOrSolvencyWarranty: false;
  paxiomBalanceSheetLiabilityUsd: 0;
  recourseLimit: string;
}>;

export function checksumAddress(address: string): string;
export function privateKeyToAddress(privateKeyHex: string): string;
export function signX402Eip3009PaymentHeader(options: {
  privateKeyHex: string;
  acceptSpec: Record<string, unknown>;
  x402Version?: number;
  nowSec?: number;
  maxWindowSec?: number;
}): {
  headerName: string;
  headerValue: string;
  payer: string;
  nonceHex: string;
  validAfter: number;
  validBefore: number;
};

export function canonicalizeJcs(value: unknown): string;
export function sha256HexPrefixed(strOrBuf: string | Uint8Array): string;
export function decodeBase64FlexibleJson(raw: string): Record<string, unknown> | null;

export function evaluatePreSignChallenge(
  challengePayload: Record<string, unknown>,
  options?: {
    maxAmountAtomic?: bigint | number | string;
    expectedPayTo?: string;
    allowTestnet?: boolean;
  }
): {
  allowed: boolean;
  reason?: string;
  acceptSpec?: Record<string, unknown>;
  amountAtomic?: bigint;
  x402Version?: number;
  claimBoundary: typeof PAXIOM_CLAIM_BOUNDARY;
};

export function verifyAmdSevSnpAttestationOffline(
  descriptor: Record<string, unknown>,
  options?: {
    trustedArkFingerprintsSha256?: string[];
    maxAllowedVmpl?: number;
    expectedLaunchMeasurementHex?: string | null;
    expectedGuestCodeSha256?: string | null;
    requireZeroOperatorAccess?: boolean;
    skipCertTimeCheck?: boolean;
    nowMs?: number;
  }
): {
  valid: boolean;
  reason?: string;
  hardwareTee?: string;
  product?: string;
  signingKeyType?: string;
  arkFingerprintSha256?: string;
  vekSubject?: string;
  reportVersion?: number;
  vmpl?: number;
  debugDisabled?: boolean;
  policyHex?: string;
  launchMeasurementHex?: string;
  reportedTcbHex?: string;
  reportDataScheme?: string | null;
  guestCodeSha256?: string | null;
  operatorAccessPolicy?: string | null;
  enclaveKeyId?: string;
};

export function verifyEnclaveKeyDescriptor(
  descriptor: Record<string, unknown>,
  trustedAuthorityPublicKeysBase64?: string[]
): {
  valid: boolean;
  reason?: string;
  enclaveKeyId?: string;
};

export function fetchAndVerifyEnclaveAttestation(options?: {
  paxiomApiUrl?: string;
  requireHardwareTee?: boolean;
  fetchImpl?: typeof fetch;
}): Promise<{
  valid: boolean;
  enclaveKeyId: string | null;
  keyStorage: string | null;
  x25519PublicKeyBase64: string | null;
  authoritySignatureVerification: Record<string, unknown>;
  hardwareTeeVerification: Record<string, unknown>;
  descriptor?: Record<string, unknown>;
  claimBoundary: typeof PAXIOM_CLAIM_BOUNDARY;
}>;

export function sealConfidentialPrompt(
  plaintextRequestObj: Record<string, unknown>,
  enclaveDescriptor: Record<string, unknown>
): {
  wireBodyObj: { confidentialEnvelope: Record<string, string> };
  encryptedInputSha256: string;
  unsealConfidentialReply: (confidentialReply: Record<string, string>) => Record<string, unknown>;
};

export function verifyPaxiomReceiptOffline(
  receiptHeaderOrObj: string | Record<string, unknown>,
  rawResponseBodyText: string,
  options?: {
    trustedPublicKeysBase64?: string[];
    expectedPayTo?: string;
  }
): {
  valid: boolean;
  reason?: string;
  receiptId?: string;
  receipt?: Record<string, unknown>;
};

export function preflightX402Endpoint(
  targetUrl: string,
  options?: {
    method?: string;
    body?: string;
    maxAmountAtomic?: bigint | number | string;
    expectedPayTo?: string;
    fetchImpl?: typeof fetch;
  }
): Promise<Record<string, unknown>>;

export function executePaxiomAgentHandshake(options: {
  privateKeyHex: string;
  targetUrl?: string;
  paxiomApiUrl?: string;
  maxAmountAtomic?: bigint | number | string;
  fetchImpl?: typeof fetch;
}): Promise<Record<string, unknown>>;

export function executeConfidentialChatCompletion(options: {
  privateKeyHex?: string;
  apiKey?: string;
  byok?: { provider?: string; apiKey: string; model?: string };
  prompt?: string;
  messages?: Array<{ role: string; content: string }>;
  model?: string;
  maxTokens?: number;
  paxiomApiUrl?: string;
  requireHardwareTee?: boolean;
  maxAmountAtomic?: bigint | number | string;
  fetchImpl?: typeof fetch;
}): Promise<Record<string, unknown>>;

export function computeAtomicClearingSplit(
  grossAmountAtomic: bigint | number | string,
  feeBps?: number
): {
  grossAmountAtomic: bigint;
  clearingFeeAtomic: bigint;
  sellerNetAtomic: bigint;
  feeBps: number;
};

export function buyPaxiomCreditPack(options: {
  privateKeyHex: string;
  packUsd?: 1 | 5 | 25 | 100;
  topUpToken?: string | null;
  paxiomApiUrl?: string;
  fetchImpl?: typeof fetch;
}): Promise<{
  ok: true;
  packUsd: number;
  packId: string;
  toppedUpExistingKey: boolean;
  bearerCreditToken: string;
  apiKey: string;
  creditUnitsAtomic: number;
  expiresAtSec: number;
  openaiBaseUrl: string;
  settlementTxHash: string | null;
}>;

export function ensureOrLoadLocalAgentWallet(options?: {
  privateKeyHex?: string;
  walletPath?: string;
  createIfMissing?: boolean;
}): {
  address: string;
  privateKeyHex: string;
  walletPath: string | null;
  createdNew: boolean;
  source: string;
};

export function generateClientConfigSnippet(options?: {
  target?: 'openclaw' | 'cline' | 'roo' | 'continue' | 'env';
  host?: string;
  port?: number;
  defaultModel?: string;
  proxyToken?: string;
}): string;

export function startLocalOpenAiX402Proxy(options?: {
  host?: string;
  port?: number;
  paxiomApiUrl?: string;
  defaultModel?: string;
  privateKeyHex?: string;
  apiKey?: string;
  walletPath?: string;
  createWalletIfMissing?: boolean;
  maxPerCallUsd?: number;
  confidential?: boolean;
  verifyReceipts?: boolean;
  proxyToken?: string;
  allowLan?: boolean;
  fetchImpl?: typeof fetch;
}): Promise<{
  server: import('node:http').Server;
  host: string;
  port: number;
  baseUrl: string;
  openAiBaseUrl: string;
  walletInfo: { address: string; walletPath: string | null; createdNew: boolean } | null;
  stats: Record<string, unknown>;
  close: () => Promise<void>;
}>;

export interface PaxiomGuardInspectionResult {
  ok: boolean;
  demoPreview?: boolean;
  verdict: 'CLEAN' | 'BLOCKED' | 'SANITIZED';
  allowed: boolean;
  riskLevel: 'none' | 'low' | 'high' | 'critical';
  findings: Array<Record<string, unknown>>;
  toolCallVerdicts: Array<{ id: string; tool: string; allowed: boolean; reasons: Array<Record<string, unknown>> }>;
  sanitizedContext: string;
  redactedSecretsCount: number;
  clearanceBinding: {
    trustedIntentSha256: string;
    untrustedContextSha256: string;
    proposedToolCallsSha256: string;
    evaluatedToolsCount: number;
    evaluatedAtIso: string;
  };
  latencyMs: number;
  paymentReceiptHeader?: string | null;
  receiptVerification?: Record<string, unknown> | null;
}

export class PaxiomToolConfinementError extends Error {
  code: string;
  verdict: string;
  riskLevel: string;
  findings: Array<Record<string, unknown>>;
  toolCallVerdicts: Array<Record<string, unknown>>;
  inspection: PaxiomGuardInspectionResult | null;
  constructor(message: string, inspection?: PaxiomGuardInspectionResult);
}

export function inspectPromptInjection(options: {
  trustedIntent?: string | Array<unknown>;
  untrustedContext?: string | Array<unknown>;
  messages?: Array<Record<string, unknown>>;
  proposedToolCalls?: Array<Record<string, unknown>>;
  tools?: Array<Record<string, unknown>>;
  policy?: Record<string, unknown>;
  apiKey?: string;
  privateKeyHex?: string;
  demoPreview?: boolean;
  maxSpendAtomic?: bigint | number;
  paxiomApiUrl?: string;
  verifyReceipt?: boolean;
  fetchImpl?: typeof fetch;
}): Promise<PaxiomGuardInspectionResult>;

export function assertToolCallsConfined(
  options: Parameters<typeof inspectPromptInjection>[0]
): Promise<PaxiomGuardInspectionResult>;

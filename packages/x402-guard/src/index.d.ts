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
export function keccak256Hex(input: string | Uint8Array): string;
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

export const AWS_NITRO_ROOT_CA_FINGERPRINT_SHA256: string;
export const AWS_EC2_MILAN_OVMF_LAUNCH_MEASUREMENT_HEX: string;

export function verifyNitroTpmAttestationOffline(
  nitroTpmAttestation: Record<string, unknown> | string,
  options?: {
    expectedX25519PublicKeyBase64?: string | null;
    expectedEnclaveKeyId?: string | null;
    expectedGuestCodeSha256?: string | null;
    expectedAllowlistCommitmentSha256?: string | null;
    expectedPcr0Hex?: string | null;
    expectedPcr4Hex?: string | null;
    expectedPcr7Hex?: string | null;
    expectedPcr12Hex?: string | null;
    requireNonZeroPcr0?: boolean;
    requireCleanCmdlinePcr12?: boolean;
    maxAttestationAgeMs?: number | null;
    maxFutureSkewMs?: number;
    trustedRootFingerprintsSha256?: string[];
    skipCertTimeCheck?: boolean;
    nowMs?: number;
  }
): {
  valid: boolean;
  reason?: string;
  moduleId?: string | null;
  digest?: string | null;
  timestampMs?: number | null;
  pcr0Hex?: string | null;
  pcr4Hex?: string | null;
  pcr7Hex?: string | null;
  pcr12Hex?: string | null;
  pcrs?: Record<string, string>;
  rootCaFingerprintSha256?: string;
  leafSubject?: string;
  userData?: string | null;
};

export function verifyAmdSevSnpAttestationOffline(
  descriptor: Record<string, unknown>,
  options?: {
    trustedArkFingerprintsSha256?: string[];
    trustedNitroRootFingerprintsSha256?: string[];
    maxAllowedVmpl?: number;
    expectedLaunchMeasurementHex?: string | null;
    expectedGuestCodeSha256?: string | null;
    expectedAllowlistCommitmentSha256?: string | null;
    expectedPcr0Hex?: string | null;
    expectedPcr4Hex?: string | null;
    expectedPcr7Hex?: string | null;
    expectedPcr12Hex?: string | null;
    requireMeasuredBoot?: boolean;
    requireZeroOperatorAccess?: boolean;
    allowUnpinnedMeasuredBoot?: boolean;
    maxAttestationAgeMs?: number | null;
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
  migrateMaDisabled?: boolean;
  policyHex?: string;
  launchMeasurementHex?: string;
  reportedTcbHex?: string;
  reportDataScheme?: string | null;
  guestCodeSha256?: string | null;
  allowlistCommitmentSha256?: string | null;
  measuredPcr0Hex?: string | null;
  measuredPcr4Hex?: string | null;
  measuredPcr12Hex?: string | null;
  measuredBootVerified?: boolean;
  nitroTpmVerification?: Record<string, unknown> | null;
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
  requireMeasuredBoot?: boolean;
  requireZeroOperatorAccess?: boolean;
  maxAllowedVmpl?: number;
  expectedLaunchMeasurementHex?: string | null;
  expectedGuestCodeSha256?: string | null;
  expectedAllowlistCommitmentSha256?: string | null;
  expectedPcr4Hex?: string | null;
  expectedPcr7Hex?: string | null;
  expectedPcr12Hex?: string | null;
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
  enclaveDescriptor: Record<string, unknown>,
  options?: {
    egressPolicy?: string;
    nonce?: string;
  }
): {
  wireBodyObj: { confidentialEnvelope: Record<string, string> };
  encryptedInputSha256: string;
  unsealConfidentialReply: (confidentialReply: Record<string, string>) => Record<string, unknown>;
};

export function verifyPaxiomReceiptOffline(
  receiptHeaderOrObj: string | Record<string, unknown>,
  rawResponseBodyText: string | null,
  options?: {
    trustedPublicKeysBase64?: string[];
    allowUnpinnedSelfSigned?: boolean;
    expectedEncryptedInputSha256?: string | null;
    expectedEncryptedOutputSha256?: string | null;
  }
): {
  valid: boolean;
  reason?: string;
  receiptId?: string;
  settlementTxHash?: string | null;
  outputHashVerified?: boolean;
  receipt?: Record<string, unknown>;
  claimBoundary?: typeof PAXIOM_CLAIM_BOUNDARY;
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
  grossAmountAtomic: string;
  paxiomFeeAtomic: string;
  sellerNetAtomic: string;
  feeBps: number;
  residualContractBalanceAtomic: string;
};

export function computeBoundNonce(
  sellerPayTo: string,
  expectedSchemaHash: string,
  salt: string
): string;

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
  trustedPublicKeysBase64?: string[];
  fetchImpl?: typeof fetch;
}): Promise<PaxiomGuardInspectionResult>;

export function assertToolCallsConfined(
  options: Parameters<typeof inspectPromptInjection>[0]
): Promise<PaxiomGuardInspectionResult>;

export const DEFAULT_CLAUDE_HOOK_MATCHER: string;
export const DEFAULT_SAFE_READONLY_TOOLS: readonly string[];

export function splitMessagesIntoIntentAndUntrustedContext(
  messages: Array<Record<string, unknown>>
): {
  trustedIntent: string;
  untrustedContext: string;
};

export function extractContextFromTranscriptFile(
  transcriptPath: string,
  options?: { maxBytes?: number }
): {
  trustedIntent: string;
  untrustedContext: string;
};

export function detectHookAgentType(
  event: Record<string, unknown> | null | undefined,
  explicitAgent?: 'auto' | 'claude' | 'cursor'
): 'claude' | 'cursor';

export function evaluateAgentPreToolHook(
  eventInput: string | Record<string, unknown>,
  options?: {
    agent?: 'auto' | 'claude' | 'cursor';
    failClosed?: boolean;
    safeReadOnlyTools?: readonly string[];
    trustedIntent?: string;
    untrustedContext?: string;
    maxTranscriptBytes?: number;
    policy?: Record<string, unknown>;
    apiKey?: string;
    privateKeyHex?: string;
    demoPreview?: boolean;
    paxiomApiUrl?: string;
    verifyReceipt?: boolean;
    fetchImpl?: typeof fetch;
  }
): Promise<{
  allowed: boolean;
  fastPathReadOnly?: boolean;
  agent: 'claude' | 'cursor';
  toolName: string;
  reason: string;
  error?: string;
  inspection: PaxiomGuardInspectionResult | null;
  stdoutJson: Record<string, unknown>;
}>;

export function installClaudeCodeHook(options?: {
  scope?: 'global' | 'project';
  projectDir?: string;
  homeDir?: string;
  matcher?: string;
  command?: string;
  demo?: boolean;
  failOpen?: boolean;
}): {
  ok: true;
  agent: 'claude';
  scope: string;
  settingsPath: string;
  matcher: string;
  command: string;
};

export function uninstallClaudeCodeHook(options?: {
  scope?: 'global' | 'project';
  projectDir?: string;
  homeDir?: string;
}): {
  ok: true;
  agent: 'claude';
  scope: string;
  settingsPath: string;
  removed: boolean;
};

export function installCursorHook(options?: {
  scope?: 'global' | 'project';
  projectDir?: string;
  homeDir?: string;
  command?: string;
  timeout?: number;
  demo?: boolean;
  failOpen?: boolean;
}): {
  ok: true;
  agent: 'cursor';
  scope: string;
  hooksPath: string;
  events: string[];
  command: string;
};

export function uninstallCursorHook(options?: {
  scope?: 'global' | 'project';
  projectDir?: string;
  homeDir?: string;
}): {
  ok: true;
  agent: 'cursor';
  scope: string;
  hooksPath: string;
  removed: boolean;
};

export type PaxiomToolGuardMiddlewareOptions = Omit<
  Parameters<typeof inspectPromptInjection>[0],
  'trustedIntent' | 'untrustedContext' | 'proposedToolCalls'
> & {
  trustedIntent?: string | ((args: unknown, toolCallOptions?: Record<string, unknown>) => string | Promise<string>);
  untrustedContext?: string | ((args: unknown, toolCallOptions?: Record<string, unknown>) => string | Promise<string>);
  onBlocked?: 'throw' | 'return_error';
  onViolation?: (
    inspection: PaxiomGuardInspectionResult,
    context: { toolName: string; args: unknown; toolCallOptions?: Record<string, unknown> }
  ) => void | Promise<void>;
  safeReadOnlyTools?: readonly string[];
};

export function wrapToolWithPaxiomGuard<TExecute extends (...args: any[]) => any>(
  toolName: string,
  executeFn: TExecute,
  options?: PaxiomToolGuardMiddlewareOptions
): (...args: Parameters<TExecute>) => Promise<Awaited<ReturnType<TExecute>>>;

export function guardVercelTools<TTools extends Record<string, any>>(
  toolsMap: TTools,
  options?: PaxiomToolGuardMiddlewareOptions
): TTools;

export const SUPPORTED_NEOCLOUD_HARDWARE_MODES: readonly ['gateway_tee_only', 'gpu_tee_verified'];

export interface NeocloudX402SidecarOptions {
  upstreamUrl?: string;
  upstreamBearerKey?: string;
  operatorEntity?: string;
  regionZone?: string;
  gridZone?: string;
  country?: string;
  gpuTeeAttested?: boolean;
  hardwareMode?: 'gateway_tee_only' | 'gpu_tee_verified' | null;
  supportedModels?: string[];
  payTo: string;
  pricePerCallAtomic?: bigint | number | string;
  leaseBearerKeys?: string[];
  facilitatorUrl?: string | null;
  facilitatorHeaders?: Record<string, string>;
  receiptPrivateKeyPem?: string | null;
  receiptKeyId?: string | null;
  fetchImpl?: typeof fetch;
  maxBodyBytes?: number;
  upstreamTimeoutMs?: number;
  disclosureMode?: 'zero_topology' | 'facility_only' | 'full';
}

export declare const SUPPORTED_PRIVACY_PROFILES: readonly string[];
export declare const SUPPORTED_EXECUTION_POSTURES: readonly string[];
export declare const SUPPORTED_PERSISTENCE_MODES: readonly string[];
export declare const SUPPORTED_DISCLOSURE_MODES: readonly string[];

export function buildConsumerPrivacyPostureHeaders(options?: {
  privacyProfile?: string;
  executionPosture?: string;
  persistenceMode?: string;
  disclosureMode?: string;
}): Record<string, string>;

export function createNeocloudX402Sidecar(options: NeocloudX402SidecarOptions): {
  server: import('node:http').Server;
  handleHttp: (req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) => Promise<void>;
  buildManifest: () => Record<string, unknown>;
  buildWellKnownKeys: () => { keys: Array<{ keyId: string; algorithm: 'ed25519'; publicKeyBase64: string; publicKey: string }> };
  zeroizeRamSecrets: () => void;
  isZeroized: () => boolean;
  receiptKeyId: string;
  receiptPublicKeyBase64: string;
  getPublicKeyPem: () => string;
  getStats: () => Record<string, unknown>;
};

export function startNeocloudX402Sidecar(
  options: NeocloudX402SidecarOptions & { host?: string; port?: number }
): Promise<
  ReturnType<typeof createNeocloudX402Sidecar> & {
    host: string;
    port: number;
    baseUrl: string;
    manifestUrl: string;
    keysUrl: string;
    openAiBaseUrl: string;
    close: () => Promise<void>;
  }
>;

export function computeBrokerBinaryMerkleRoot(hexHashes: string[]): string;

export function verifyBrokerIntervalWitnessOffline(
  rollupOrWitness: Record<string, unknown>
): {
  valid: boolean;
  reason?: string;
  scheme?: string;
  disclosureMode?: string;
  doi?: string;
  brokerId?: string | null;
  leaseId?: string | null;
  singleLeaseContiguous?: boolean;
  verifiedEntries?: number;
  uniqueTenantCount?: number;
  disclosedLeafCounts?: { tenant: number; facility: number; routing: number };
  startRoot?: string;
  endRoot?: string;
  receiptMerkleRoot?: string;
  metrics?: Record<string, unknown>;
};

export function fetchAndVerifyBrokerRollup(
  rollupUrl: string,
  options?: {
    rollupKey?: string;
    disclosure?: 'zero_topology' | 'facility_only' | 'full' | '';
    fetchImpl?: typeof fetch;
  }
): Promise<
  ReturnType<typeof verifyBrokerIntervalWitnessOffline> & {
    rollup: Record<string, unknown>;
  }
>;

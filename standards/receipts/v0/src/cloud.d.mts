export const DEFAULT_PAXIOM_CLOUD_URL: string;

export interface CloudVaultSinkOptions {
  apiKey: string;
  baseUrl?: string;
  project?: string;
  environment?: string;
  alertWebhookUrl?: string;
  autoSettleCheck?: boolean;
  timeoutMs?: number;
  throwOnError?: boolean;
  onError?: (err: unknown) => void;
  fetch?: typeof globalThis.fetch;
  fetchImpl?: typeof globalThis.fetch;
}

export interface CloudVaultReceiptIngestOptions {
  output?: unknown;
  expectedIssuerPublicKeys?: string[];
  expectedPayTo?: string;
  project?: string;
  environment?: string;
  alertWebhookUrl?: string;
  autoSettleCheck?: boolean;
}

export interface CloudVaultGuardIngestOptions {
  project?: string;
  environment?: string;
  alertWebhookUrl?: string;
}

export interface CloudVaultIngestResult {
  ok: boolean;
  status: number;
  entry?: Record<string, unknown>;
  chainHeadHash?: string;
  error?: { code?: string; message?: string };
}

export interface CloudVaultListOptions {
  kind?: 'receipt' | 'guard_event';
  trustState?: string;
  project?: string;
  environment?: string;
  limit?: number;
}

export interface CloudVaultListResult {
  ok: boolean;
  status: number;
  entries?: Array<Record<string, unknown>>;
  total?: number;
  chainHeadHash?: string | null;
  error?: { code?: string; message?: string };
}

export interface CloudVaultExportOptions {
  format?: 'json' | 'csv';
  kind?: 'receipt' | 'guard_event';
  project?: string;
  environment?: string;
}

export interface CloudVaultExportResult {
  ok: boolean;
  status: number;
  format: 'json' | 'csv';
  csv?: string;
  entries?: Array<Record<string, unknown>>;
  chainHeadHash?: string | null;
  integrityValid?: boolean;
  error?: { code?: string; message?: string };
}

export interface PaxiomCloudVaultSink {
  (item: unknown, extra?: CloudVaultReceiptIngestOptions & CloudVaultGuardIngestOptions): Promise<CloudVaultIngestResult>;
  ingestReceipt(receipt: unknown, extra?: CloudVaultReceiptIngestOptions): Promise<CloudVaultIngestResult>;
  ingestGuardEvent(event: unknown, extra?: CloudVaultGuardIngestOptions): Promise<CloudVaultIngestResult>;
  listEntries(filters?: CloudVaultListOptions): Promise<CloudVaultListResult>;
  exportAudit(options?: CloudVaultExportOptions): Promise<CloudVaultExportResult>;
}

export function resolveCloudVaultOrigin(rawBaseUrl?: string): string;
export function createCloudVaultSink(options: CloudVaultSinkOptions): PaxiomCloudVaultSink;
export function paxiomCloud(options: CloudVaultSinkOptions): PaxiomCloudVaultSink;

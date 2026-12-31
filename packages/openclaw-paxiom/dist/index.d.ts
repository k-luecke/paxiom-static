export declare const PAXIOM_PLUGIN_ID = "paxiom";
export declare const PAXIOM_PLUGIN_VERSION = "0.10.0";
export declare const DEFAULT_PROXY_PORT = 4020;

export type PaxiomModelDefinition = {
  id: string;
  name: string;
  api: "openai-completions";
  reasoning: boolean;
  input: Array<"text">;
  cost: {
    input: number;
    output: number;
    cacheRead: number;
    cacheWrite: number;
  };
  contextWindow: number;
  maxTokens: number;
};

export declare const PAXIOM_OPENCLAW_MODELS: readonly PaxiomModelDefinition[];
export declare function buildPaxiomProviderModels(baseUrl?: string, geoPolicy?: string): {
  baseUrl: string;
  apiKey: string;
  api: "openai-completions";
  headers: Record<string, string>;
  models: PaxiomModelDefinition[];
};
export declare function getActiveProxyPort(): number;
export declare function buildPaxiomProviderPlugin(pluginConfig?: Record<string, unknown>): Record<string, unknown>;
export declare const plugin: {
  id: string;
  name: string;
  description: string;
  version: string;
  register: (api: Record<string, unknown>) => void;
};
export default plugin;

export declare function inspectOpenClawToolCall(options?: Record<string, unknown>): Promise<Record<string, unknown>>;

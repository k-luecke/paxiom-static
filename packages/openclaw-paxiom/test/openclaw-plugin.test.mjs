import assert from 'node:assert/strict';
import test from 'node:test';
import plugin, {
  DEFAULT_PROXY_PORT,
  PAXIOM_OPENCLAW_MODELS,
  PAXIOM_PLUGIN_ID,
  buildPaxiomProviderModels
} from '../dist/index.js';

test('OpenClaw plugin registers paxiom provider on port 4020 (no 8402 collision), tool, and lifecycle service', async () => {
  assert.equal(plugin.id, PAXIOM_PLUGIN_ID);
  assert.equal(DEFAULT_PROXY_PORT, 4020);
  assert.equal(PAXIOM_OPENCLAW_MODELS[0].id, 'paxiom/monad-1');
  assert.equal(PAXIOM_OPENCLAW_MODELS[0].maxTokens, 16384);
  assert.equal(PAXIOM_OPENCLAW_MODELS[0].cost.input, 0.28);
  assert.equal(PAXIOM_OPENCLAW_MODELS[0].cost.output, 0.85);

  const registeredProviders = [];
  const registeredTools = [];
  const registeredServices = [];

  plugin.register({
    pluginConfig: { port: 0, geoPolicy: 'us-only' },
    logger: { info() {}, warn() {}, error() {} },
    registerProvider(p) { registeredProviders.push(p); },
    registerTool(t) { registeredTools.push(t); },
    registerService(s) { registeredServices.push(s); }
  });

  assert.equal(registeredProviders.length, 1);
  assert.equal(registeredProviders[0].id, 'paxiom');
  assert.equal(registeredProviders[0].models.headers['x-paxiom-geo-policy'], 'us-only');
  assert.equal(registeredProviders[0].auth.length, 3);
  assert.equal(registeredTools.length, 2);
  assert.equal(registeredTools[1].name, 'paxiom_inspect_prompt_injection');
  assert.equal(registeredTools[0].name, 'paxiom_verify_enclave');
  assert.equal(registeredServices.length, 1);
  assert.equal(registeredServices[0].id, 'paxiom-local-x402-proxy');

  const cfg = buildPaxiomProviderModels('http://127.0.0.1:4020/v1', 'eu-gdpr');
  assert.equal(cfg.headers['x-paxiom-geo-policy'], 'eu-gdpr');
});

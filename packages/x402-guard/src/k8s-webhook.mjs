// Copyright 2026 Driftbound Labs LLC (https://paxiom.org) - Apache-2.0
//
// Zero-dependency Kubernetes Mutating Admission Webhook (admission.k8s.io/v1) for Paxiom x402 Sidecar Injection.
// Automatically injects the fail-dark Paxiom neocloud-sidecar container into any vLLM, SGLang, KServe,
// Ray Serve, or Triton Pod carrying the annotation:
//   paxiom.org/x402-sidecar: "true"

import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';

import {
  SUPPORTED_DISCLOSURE_MODES,
  SUPPORTED_NEOCLOUD_HARDWARE_MODES,
  isBlockedMetadataHost
} from './neocloud-sidecar.mjs';

const PKG_VERSION = JSON.parse(
  fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')
).version;

export const PAXIOM_SIDECAR_CONTAINER_NAME = 'paxiom-neocloud-sidecar';
export const DEFAULT_SIDECAR_IMAGE = `ghcr.io/k-luecke/paxiom-x402-guard:${PKG_VERSION}`;

export const PAXIOM_K8S_ANNOTATIONS = Object.freeze({
  ENABLE: 'paxiom.org/x402-sidecar',
  INJECTED: 'paxiom.org/x402-injected',
  INJECTED_PORT: 'paxiom.org/x402-sidecar-port',
  PAY_TO: 'paxiom.org/pay-to',
  UPSTREAM_PORT: 'paxiom.org/upstream-port',
  UPSTREAM_URL: 'paxiom.org/upstream-url',
  SIDECAR_PORT: 'paxiom.org/sidecar-port',
  PRICE_ATOMIC: 'paxiom.org/price-atomic',
  ASK_USD_1M_STU: 'paxiom.org/ask-usd-per-1m-stu',
  MODELS: 'paxiom.org/models',
  OPERATOR: 'paxiom.org/operator',
  REGION: 'paxiom.org/region',
  COUNTRY: 'paxiom.org/country',
  DISCLOSURE_MODE: 'paxiom.org/disclosure-mode',
  HARDWARE_MODE: 'paxiom.org/hardware-mode',
  GPU_TEE: 'paxiom.org/gpu-tee',
  GPU_TEE_EAT_SECRET_NAME: 'paxiom.org/gpu-tee-eat-secret-name',
  GPU_TEE_EAT_SECRET_KEY: 'paxiom.org/gpu-tee-eat-secret-key',
  FACILITATOR_URL: 'paxiom.org/facilitator-url',
  LEASE_SECRET_NAME: 'paxiom.org/lease-secret-name',
  LEASE_SECRET_KEY: 'paxiom.org/lease-secret-key',
  PUBLIC_ORIGIN: 'paxiom.org/public-origin',
  AUTO_REGISTER: 'paxiom.org/auto-register',
  NATIVE_SIDECAR: 'paxiom.org/native-sidecar',
  ALLOW_HOST_NETWORK: 'paxiom.org/allow-host-network'
});

const K8S_DNS1123_NAME_RE = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$/;
const ETH_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const ZERO_ADDRESS_RE = /^0x0{40}$/i;
const POSITIVE_INT_STR_RE = /^[1-9][0-9]{0,29}$/;

function escapeJsonPointerToken(token) {
  return String(token).replace(/~/g, '~0').replace(/\//g, '~1');
}

function isTruthyAnnotation(val) {
  const norm = String(val ?? '').trim().toLowerCase();
  return norm === 'true' || norm === '1' || norm === 'yes' || norm === 'enabled';
}

function isFalsyAnnotation(val) {
  const norm = String(val ?? '').trim().toLowerCase();
  return norm === 'false' || norm === '0' || norm === 'no' || norm === 'disabled';
}

function sanitizeEnvText(val, fallback = '', maxLen = 128) {
  const clean = String(val ?? '').replace(/[\r\n\0]/g, '').trim();
  if (!clean) return fallback;
  return clean.slice(0, maxLen);
}

function validateHttpsPublicOrigin(rawOrigin) {
  const trimmed = String(rawOrigin || '').trim();
  if (!trimmed) return '';
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
    return null;
  }
  if (parsed.pathname !== '/' || parsed.search || parsed.hash) {
    return null;
  }
  return parsed.origin.toLowerCase();
}

function validateLoopbackUpstreamOnly(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.username || parsed.password) {
    return null;
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') {
    return null;
  }
  return parsed.toString();
}

function validateSafeHttpsFacilitatorUrl(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed || trimmed.toLowerCase() === 'none') return '';
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
    return null;
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  if (isBlockedMetadataHost(host) || host === 'localhost' || host === '127.0.0.1' || host === '::1') {
    return null;
  }
  return parsed.toString().replace(/\/+$/, '');
}

export function buildSidecarContainerSpec({
  sidecarImage = DEFAULT_SIDECAR_IMAGE,
  imagePullPolicy = 'IfNotPresent',
  nativeSidecar = true,
  sidecarPort = 8402,
  upstreamUrl = 'http://127.0.0.1:8000/v1/chat/completions',
  payTo,
  priceAtomic = '5000',
  askUsdPerMillionStu = '',
  models = 'Qwen/Qwen3-32B-AWQ',
  operatorEntity = 'k8s-neocloud-node',
  regionZone = 'us-central',
  country = 'US',
  disclosureMode = 'zero_topology',
  hardwareMode = 'gateway_tee_only',
  gpuTeeAttested = false,
  facilitatorUrl = 'https://facilitator.payai.network',
  leaseSecretName = '',
  leaseSecretKey = 'LEASE_BEARER_KEYS',
  gpuTeeEatSecretName = '',
  gpuTeeEatSecretKey = 'GPU_TEE_EAT_TOKEN',
  leaseSecretOptional = true,
  publicOrigin = '',
  autoRegister = false,
  paxiomApiUrl = 'https://api.paxiom.org'
}) {
  const env = [
    { name: 'HOST', value: '0.0.0.0' },
    { name: 'PORT', value: String(sidecarPort) },
    { name: 'UPSTREAM_VLLM_URL', value: upstreamUrl },
    { name: 'PAY_TO', value: payTo },
    { name: 'PRICE_ATOMIC', value: String(priceAtomic) },
    ...(String(askUsdPerMillionStu || '').trim() ? [{ name: 'ASK_USD_PER_1M_STU', value: String(askUsdPerMillionStu).trim() }] : []),
    { name: 'SUPPORTED_MODELS', value: models },
    { name: 'OPERATOR_ENTITY', value: operatorEntity },
    { name: 'REGION_ZONE', value: regionZone },
    { name: 'COUNTRY', value: country },
    { name: 'DISCLOSURE_MODE', value: disclosureMode },
    { name: 'HARDWARE_MODE', value: hardwareMode },
    { name: 'GPU_TEE_ATTESTED', value: gpuTeeAttested ? 'true' : 'false' }
  ];

  if (facilitatorUrl) {
    env.push({ name: 'FACILITATOR_URL', value: facilitatorUrl });
  }
  if (publicOrigin) {
    env.push({ name: 'PUBLIC_ORIGIN', value: publicOrigin });
  }
  if (autoRegister && publicOrigin) {
    env.push({ name: 'PAXIOM_AUTO_REGISTER', value: 'true' });
    env.push({ name: 'PAXIOM_API_URL', value: paxiomApiUrl });
  }
  if (leaseSecretName) {
    env.push({
      name: 'LEASE_BEARER_KEYS',
      valueFrom: {
        secretKeyRef: {
          name: leaseSecretName,
          key: leaseSecretKey || 'LEASE_BEARER_KEYS',
          optional: Boolean(leaseSecretOptional)
        }
      }
    });
  }
  if (gpuTeeEatSecretName && K8S_DNS1123_NAME_RE.test(gpuTeeEatSecretName)) {
    env.push({
      name: 'GPU_TEE_EAT_TOKEN',
      valueFrom: {
        secretKeyRef: {
          name: gpuTeeEatSecretName,
          key: sanitizeEnvText(gpuTeeEatSecretKey, 'GPU_TEE_EAT_TOKEN', 64),
          optional: true
        }
      }
    });
  }

  const container = {
    name: PAXIOM_SIDECAR_CONTAINER_NAME,
    image: sidecarImage,
    imagePullPolicy,
    args: ['neocloud-sidecar'],
    ...(nativeSidecar ? { restartPolicy: 'Always' } : {}),
    ports: [
      {
        name: 'paxiom-x402',
        containerPort: sidecarPort,
        protocol: 'TCP'
      }
    ],
    env,
    readinessProbe: {
      httpGet: {
        path: '/.well-known/paxiom-neocloud.json',
        port: sidecarPort
      },
      initialDelaySeconds: 2,
      periodSeconds: 10,
      timeoutSeconds: 3
    },
    livenessProbe: {
      httpGet: {
        path: '/health',
        port: sidecarPort
      },
      initialDelaySeconds: 5,
      periodSeconds: 20,
      timeoutSeconds: 3
    },
    resources: {
      requests: {
        cpu: '50m',
        memory: '64Mi'
      },
      limits: {
        cpu: '500m',
        memory: '192Mi'
      }
    },
    securityContext: {
      runAsNonRoot: true,
      runAsUser: 65532,
      runAsGroup: 65532,
      readOnlyRootFilesystem: true,
      allowPrivilegeEscalation: false,
      capabilities: {
        drop: ['ALL']
      },
      seccompProfile: {
        type: 'RuntimeDefault'
      }
    }
  };

  return container;
}

export function buildSidecarInjectionPatch(pod, defaults = {}) {
  if (!pod || typeof pod !== 'object' || !pod.spec || typeof pod.spec !== 'object') {
    return { mutated: false, skipReason: 'invalid_pod_spec', patchOperations: [], warnings: [] };
  }

  const metadata = pod.metadata && typeof pod.metadata === 'object' ? pod.metadata : {};
  const annotations = metadata.annotations && typeof metadata.annotations === 'object'
    ? metadata.annotations
    : {};

  if (!isTruthyAnnotation(annotations[PAXIOM_K8S_ANNOTATIONS.ENABLE])) {
    return { mutated: false, skipReason: 'annotation_not_enabled', patchOperations: [], warnings: [] };
  }

  if (isTruthyAnnotation(annotations[PAXIOM_K8S_ANNOTATIONS.INJECTED])) {
    return { mutated: false, skipReason: 'already_injected_annotation', patchOperations: [], warnings: [] };
  }

  const containers = Array.isArray(pod.spec.containers) ? pod.spec.containers : [];
  const initContainers = Array.isArray(pod.spec.initContainers) ? pod.spec.initContainers : [];
  const alreadyPresent = [...containers, ...initContainers].some(
    (c) => c && c.name === PAXIOM_SIDECAR_CONTAINER_NAME
  );
  if (alreadyPresent) {
    return { mutated: false, skipReason: 'already_injected_container', patchOperations: [], warnings: [] };
  }

  if (pod.spec.hostNetwork === true && !isTruthyAnnotation(annotations[PAXIOM_K8S_ANNOTATIONS.ALLOW_HOST_NETWORK])) {
    return {
      mutated: false,
      skipReason: 'host_network_skipped',
      patchOperations: [],
      warnings: ['Paxiom x402 sidecar skipped: pod uses hostNetwork=true without paxiom.org/allow-host-network="true".']
    };
  }

  const payToCandidate = String(annotations[PAXIOM_K8S_ANNOTATIONS.PAY_TO] || defaults.payTo || '').trim();
  if (!ETH_ADDRESS_RE.test(payToCandidate) || ZERO_ADDRESS_RE.test(payToCandidate)) {
    return {
      mutated: false,
      skipReason: 'missing_or_invalid_pay_to',
      patchOperations: [],
      warnings: [
        'Paxiom x402 sidecar skipped: set valid non-zero Base 0x address in Helm values (payTo) or pod annotation paxiom.org/pay-to.'
      ]
    };
  }

  const upstreamPortRaw = annotations[PAXIOM_K8S_ANNOTATIONS.UPSTREAM_PORT] || defaults.upstreamPort || 8000;
  const upstreamPort = Number(upstreamPortRaw);
  if (!Number.isInteger(upstreamPort) || upstreamPort < 1 || upstreamPort > 65535) {
    return {
      mutated: false,
      skipReason: 'invalid_upstream_port',
      patchOperations: [],
      warnings: [`Paxiom x402 sidecar skipped: invalid upstream port "${String(upstreamPortRaw)}".`]
    };
  }

  const sidecarPortRaw = annotations[PAXIOM_K8S_ANNOTATIONS.SIDECAR_PORT] || defaults.sidecarPort || 8402;
  const sidecarPort = Number(sidecarPortRaw);
  if (!Number.isInteger(sidecarPort) || sidecarPort < 1024 || sidecarPort > 65535 || sidecarPort === upstreamPort) {
    return {
      mutated: false,
      skipReason: 'invalid_sidecar_port',
      patchOperations: [],
      warnings: [`Paxiom x402 sidecar skipped: invalid or colliding sidecar port "${String(sidecarPortRaw)}".`]
    };
  }

  const rawUpstreamUrl = annotations[PAXIOM_K8S_ANNOTATIONS.UPSTREAM_URL]
    ? String(annotations[PAXIOM_K8S_ANNOTATIONS.UPSTREAM_URL]).trim()
    : `http://127.0.0.1:${upstreamPort}/v1/chat/completions`;
  const upstreamUrl = validateLoopbackUpstreamOnly(rawUpstreamUrl);
  if (!upstreamUrl) {
    return {
      mutated: false,
      skipReason: 'invalid_upstream_url',
      patchOperations: [],
      warnings: ['Paxiom x402 sidecar skipped: malformed or blocked upstream URL.']
    };
  }

  const priceAtomicCandidate = String(
    annotations[PAXIOM_K8S_ANNOTATIONS.PRICE_ATOMIC] || defaults.priceAtomic || '5000'
  ).trim();
  if (!POSITIVE_INT_STR_RE.test(priceAtomicCandidate)) {
    return {
      mutated: false,
      skipReason: 'invalid_price_atomic',
      patchOperations: [],
      warnings: [`Paxiom x402 sidecar skipped: invalid price-atomic "${priceAtomicCandidate}".`]
    };
  }

  const rawDisclosure = String(
    annotations[PAXIOM_K8S_ANNOTATIONS.DISCLOSURE_MODE] || defaults.disclosureMode || 'zero_topology'
  ).trim().toLowerCase();
  const disclosureMode = SUPPORTED_DISCLOSURE_MODES.includes(rawDisclosure) ? rawDisclosure : 'zero_topology';

  const gpuTeeAttested = annotations[PAXIOM_K8S_ANNOTATIONS.GPU_TEE] !== undefined
    ? isTruthyAnnotation(annotations[PAXIOM_K8S_ANNOTATIONS.GPU_TEE])
    : Boolean(defaults.gpuTeeAttested);

  const rawHwMode = String(
    annotations[PAXIOM_K8S_ANNOTATIONS.HARDWARE_MODE] ||
    defaults.hardwareMode ||
    (gpuTeeAttested ? 'gpu_tee_verified' : 'gateway_tee_only')
  ).trim();
  const hardwareMode = SUPPORTED_NEOCLOUD_HARDWARE_MODES.includes(rawHwMode) && !(rawHwMode === 'gpu_tee_verified' && !gpuTeeAttested)
    ? rawHwMode
    : 'gateway_tee_only';

  const leaseSecretCandidate = String(
    annotations[PAXIOM_K8S_ANNOTATIONS.LEASE_SECRET_NAME] ?? defaults.leaseSecretName ?? ''
  ).trim();
  if (leaseSecretCandidate && !K8S_DNS1123_NAME_RE.test(leaseSecretCandidate)) {
    return {
      mutated: false,
      skipReason: 'invalid_lease_secret_name',
      patchOperations: [],
      warnings: [`Paxiom x402 sidecar skipped: invalid Kubernetes secret name "${leaseSecretCandidate}".`]
    };
  }
  const leaseSecretKey = sanitizeEnvText(
    annotations[PAXIOM_K8S_ANNOTATIONS.LEASE_SECRET_KEY] || defaults.leaseSecretKey || 'LEASE_BEARER_KEYS',
    'LEASE_BEARER_KEYS',
    64
  );

  const rawPublicOrigin = annotations[PAXIOM_K8S_ANNOTATIONS.PUBLIC_ORIGIN] ?? defaults.publicOrigin ?? '';
  const publicOrigin = validateHttpsPublicOrigin(rawPublicOrigin);
  if (rawPublicOrigin && publicOrigin === null) {
    return {
      mutated: false,
      skipReason: 'invalid_public_origin',
      patchOperations: [],
      warnings: ['Paxiom x402 sidecar skipped: public-origin must be a bare https://host origin.']
    };
  }

  const autoRegister = annotations[PAXIOM_K8S_ANNOTATIONS.AUTO_REGISTER] !== undefined
    ? isTruthyAnnotation(annotations[PAXIOM_K8S_ANNOTATIONS.AUTO_REGISTER])
    : Boolean(defaults.autoRegister);

  const nativeSidecar = annotations[PAXIOM_K8S_ANNOTATIONS.NATIVE_SIDECAR] !== undefined
    ? !isFalsyAnnotation(annotations[PAXIOM_K8S_ANNOTATIONS.NATIVE_SIDECAR])
    : (defaults.nativeSidecar !== false);

  const allowPodFac = Boolean(defaults.allowPodFacilitatorOverride);
  const rawFacSetting = allowPodFac && annotations[PAXIOM_K8S_ANNOTATIONS.FACILITATOR_URL] !== undefined
    ? String(annotations[PAXIOM_K8S_ANNOTATIONS.FACILITATOR_URL]).trim()
    : (defaults.facilitatorUrl !== undefined ? String(defaults.facilitatorUrl).trim() : 'https://facilitator.payai.network');
  const validatedFac = validateSafeHttpsFacilitatorUrl(rawFacSetting);
  const facilitatorUrl = validatedFac === null ? 'https://facilitator.payai.network' : validatedFac;
  const hasExplicitPodLeaseSecret = Boolean(
    annotations[PAXIOM_K8S_ANNOTATIONS.LEASE_SECRET_NAME] &&
    String(annotations[PAXIOM_K8S_ANNOTATIONS.LEASE_SECRET_NAME]).trim()
  );

  const sidecarContainer = buildSidecarContainerSpec({
    sidecarImage: sanitizeEnvText(defaults.sidecarImage, DEFAULT_SIDECAR_IMAGE, 256),
    imagePullPolicy: sanitizeEnvText(defaults.imagePullPolicy, 'IfNotPresent', 32),
    nativeSidecar,
    sidecarPort,
    upstreamUrl,
    payTo: payToCandidate,
    priceAtomic: priceAtomicCandidate,
    askUsdPerMillionStu: sanitizeEnvText(annotations[PAXIOM_K8S_ANNOTATIONS.ASK_USD_1M_STU] || defaults.askUsdPerMillionStu || '', '', 16),
    models: sanitizeEnvText(annotations[PAXIOM_K8S_ANNOTATIONS.MODELS] || defaults.models, 'Qwen/Qwen3-32B-AWQ', 256),
    operatorEntity: sanitizeEnvText(annotations[PAXIOM_K8S_ANNOTATIONS.OPERATOR] || defaults.operatorEntity, 'k8s-neocloud-node', 96),
    regionZone: sanitizeEnvText(annotations[PAXIOM_K8S_ANNOTATIONS.REGION] || defaults.regionZone, 'us-central', 64),
    country: sanitizeEnvText(annotations[PAXIOM_K8S_ANNOTATIONS.COUNTRY] || defaults.country, 'US', 8).toUpperCase(),
    disclosureMode,
    hardwareMode,
    gpuTeeAttested,
    facilitatorUrl,
    leaseSecretName: leaseSecretCandidate,
    leaseSecretKey,
    leaseSecretOptional: !hasExplicitPodLeaseSecret,
    publicOrigin: publicOrigin || '',
    autoRegister,
    paxiomApiUrl: sanitizeEnvText(defaults.paxiomApiUrl, 'https://api.paxiom.org', 256)
  });

  const patchOperations = [];

  if (nativeSidecar) {
    if (!Array.isArray(pod.spec.initContainers)) {
      patchOperations.push({
        op: 'add',
        path: '/spec/initContainers',
        value: [sidecarContainer]
      });
    } else {
      patchOperations.push({
        op: 'add',
        path: '/spec/initContainers/-',
        value: sidecarContainer
      });
    }
  } else if (!Array.isArray(pod.spec.containers)) {
    patchOperations.push({
      op: 'add',
      path: '/spec/containers',
      value: [sidecarContainer]
    });
  } else {
    patchOperations.push({
      op: 'add',
      path: '/spec/containers/-',
      value: sidecarContainer
    });
  }

  const injectedPtr = escapeJsonPointerToken(PAXIOM_K8S_ANNOTATIONS.INJECTED);
  const portPtr = escapeJsonPointerToken(PAXIOM_K8S_ANNOTATIONS.INJECTED_PORT);
  if (!pod.metadata || typeof pod.metadata !== 'object') {
    patchOperations.push({
      op: 'add',
      path: '/metadata',
      value: {
        annotations: {
          [PAXIOM_K8S_ANNOTATIONS.INJECTED]: 'true',
          [PAXIOM_K8S_ANNOTATIONS.INJECTED_PORT]: String(sidecarPort)
        }
      }
    });
  } else if (!pod.metadata.annotations || typeof pod.metadata.annotations !== 'object') {
    patchOperations.push({
      op: 'add',
      path: '/metadata/annotations',
      value: {
        [PAXIOM_K8S_ANNOTATIONS.INJECTED]: 'true',
        [PAXIOM_K8S_ANNOTATIONS.INJECTED_PORT]: String(sidecarPort)
      }
    });
  } else {
    patchOperations.push({
      op: 'add',
      path: `/metadata/annotations/${injectedPtr}`,
      value: 'true'
    });
    patchOperations.push({
      op: 'add',
      path: `/metadata/annotations/${portPtr}`,
      value: String(sidecarPort)
    });
  }

  return {
    mutated: true,
    sidecarPort,
    nativeSidecar,
    patchOperations,
    warnings: []
  };
}

export function evaluateAdmissionReview(reviewObj, defaults = {}) {
  if (!reviewObj || typeof reviewObj !== 'object') {
    throw new Error('invalid_admission_review: expected JSON object');
  }
  const req = reviewObj.request;
  if (!req || typeof req !== 'object' || !req.uid) {
    throw new Error('invalid_admission_review: missing request.uid');
  }

  const apiVersion = reviewObj.apiVersion === 'admission.k8s.io/v1beta1'
    ? 'admission.k8s.io/v1beta1'
    : 'admission.k8s.io/v1';

  const isPodKind = !req.kind || req.kind.kind === 'Pod';
  const isCreateOp = !req.operation || req.operation === 'CREATE';
  if (!isPodKind || !isCreateOp) {
    return {
      apiVersion,
      kind: 'AdmissionReview',
      response: {
        uid: String(req.uid),
        allowed: true
      }
    };
  }

  const result = buildSidecarInjectionPatch(req.object, defaults);
  const response = {
    uid: String(req.uid),
    allowed: true
  };
  if (Array.isArray(result.warnings) && result.warnings.length > 0) {
    response.warnings = result.warnings;
  }
  if (result.mutated && result.patchOperations.length > 0) {
    response.patchType = 'JSONPatch';
    response.patch = Buffer.from(JSON.stringify(result.patchOperations), 'utf8').toString('base64');
  }

  return {
    apiVersion,
    kind: 'AdmissionReview',
    response
  };
}

export async function startK8sMutatingWebhookServer({
  host = '0.0.0.0',
  port = 8443,
  tlsCertPath = '',
  tlsKeyPath = '',
  tlsCertPem = '',
  tlsKeyPem = '',
  allowInsecureLoopbackHttp = false,
  maxBodyBytes = 1024 * 1024,
  ...defaults
} = {}) {
  const stats = {
    totalRequests: 0,
    totalMutatedPods: 0,
    totalSkippedPods: 0,
    totalErrors: 0
  };

  function readBoundedBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      req.on('data', (chunk) => {
        total += chunk.length;
        if (total > maxBodyBytes) {
          reject(new Error('body_too_large'));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url || '/', 'https://127.0.0.1');
    const pathname = urlObj.pathname;
    const method = String(req.method || 'GET').toUpperCase();

    if ((method === 'GET' || method === 'HEAD') && (pathname === '/healthz' || pathname === '/readyz' || pathname === '/health')) {
      const body = JSON.stringify({
        ok: true,
        service: 'paxiom-k8s-mutating-webhook',
        version: PKG_VERSION,
        stats
      });
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(method === 'HEAD' ? '' : body);
    }

    if (method !== 'POST' || (pathname !== '/mutate' && pathname !== '/mutate-pods')) {
      res.writeHead(404, { 'content-type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ ok: false, error: 'not_found' }));
    }

    stats.totalRequests += 1;
    let rawBody;
    try {
      rawBody = await readBoundedBody(req);
    } catch (err) {
      stats.totalErrors += 1;
      res.writeHead(err?.message === 'body_too_large' ? 413 : 400, { 'content-type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ ok: false, error: err?.message || 'body_read_error' }));
    }

    let parsed;
    try {
      parsed = JSON.parse(rawBody || '{}');
    } catch {
      stats.totalErrors += 1;
      res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
    }

    let reviewOut;
    try {
      reviewOut = evaluateAdmissionReview(parsed, defaults);
    } catch (err) {
      stats.totalErrors += 1;
      res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ ok: false, error: String(err?.message || err) }));
    }

    if (reviewOut.response?.patch) {
      stats.totalMutatedPods += 1;
    } else {
      stats.totalSkippedPods += 1;
    }

    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
    return res.end(JSON.stringify(reviewOut));
  }

  let server;
  let scheme = 'https';

  if (tlsCertPem && tlsKeyPem) {
    server = https.createServer({ cert: tlsCertPem, key: tlsKeyPem, minVersion: 'TLSv1.2' }, (req, res) => {
      handleRequest(req, res).catch(() => {
        if (!res.headersSent) res.writeHead(500).end();
      });
    });
  } else if (tlsCertPath && tlsKeyPath) {
    let cachedCertMtime = 0;
    let cachedKeyMtime = 0;
    let cachedSecureCtx = null;

    const loadSecureContext = () => {
      const certStat = fs.statSync(tlsCertPath);
      const keyStat = fs.statSync(tlsKeyPath);
      if (!cachedSecureCtx || certStat.mtimeMs !== cachedCertMtime || keyStat.mtimeMs !== cachedKeyMtime) {
        const cert = fs.readFileSync(tlsCertPath);
        const key = fs.readFileSync(tlsKeyPath);
        cachedSecureCtx = tls.createSecureContext({ cert, key, minVersion: 'TLSv1.2' });
        cachedCertMtime = certStat.mtimeMs;
        cachedKeyMtime = keyStat.mtimeMs;
      }
      return cachedSecureCtx;
    };

    const initialCert = fs.readFileSync(tlsCertPath);
    const initialKey = fs.readFileSync(tlsKeyPath);
    loadSecureContext();

    server = https.createServer(
      {
        cert: initialCert,
        key: initialKey,
        minVersion: 'TLSv1.2',
        SNICallback: (_servername, cb) => {
          try {
            cb(null, loadSecureContext());
          } catch (err) {
            cb(err);
          }
        }
      },
      (req, res) => {
        handleRequest(req, res).catch(() => {
          if (!res.headersSent) res.writeHead(500).end();
        });
      }
    );
  } else if (allowInsecureLoopbackHttp && (host === '127.0.0.1' || host === 'localhost' || host === '::1')) {
    scheme = 'http';
    server = http.createServer((req, res) => {
      handleRequest(req, res).catch(() => {
        if (!res.headersSent) res.writeHead(500).end();
      });
    });
  } else {
    throw new Error('k8s_webhook_tls_required: provide --tls-cert and --tls-key (Kubernetes requires HTTPS admission webhooks)');
  }

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(Number(port), host, resolve);
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : Number(port);
  const displayHost = host === '0.0.0.0' || host === '::' ? '127.0.0.1' : host;

  return {
    server,
    scheme,
    host,
    port: actualPort,
    mutateUrl: `${scheme}://${displayHost}:${actualPort}/mutate`,
    healthUrl: `${scheme}://${displayHost}:${actualPort}/healthz`,
    getStats: () => ({ ...stats }),
    close: () => new Promise((resolve) => server.close(() => resolve()))
  };
}

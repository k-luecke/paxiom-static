import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import test from 'node:test';

import {
  PAXIOM_K8S_ANNOTATIONS,
  PAXIOM_SIDECAR_CONTAINER_NAME,
  buildSidecarInjectionPatch,
  canonicalizeJcs,
  createNeocloudX402Sidecar,
  evaluateAdmissionReview,
  startK8sMutatingWebhookServer
} from '../src/index.mjs';

const TEST_PAY_TO = '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4';

test('Kubernetes Mutating Admission Webhook injects hardened native K8s 1.29+ sidecar and enforces idempotency', async () => {
  const vllmPod = {
    apiVersion: 'v1',
    kind: 'Pod',
    metadata: {
      name: 'vllm-qwen3-0',
      namespace: 'ai-inference',
      annotations: {
        'paxiom.org/x402-sidecar': 'true',
        'paxiom.org/models': 'Qwen/Qwen3-32B-AWQ',
        'paxiom.org/lease-secret-name': 'tenant-lease-keys',
        'paxiom.org/public-origin': 'https://gpu.cluster.example',
        'paxiom.org/auto-register': 'true'
      }
    },
    spec: {
      containers: [
        {
          name: 'vllm',
          image: 'vllm/vllm-openai:v0.7.3',
          ports: [{ containerPort: 8000 }]
        }
      ]
    }
  };

  const reviewReq = {
    apiVersion: 'admission.k8s.io/v1',
    kind: 'AdmissionReview',
    request: {
      uid: 'req-uid-1001',
      kind: { group: '', version: 'v1', kind: 'Pod' },
      operation: 'CREATE',
      object: vllmPod
    }
  };

  const webhook = await startK8sMutatingWebhookServer({
    host: '127.0.0.1',
    port: 0,
    allowInsecureLoopbackHttp: true,
    payTo: TEST_PAY_TO,
    disclosureMode: 'zero_topology'
  });

  try {
    const healthRes = await fetch(webhook.healthUrl);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.ok, true);

    const mutateRes = await fetch(webhook.mutateUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(reviewReq)
    });
    assert.equal(mutateRes.status, 200);
    const out = await mutateRes.json();
    assert.equal(out.response.uid, 'req-uid-1001');
    assert.equal(out.response.allowed, true);
    assert.equal(out.response.patchType, 'JSONPatch');
    assert.ok(out.response.patch);

    const ops = JSON.parse(Buffer.from(out.response.patch, 'base64').toString('utf8'));
    const initOp = ops.find((o) => o.path === '/spec/initContainers');
    assert.ok(initOp, 'Expected native sidecar injection into /spec/initContainers');
    const injected = initOp.value[0];
    assert.equal(injected.name, PAXIOM_SIDECAR_CONTAINER_NAME);
    assert.equal(injected.restartPolicy, 'Always');
    assert.equal(injected.securityContext.runAsNonRoot, true);
    assert.equal(injected.securityContext.runAsUser, 65532);
    assert.equal(injected.securityContext.readOnlyRootFilesystem, true);
    assert.deepEqual(injected.securityContext.capabilities.drop, ['ALL']);

    const envMap = Object.fromEntries(
      injected.env.map((e) => [e.name, e.value !== undefined ? e.value : e.valueFrom])
    );
    assert.equal(envMap.PAY_TO, TEST_PAY_TO);
    assert.equal(envMap.DISCLOSURE_MODE, 'zero_topology');
    assert.equal(envMap.UPSTREAM_VLLM_URL, 'http://127.0.0.1:8000/v1/chat/completions');
    assert.equal(envMap.PUBLIC_ORIGIN, 'https://gpu.cluster.example');
    assert.equal(envMap.PAXIOM_AUTO_REGISTER, 'true');
    assert.equal(envMap.LEASE_BEARER_KEYS.secretKeyRef.name, 'tenant-lease-keys');

    // Idempotency: already-injected pods must not be mutated twice
    const alreadyInjectedPod = {
      ...vllmPod,
      metadata: {
        ...vllmPod.metadata,
        annotations: {
          ...vllmPod.metadata.annotations,
          [PAXIOM_K8S_ANNOTATIONS.INJECTED]: 'true'
        }
      }
    };
    const secondPass = buildSidecarInjectionPatch(alreadyInjectedPod, { payTo: TEST_PAY_TO });
    assert.equal(secondPass.mutated, false);
    assert.equal(secondPass.skipReason, 'already_injected_annotation');

    // HostNetwork pods and missing payTo pods fail open cleanly with AdmissionResponse warnings
    const hostNetReview = evaluateAdmissionReview({
      apiVersion: 'admission.k8s.io/v1',
      kind: 'AdmissionReview',
      request: {
        uid: 'req-hostnet',
        kind: { group: '', version: 'v1', kind: 'Pod' },
        operation: 'CREATE',
        object: {
          metadata: { annotations: { 'paxiom.org/x402-sidecar': 'true' } },
          spec: { hostNetwork: true, containers: [{ name: 'cni', image: 'busybox' }] }
        }
      }
    }, { payTo: TEST_PAY_TO });
    assert.equal(hostNetReview.response.allowed, true);
    assert.equal(hostNetReview.response.patch, undefined);
    assert.equal(hostNetReview.response.warnings.length, 1);

    // Legacy containers mode when paxiom.org/native-sidecar="false"
    const legacyPatch = buildSidecarInjectionPatch({
      metadata: {
        annotations: {
          'paxiom.org/x402-sidecar': 'true',
          'paxiom.org/native-sidecar': 'false'
        }
      },
      spec: { containers: [{ name: 'vllm', image: 'vllm/vllm-openai:v0.7.3' }] }
    }, { payTo: TEST_PAY_TO });
    assert.equal(legacyPatch.mutated, true);
    assert.equal(legacyPatch.nativeSidecar, false);
    assert.equal(legacyPatch.patchOperations[0].path, '/spec/containers/-');
    assert.equal(legacyPatch.patchOperations[0].value.restartPolicy, undefined);
  } finally {
    await webhook.close();
  }
});

test('Neocloud sidecar autoRegister signs valid Ed25519 Proof-of-Possession for /v1/attestation/renew and attaches X-Paxiom-Attestation', async () => {
  const sidecar = createNeocloudX402Sidecar({
    payTo: TEST_PAY_TO,
    publicOrigin: 'https://gpu-node-01.cluster.example',
    autoRegister: true,
    disclosureMode: 'zero_topology',
    leaseBearerKeys: ['lease_k8s_01'],
    fetchImpl: async (url, init) => {
      if (String(url).endsWith('/v1/attestation/renew')) {
        const body = JSON.parse(init.body);
        const wellKnown = sidecar.buildWellKnownKeys();
        const keyEntry = wellKnown.keys.find((k) => k.keyId === body.keyId);
        assert.ok(keyEntry, 'Expected matching keyId in /.well-known/x402-keys.json');

        const canonical = canonicalizeJcs({
          action: 'paxiom.attestation.renew.v0',
          origin: body.origin,
          payTo: body.payTo,
          timestamp: body.timestamp
        });
        const pubKeyObj = crypto.createPublicKey({
          key: {
            kty: 'OKP',
            crv: 'Ed25519',
            x: Buffer.from(keyEntry.publicKey, 'base64').toString('base64url')
          },
          format: 'jwk'
        });
        const sigValid = crypto.verify(
          null,
          Buffer.from(canonical, 'utf8'),
          pubKeyObj,
          Buffer.from(body.proofSignature, 'base64')
        );
        assert.equal(sigValid, true, 'Ed25519 origin ownership PoP signature must verify against sidecar well-known key');
        return new Response(JSON.stringify({
          ok: true,
          attestationToken: 'paxiom_att_live_k8s_token_v0',
          tier: 'verified',
          expiresAt: '2026-12-22T12:00:00.000Z'
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({
        id: 'cmpl_1',
        object: 'chat.completion',
        model: 'Qwen/Qwen3-32B-AWQ',
        choices: [{ index: 0, message: { role: 'assistant', content: 'ok' }, finish_reason: 'stop' }]
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
  });

  const renewOut = await sidecar.renewPaxiomAttestation();
  assert.equal(renewOut.ok, true);
  assert.equal(renewOut.tier, 'verified');

  await new Promise((resolve) => sidecar.server.listen(0, '127.0.0.1', resolve));
  const port = sidecar.server.address().port;
  try {
    const knock = await fetch(`http://127.0.0.1:${port}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'Qwen/Qwen3-32B-AWQ', messages: [{ role: 'user', content: 'hi' }] })
    });
    assert.equal(knock.status, 402);
    assert.equal(knock.headers.get('x-paxiom-attestation'), 'paxiom_att_live_k8s_token_v0');

    const leaseCall = await fetch(`http://127.0.0.1:${port}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer lease_k8s_01'
      },
      body: JSON.stringify({ model: 'Qwen/Qwen3-32B-AWQ', messages: [{ role: 'user', content: 'hi' }] })
    });
    assert.equal(leaseCall.status, 200);
    assert.equal(leaseCall.headers.get('x-paxiom-attestation'), 'paxiom_att_live_k8s_token_v0');
  } finally {
    await new Promise((resolve) => sidecar.server.close(resolve));
    sidecar.zeroizeRamSecrets();
  }
});

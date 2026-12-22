# Copyright 2026 Driftbound Labs LLC (https://paxiom.org) - Apache-2.0
#
# Pre-baked, zero-dependency, non-root OCI container for:
#   1. Kubernetes / GPU Broker Neocloud Sidecar (default: neocloud-sidecar)
#   2. Kubernetes Mutating Admission Webhook Injector (k8s-webhook)
#   3. Local OpenAI-to-x402 Guard Proxy & Enclave Verifier (proxy / verify-enclave)

FROM node:22-alpine

LABEL org.opencontainers.image.source="https://github.com/k-luecke/paxiom-static"
LABEL org.opencontainers.image.url="https://paxiom.org/cloud.html"
LABEL org.opencontainers.image.documentation="https://github.com/k-luecke/paxiom-static/tree/main/packages/k8s/helm/paxiom-x402"
LABEL org.opencontainers.image.title="Paxiom x402 Guard & Kubernetes Sidecar"
LABEL org.opencontainers.image.description="Fail-dark vLLM/SGLang x402 Base USDC sidecar, Kubernetes mutating webhook injector, and AMD SEV-SNP enclave verifier"
LABEL org.opencontainers.image.licenses="Apache-2.0"

ENV NODE_ENV=production

WORKDIR /app

COPY package.json LICENSE README.md reference-pcr-measurements.json server.json smithery.yaml /app/
COPY bin /app/bin
COPY src /app/src
COPY contracts /app/contracts

RUN chmod -R a+rX /app && chmod a+x /app/bin/paxiom-x402-guard.mjs

USER 65532:65532

EXPOSE 8402 8443

ENTRYPOINT ["node", "/app/bin/paxiom-x402-guard.mjs"]
CMD ["neocloud-sidecar"]

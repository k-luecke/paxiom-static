# Paxiom x402 Kubernetes Sidecar Injector & GPU Gateway (`paxiom-x402`)

Zero-dependency Kubernetes Helm chart that converts any **`vLLM`**, **`SGLang`**, **`KServe`**, **`Ray Serve`**, or **`vllm-project/production-stack`** GPU workload into a dual-mode **Committed Enterprise Lease (`$0` fee) + Base USDC `x402 v2` Spot Clearing** endpoint via a single Pod annotation (`paxiom.org/x402-sidecar: "true"`).

## 1. Install via Helm (Zero Prerequisites, No `cert-manager` Required)

```bash
# Option A: Install from Paxiom HTTPS Helm Repository
helm repo add paxiom https://paxiom.org/charts
helm repo update

helm install paxiom-x402 paxiom/paxiom-x402 \
  --namespace paxiom-system --create-namespace \
  --set defaults.payTo=0xYourBaseUsdcTreasuryAddress \
  --set defaults.disclosureMode=zero_topology

# Option B: Install directly from GHCR OCI Registry
helm install paxiom-x402 oci://ghcr.io/k-luecke/charts/paxiom-x402 \
  --version 0.9.10 \
  --namespace paxiom-system --create-namespace \
  --set defaults.payTo=0xYourBaseUsdcTreasuryAddress
```

## 2. Annotate Any Existing `vLLM` or `SGLang` Workload

Add `paxiom.org/x402-sidecar: "true"` to any Pod template (`Deployment`, `StatefulSet`, `KServe` `InferenceService`, `LeaderWorkerSet`):

```yaml
metadata:
  annotations:
    paxiom.org/x402-sidecar: "true"
    paxiom.org/models: "Qwen/Qwen3-32B-AWQ"
    paxiom.org/disclosure-mode: "zero_topology"
```

Or patch a live `vLLM` deployment in place:

```bash
kubectl patch deployment vllm-qwen3 -p '{
  "spec": {
    "template": {
      "metadata": {
        "annotations": {
          "paxiom.org/x402-sidecar": "true",
          "paxiom.org/disclosure-mode": "zero_topology"
        }
      }
    }
  }
}'
```

On Pod creation, the webhook injects `ghcr.io/k-luecke/paxiom-x402-guard:0.9.10` (`<80 ms` boot, `UID 65532`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `0` third-party npm dependencies) as a native Kubernetes `1.29+` sidecar (`restartPolicy: Always`) on port `8402` forwarding to `127.0.0.1:8000`:

1. **Committed Enterprise / Broker Leases (`$0` Fee):** Requests presenting `Authorization: Bearer <LEASE_KEY>` pass straight to `vLLM` with zero surcharge and receive an `Ed25519` `Payment-Receipt` (`paxiom.receipt.v0`).
2. **Idle Sub-Hour / Spot Gap Clearing (`x402 v2` Base USDC):** Unleased requests receive an `HTTP 402` challenge (`eip155:8453` Base USDC) and clear via `secp256k1` `ecrecover` + replay protection before touching GPU silicon.
3. **Fail-Dark Privacy (`zero_topology`):** Blinds internal cluster, datacenter, and routing topology by default.

## 3. Opt-In Paxiom Network Registration (`clearinghouse.autoRegister=true`)

To list your cluster's public ingress URL in Paxiom's live `GET https://api.paxiom.org/v1/directory/feed` and attach rolling 1-hour CA-signed `X-Paxiom-Attestation` trust headers automatically:

```bash
helm upgrade --install paxiom-x402 paxiom/paxiom-x402 \
  --namespace paxiom-system --create-namespace \
  --set defaults.payTo=0xYourBaseUsdcTreasuryAddress \
  --set clearinghouse.autoRegister=true \
  --set clearinghouse.publicOrigin=https://gpu.your-domain.com
```

## 4. Supported Pod Annotations

| Annotation | Default | Description |
| :--- | :--- | :--- |
| `paxiom.org/x402-sidecar` | `"false"` | Set `"true"` to inject the fail-dark Paxiom `x402` sidecar |
| `paxiom.org/pay-to` | `defaults.payTo` | Base Mainnet `0x` USDC recipient address |
| `paxiom.org/upstream-port` | `"8000"` | Local Pod loopback port for `vLLM` / `SGLang` |
| `paxiom.org/sidecar-port` | `"8402"` | Exposed Paxiom sidecar port |
| `paxiom.org/price-atomic` | `"5000"` | Base USDC atomic price per spot call (`5000` = `$0.005`) |
| `paxiom.org/models` | `defaults.models` | Comma-separated served model IDs |
| `paxiom.org/disclosure-mode` | `"zero_topology"` | `zero_topology` \| `facility_only` \| `full` |
| `paxiom.org/lease-secret-name` | `""` | Kubernetes `Secret` in Pod namespace containing `LEASE_BEARER_KEYS` |
| `paxiom.org/public-origin` | `""` | Public `https://` origin for rolling CA attestation renewal |
| `paxiom.org/auto-register` | `"false"` | Auto-register origin via `POST /v1/attestation/renew` |
| `paxiom.org/native-sidecar` | `"true"` | Set `"false"` on legacy Kubernetes `1.26-1.28` clusters |

## GitOps (`helm template` / ArgoCD / Flux)

When rendering manifests offline with `helm template` (such as in ArgoCD or Flux), set `--set webhook.certManager.enabled=true --set webhook.certManager.issuerRef.name=<your-issuer>` so TLS certificates are managed declaratively rather than via Helm `lookup`.

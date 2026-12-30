# GPU Compute Broker & RVI Collateral Templates (`@paxiom/x402-guard@0.9.10`)

Drop-in deployment templates that convert raw brokered GPU slices into dual-mode **Paxiom Fail-Dark Enterprise Leases + Base USDC `x402 v2` Spot Clearing** in under 60 seconds, with zero external npm dependencies and offline-verifiable interval witnesses.

## 0. Native Kubernetes Helm Chart & Zero-Touch Pod Annotation (`paxiom.org/x402-sidecar: "true"`)

Install once per cluster (zero `cert-manager` prerequisite, pre-baked non-root OCI image `ghcr.io/k-luecke/paxiom-x402-guard:0.9.10` with `<80 ms` cold start and `0` runtime npm network calls), then annotate any existing `vLLM`, `SGLang`, `KServe`, or `Ray Serve` workload:

```bash
helm repo add paxiom https://paxiom.org/charts && helm repo update
helm install paxiom-x402 paxiom/paxiom-x402 \
  --namespace paxiom-system --create-namespace \
  --set defaults.payTo=0xYourBaseUsdcTreasury \
  --set defaults.disclosureMode=zero_topology

# Annotate any existing vLLM Deployment to inject the fail-dark x402 sidecar automatically:
kubectl patch deployment my-vllm -p '{"spec":{"template":{"metadata":{"annotations":{"paxiom.org/x402-sidecar":"true"}}}}}'
```

Full Helm chart values & `clearinghouse.autoRegister` docs: [`packages/k8s/helm/paxiom-x402`](../../../k8s/helm/paxiom-x402/README.md).

## 1. GPU Marketplace Boot Templates

| Marketplace / Environment | Template | Isolation & Fail-Dark Defaults |
| :--- | :--- | :--- |
| **Compute Exchange / STU Token Forwards** (6-month STU forward pools & heterogeneous bare-metal/TEE neoclouds) | [`compute-exchange-stu-blind-tee.yaml`](./compute-exchange-stu-blind-tee.yaml) | CUDA-Graph Hopper `CC-On` / Blackwell `TEE-IO` (zero `--enforce-eager` penalty), `ES384` NRAs EAT `eat_nonce` binding, 3-layer blind routing (`surrogate_anywhere`, `shatter_multi_provider`, `require_gpu_tee`), & `paxiom.stu.v1` `X-Paxiom-STU-Units` |
| **SF Compute** (sub-hour Kubernetes H100/H200 blocks) | [`sfcompute-k8s-vllm-x402.yaml`](./sfcompute-k8s-vllm-x402.yaml) | `vLLM` bound to `127.0.0.1:8000` inside pod; sidecar on `:8402` with `DISCLOSURE_MODE=zero_topology` and dropped Linux capabilities |
| **Shadeform** (30+ GPU clouds via `/v1/instances/create` or Shadeform MCP) | [`shadeform-cloud-init-vllm-x402.yaml`](./shadeform-cloud-init-vllm-x402.yaml) | `swapoff -a`, `fs.suid_dumpable=0`, `LimitCORE=0`, `127.0.0.1:8000` loopback `vLLM`, `0600` `/etc/paxiom/sidecar.env` |
| **Prime Intellect & Hyperbolic** (bare-metal Docker GPU instances) | [`prime-intellect-docker-compose.yml`](./prime-intellect-docker-compose.yml) | `internal: true` Docker bridge hiding `vLLM` from host ports; `ulimits.core: 0`; sidecar exposed on `:8402` |

### Dual-Mode Routing on Every Node
1. **Committed Enterprise / Broker Leases (`$0` `x402` Fee):** Callers presenting `Authorization: Bearer <LEASE_KEY>` (configured in `LEASE_BEARER_KEYS`) route directly through to `vLLM` at zero per-call surcharge and still receive an Ed25519-signed `Payment-Receipt` (`paxiom.receipt.v0`).
2. **Idle Sub-Hour / Spot Gap Monetization (`x402 v2` Base USDC):** Unleased requests receive an `HTTP 402` challenge (`eip155:8453` Base USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) and settle via `secp256k1` `ecrecover` + replay guard before hitting GPU silicon.
3. **Consumer-Selectable 3D Fail-Dark Privacy:** Supports `DISCLOSURE_MODE` (`zero_topology` | `facility_only` | `full`) so cluster operators never leak upstream datacenter IDs, power pricing, or model routing topology when `zero_topology` is selected.

### Verify Your Running Sidecar
```bash
curl -fsSL http://127.0.0.1:8402/.well-known/paxiom-neocloud.json | jq .
curl -fsSL http://127.0.0.1:8402/health | jq .
```

---

## 2. Insurance, SPV Debt & GPU RVI Underwriter Intake (`format=bordereau`)

When brokered GPU nodes route through the Paxiom SEV-SNP clearing desk (`https://api.paxiom.org`), lenders and Lloyd's / specialty RVI coverholders can pull either a **cryptographic JSON interval witness** (`paxiom.interval-witness.v2`) or a standardized 22-column **Collateral Performance & Risk-Control Bordereau CSV** (`format=bordereau`) keyed by policy **Unique Market Reference (`UMR`)**:

```bash
# 1. Pull standardized 22-column RVI / Specialty Bordereau CSV (keyed by UMR)
curl -fsSL "https://api.paxiom.org/v1/partner/rollup?brokerId=demo-rvi-witness&format=bordereau&umr=B0801RVI2027DEMO" \
  -H "Authorization: Bearer pxr_demo_rvi_witness_2027_public_verify"

# 2. Independently verify the underlying 4-leaf salted Merkle witness & receipt root offline (zero topology leaked)
npx -y @paxiom/x402-guard verify-rollup \
  "https://api.paxiom.org/v1/partner/rollup?brokerId=demo-rvi-witness&includeWitness=true" \
  --rollup-key pxr_demo_rvi_witness_2027_public_verify \
  --disclosure zero_topology
```

### Bordereau Schema Columns (22 Fields)
- **Slip & Collateral Binding:** `umr_policy_reference`, `coverholder_or_broker_id`, `collateral_tranche_lease_id`, `reporting_period_from_utc`, `reporting_period_to_utc`
- **Compliance & Privacy Posture:** `witness_standard` (`paxiom.interval-witness.v2`), `disclosure_posture` (`zero_topology` | `facility_only` | `full`), `bis_allied_export_compliant` (`TRUE` / `FALSE` without unmasking facility location)
- **Arm's-Length Utilization & SLA:** `verified_arm_length_calls`, `distinct_blinded_obligor_count` (HMAC cardinality without naming tenants), `sla_failover_events`, `p50_settlement_latency_ms`, `p95_settlement_latency_ms`
- **HBM Wear & Affirmative Loss Control:** `productive_prompt_tokens`, `productive_completion_tokens`, `kv_compaction_hbm_tokens_saved`, `thermal_hallucination_loop_tokens_cut`, `affirmative_hijack_loss_events_prevented`
- **Cryptographic Audit Roots:** `interval_start_root_sha256`, `interval_closing_state_root_sha256`, `ed25519_receipt_merkle_root_sha256`, `single_tranche_chain_contiguous`

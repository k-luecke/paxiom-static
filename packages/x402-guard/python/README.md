# `paxiom-x402-guard` (`0.4.0`)

Zero-dependency Python (`>= 3.10`) pre-sign `x402` wire firewall, offline `AMD SEV-SNP` (`VMPL0`) silicon attestation verifier, `VirTEE/snpguest` raw report bundle exporter, and OpenAI SDK verified-compute helper.

## Install & CLI Quick Start

```bash
pip install paxiom-x402-guard

# 1. Verify live AMD SEV-SNP silicon attestation report & REPORT_DATA key binding
paxiom-x402-guard verify-enclave https://api.paxiom.org

# 2. Export raw 1,184-byte report.bin + VLEK/ASK/ARK PEMs for Red Hat/AMD VirTEE snpguest
paxiom-x402-guard export-snpguest-bundle ./snp-audit https://api.paxiom.org

# 3. Audit an x402 endpoint for 10^16 decimal quote bombs & Permit2 hazards
paxiom-x402-guard preflight https://api.paxiom.org/v1/chat/completions --method POST
```

## Drop-In OpenAI Python SDK Usage (`https://api.paxiom.org/v1`)

```python
from openai import OpenAI

client = OpenAI(
    api_key="pxm_live_...",  # Mint via https://paxiom.org/cloud.html#mpp
    base_url="https://api.paxiom.org/v1",
)

resp = client.chat.completions.create(
    model="paxiom-spot-auto",
    messages=[{"role": "user", "content": "Hello from verified KYB hardware."}],
)
print(resp.choices[0].message.content)
```

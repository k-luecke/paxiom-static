# `paxiom-x402-guard` (`0.5.0`)

Zero-dependency Python (`>= 3.10`) pre-sign `x402` wire firewall, offline `AMD SEV-SNP` (`VMPL0`, `DEBUG=0`, `paxiom.sev-snp.v2`) silicon attestation verifier, `VirTEE/snpguest` raw report bundle exporter, and OpenAI SDK verified-compute helper.

## Install & CLI Quick Start

```bash
pip install paxiom-x402-guard

# 1. Verify live AMD SEV-SNP silicon attestation report & REPORT_DATA key binding
paxiom-x402-guard verify-enclave https://api.paxiom.org

# 2. Export raw 1,184-byte report.bin + VLEK/ASVK/ARK PEMs for Red Hat/AMD VirTEE snpguest
paxiom-x402-guard export-snpguest-bundle https://api.paxiom.org ./snp-bundle
snpguest verify certs ./snp-bundle && snpguest verify attestation ./snp-bundle ./snp-bundle/report.bin

# 3. Audit an x402 endpoint for 10^16 decimal quote bombs & Permit2 hazards
paxiom-x402-guard preflight https://api.paxiom.org/v1/chat/completions --method POST

# 4. Print ready-to-paste OpenAI-compatible config for OpenClaw, Cline, Continue, or shell env
paxiom-x402-guard print-config --target openclaw
```

## Drop-In OpenAI Python SDK Usage (`https://api.paxiom.org/v1`)

```python
from openai import OpenAI

client = OpenAI(
    api_key="<OPENAI_API_KEY>",  # Mint in 1 click with MetaMask at https://paxiom.org/cloud.html#credits
    base_url="https://api.paxiom.org/v1",
)

resp = client.chat.completions.create(
    model="paxiom/monad-1",
    messages=[{"role": "user", "content": "Verify silicon-attested reasoning."}],
)
print(resp.choices[0].message.content)
```

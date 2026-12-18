# `paxiom-x402-guard` (`0.6.0`)


## Standalone `AMD SEV-SNP` Prompt-Injection & Tool-Call Firewall (`0.0%` AgentDojo ASR)

Protect **Anthropic, OpenAI, LangChain, and FastAPI** agents from indirect prompt injection and hijacked tool calls inside `AMD SEV-SNP` encrypted RAM (`<5 ms`, zero LLM key handover):

```bash
paxiom-x402-guard inspect --demo
```

```python
import os
from paxiom_x402_guard import assert_tool_calls_confined

# Raises PaxiomToolConfinementError if untrusted external data taints any tool argument.
clearance = assert_tool_calls_confined(
    api_key=os.environ["PAXIOM_API_KEY"],  # https://paxiom.org/cloud.html#guard ($29/mo or $5 pack)
    trusted_intent=user_prompt,
    untrusted_context=scraped_email_or_rag_chunk,
    proposed_tool_calls=proposed_calls,
)
```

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

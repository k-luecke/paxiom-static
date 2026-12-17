from __future__ import annotations

import argparse
import json
import sys
import urllib.request

from . import (
    DEFAULT_PAXIOM_API_URL,
    evaluate_pre_sign_challenge,
    export_snpguest_bundle,
    fetch_and_verify_enclave_attestation,
)


def main() -> None:
    parser = argparse.ArgumentParser(prog="paxiom-x402-guard")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify-enclave")
    p_ver.add_argument("api_url", nargs="?", default=DEFAULT_PAXIOM_API_URL)
    p_ver.add_argument("--guest-sha256", default=None)
    p_ver.add_argument("--require-zero-operator", action="store_true")

    p_exp = sub.add_parser("export-snpguest-bundle")
    p_exp.add_argument("out_dir", nargs="?", default="./snp-audit")
    p_exp.add_argument("api_url", nargs="?", default=DEFAULT_PAXIOM_API_URL)

    p_pre = sub.add_parser("preflight")
    p_pre.add_argument("url")
    p_pre.add_argument("--method", default="GET")
    p_pre.add_argument("--max-usd", type=float, default=0.10)

    p_cfg = sub.add_parser("print-config")
    p_cfg.add_argument("--target", default="openclaw", choices=["openclaw", "cline", "continue", "env"])
    p_cfg.add_argument("--port", type=int, default=4020)
    p_cfg.add_argument("--model", default="paxiom/monad-1")

    args = parser.parse_args()
    if args.cmd == "print-config":
        base_v1 = f"http://127.0.0.1:{args.port}/v1"
        if args.target == "openclaw":
            print(json.dumps({
                "models": {
                    "providers": {
                        "paxiom": {
                            "baseUrl": base_v1,
                            "apiKey": "x402-local",
                            "api": "openai-completions",
                            "models": [{"id": args.model, "name": "Paxiom Monad-1 (AMD SEV-SNP Verified)", "reasoning": True, "input": ["text"], "contextWindow": 32768, "maxTokens": 4096}]
                        }
                    }
                }
            }, indent=2))
        elif args.target == "cline":
            print(json.dumps({"apiProvider": "openai-compatible", "openAiBaseUrl": base_v1, "openAiApiKey": "x402-local", "openAiModelId": args.model}, indent=2))
        elif args.target == "continue":
            print(f"models:\n  - name: Paxiom Monad-1 (x402 Verified)\n    provider: openai\n    model: {args.model}\n    apiBase: {base_v1}\n    apiKey: x402-local")
        else:
            print(f'export OPENAI_BASE_URL="{base_v1}"\nexport OPENAI_API_KEY="x402-local"\nexport OPENAI_MODEL="{args.model}"')
        sys.exit(0)
    if args.cmd == "verify-enclave":
        out = fetch_and_verify_enclave_attestation(
            paxiom_api_url=args.api_url,
            expected_guest_code_sha256=args.guest_sha256,
            require_zero_operator_access=args.require_zero_operator,
        )
        out.pop("descriptor", None)
        print(json.dumps(out, indent=2))
        sys.exit(0 if out["valid"] else 2)

    if args.cmd == "export-snpguest-bundle":
        out = export_snpguest_bundle(args.out_dir, args.api_url)
        print(json.dumps(out, indent=2))
        sys.exit(0)

    if args.cmd == "preflight":
        req = urllib.request.Request(args.url, method=args.method.upper(), headers={"User-Agent": "paxiom-x402-guard-py/0.5.0"})
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                print(json.dumps({"status": resp.status, "note": "Endpoint did not return HTTP 402"}, indent=2))
                sys.exit(0)
        except urllib.error.HTTPError as err:
            if err.code != 402:
                print(json.dumps({"status": err.code, "safe": False}, indent=2))
                sys.exit(2)
            body = json.loads(err.read().decode("utf-8"))
            verdict = evaluate_pre_sign_challenge(body, max_spend_atomic=int(round(args.max_usd * 1_000_000)))
            print(json.dumps(verdict, indent=2))
            sys.exit(0 if verdict["wireChecksPassed"] else 2)


if __name__ == "__main__":
    main()

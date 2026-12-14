// Always-on Base Sepolia (`eip155:84532` / `base-sepolia`) x402 v1+v2 Conformance &
// Ed25519 Delivery Receipt (`paxiom.receipt.v0`) Echo Endpoint (`/v1/testnet/x402/echo`).
//
// Purpose-built for external x402 conformance runners (e.g., OptiTransfer `x402-conformance`)
// and agentic payment gateways (e.g., PayAgentic) to exercise full unpaid 402 negotiation,
// Base Sepolia facilitator verify+settle, and cryptographic `Payment-Receipt` verification
// without gating Paxiom's free mainnet public-reference endpoints.
import { issueReceipt } from '../../standards/receipts/v0/src/issue.mjs';
import { NETWORK_CONFIGS } from './onchain-settlement.mjs';

export const DEFAULT_TESTNET_FACILITATOR_URL = 'https://x402.org/facilitator';
export const DEFAULT_TESTNET_PAY_TO = '0x9786F5532ab7d7556CDa53E3f6c2d937c9b87Bc4';
export const DEFAULT_TESTNET_PRICE_ATOMIC = '1000'; // $0.001 Base Sepolia USDC (6 decimals)
export const BASE_SEPOLIA_USDC = NETWORK_CONFIGS['eip155:84532'].usdcAddress;

async function fetchWithTimeout(fetchImpl, url, init, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  if (timer && typeof timer.unref === 'function') timer.unref();
  try {
    return await fetchImpl(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

export function normalizeTestnetNetwork(rawNetwork) {
  const cleaned = String(rawNetwork || '').trim().toLowerCase();
  if (cleaned === 'base-sepolia') return 'base-sepolia';
  return 'eip155:84532';
}

export function buildTestnetEchoPaymentRequirements(env = process.env, {
  requestedNetwork = null,
  method = 'POST'
} = {}) {
  const network = requestedNetwork
    ? normalizeTestnetNetwork(requestedNetwork)
    : normalizeTestnetNetwork(env.X402_TESTNET_NETWORK || 'eip155:84532');
  const priceAtomic = String(env.X402_TESTNET_PRICE_ATOMIC || DEFAULT_TESTNET_PRICE_ATOMIC);
  const payTo = String(env.X402_TESTNET_PAY_TO || env.X402_PAY_TO || DEFAULT_TESTNET_PAY_TO).trim();
  const resource = String(
    env.X402_TESTNET_RESOURCE_URL || 'https://api.paxiom.org/v1/testnet/x402/echo'
  ).trim();

  const accept = {
    scheme: 'exact',
    network,
    maxAmountRequired: priceAtomic,
    amount: priceAtomic,
    resource,
    description: 'Paxiom Base Sepolia x402 Conformance & Ed25519 Delivery Receipt Echo (paxiom.receipt.v0)',
    mimeType: 'application/json',
    payTo,
    maxTimeoutSeconds: 60,
    asset: BASE_SEPOLIA_USDC,
    outputSchema: {
      input: {
        discoverable: true,
        type: 'http',
        method,
        bodyType: 'json'
      },
      output: {
        ok: { type: 'boolean' },
        conformance: { type: 'string' },
        network: { type: 'string' },
        settlementTxHash: { type: 'string' },
        echo: { type: 'object' }
      }
    },
    extra: {
      name: 'USDC',
      version: '2',
      caip2: 'eip155:84532',
      receiptExtension: 'paxiom.receipt.v0'
    }
  };

  return {
    x402Version: 1,
    error: 'Payment Required: supply a Base Sepolia (eip155:84532 / base-sepolia) x402 payment header (PAYMENT-SIGNATURE or X-PAYMENT).',
    accepts: [accept]
  };
}

export async function handleTestnetX402Echo({
  method,
  urlObj,
  headers,
  rawBodyText = '',
  signingKey,
  env = process.env,
  fetchImpl = globalThis.fetch
}) {
  const queryNet = urlObj.searchParams.get('network');
  const paymentHeader = String(
    (headers && (headers['payment-signature'] || headers['x-payment'])) || ''
  ).trim();

  if (!paymentHeader) {
    const reqPayload = buildTestnetEchoPaymentRequirements(env, {
      requestedNetwork: queryNet,
      method
    });
    const encodedReq = Buffer.from(JSON.stringify(reqPayload), 'utf8').toString('base64');
    return {
      status: 402,
      headers: {
        'PAYMENT-REQUIRED': encodedReq
      },
      body: reqPayload
    };
  }

  let decodedPaymentPayload = null;
  try {
    decodedPaymentPayload = JSON.parse(Buffer.from(paymentHeader, 'base64').toString('utf8'));
  } catch {
    decodedPaymentPayload = null;
  }
  if (!decodedPaymentPayload || typeof decodedPaymentPayload !== 'object' || Array.isArray(decodedPaymentPayload)) {
    return {
      status: 400,
      headers: {},
      body: {
        ok: false,
        error: {
          code: 'invalid_payment_header',
          message: 'PAYMENT-SIGNATURE / X-PAYMENT must be a valid base64-encoded JSON object.'
        }
      }
    };
  }

  // Match client's v1 ('base-sepolia') or v2 ('eip155:84532') network label if Base Sepolia
  const clientNetworkRaw = String(
    decodedPaymentPayload.network ||
    (decodedPaymentPayload.accepted && decodedPaymentPayload.accepted.network) ||
    queryNet ||
    ''
  ).trim().toLowerCase();
  if (
    clientNetworkRaw &&
    clientNetworkRaw !== 'eip155:84532' &&
    clientNetworkRaw !== 'base-sepolia'
  ) {
    const reqPayload = buildTestnetEchoPaymentRequirements(env, { method });
    const encodedReq = Buffer.from(JSON.stringify(reqPayload), 'utf8').toString('base64');
    return {
      status: 402,
      headers: { 'PAYMENT-REQUIRED': encodedReq },
      body: {
        ...reqPayload,
        error: `Unsupported testnet network "${clientNetworkRaw}"; expected eip155:84532 or base-sepolia.`
      }
    };
  }

  const effectiveNet = clientNetworkRaw === 'base-sepolia' ? 'base-sepolia' : 'eip155:84532';
  const requirementsPayload = buildTestnetEchoPaymentRequirements(env, {
    requestedNetwork: effectiveNet,
    method
  });
  const paymentRequirements = requirementsPayload.accepts[0];

  const facilitatorUrl = String(
    env.X402_TESTNET_FACILITATOR_URL || DEFAULT_TESTNET_FACILITATOR_URL
  ).replace(/\/+$/, '');
  const verifyTimeoutMs = Number(env.FACILITATOR_VERIFY_TIMEOUT_MS) || 10_000;
  const settleTimeoutMs = Number(env.FACILITATOR_SETTLE_TIMEOUT_MS) || 15_000;

  let verifyRes;
  try {
    verifyRes = await fetchWithTimeout(fetchImpl, `${facilitatorUrl}/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        x402Version: Number(decodedPaymentPayload.x402Version) || 1,
        paymentPayload: decodedPaymentPayload,
        paymentRequirements
      })
    }, verifyTimeoutMs);
  } catch {
    return {
      status: 502,
      headers: {},
      body: {
        ok: false,
        error: {
          code: 'facilitator_unreachable',
          message: 'Base Sepolia facilitator /verify request timed out or failed.'
        }
      }
    };
  }

  if (!verifyRes.ok) {
    return {
      status: 502,
      headers: {},
      body: {
        ok: false,
        error: {
          code: 'facilitator_verify_http_error',
          message: `Base Sepolia facilitator /verify returned HTTP ${verifyRes.status}`
        }
      }
    };
  }

  const verifyJson = await verifyRes.json();
  if (!verifyJson || !verifyJson.isValid) {
    const encodedReq = Buffer.from(JSON.stringify(requirementsPayload), 'utf8').toString('base64');
    return {
      status: 402,
      headers: { 'PAYMENT-REQUIRED': encodedReq },
      body: {
        ...requirementsPayload,
        error: `Payment verification failed: ${(verifyJson && verifyJson.invalidReason) || 'invalid_payment'}`
      }
    };
  }

  let settleRes;
  try {
    settleRes = await fetchWithTimeout(fetchImpl, `${facilitatorUrl}/settle`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        x402Version: Number(decodedPaymentPayload.x402Version) || 1,
        paymentPayload: decodedPaymentPayload,
        paymentRequirements
      })
    }, settleTimeoutMs);
  } catch {
    return {
      status: 502,
      headers: {},
      body: {
        ok: false,
        error: {
          code: 'facilitator_settle_unreachable',
          message: 'Base Sepolia facilitator /settle request timed out or failed.'
        }
      }
    };
  }

  if (!settleRes.ok) {
    return {
      status: 502,
      headers: {},
      body: {
        ok: false,
        error: {
          code: 'facilitator_settle_http_error',
          message: `Base Sepolia facilitator /settle returned HTTP ${settleRes.status}`
        }
      }
    };
  }

  const settleJson = await settleRes.json();
  if (!settleJson || !settleJson.success) {
    const encodedReq = Buffer.from(JSON.stringify(requirementsPayload), 'utf8').toString('base64');
    return {
      status: 402,
      headers: { 'PAYMENT-REQUIRED': encodedReq },
      body: {
        ...requirementsPayload,
        error: `Payment settlement failed: ${(settleJson && settleJson.errorReason) || 'settlement_rejected'}`
      }
    };
  }

  let parsedEchoInput = null;
  if (method === 'POST' && rawBodyText.trim()) {
    try {
      parsedEchoInput = JSON.parse(rawBodyText);
    } catch {
      parsedEchoInput = { rawText: rawBodyText.slice(0, 1024) };
    }
  } else {
    parsedEchoInput = Object.fromEntries(urlObj.searchParams.entries());
  }

  const txHash = String(
    settleJson.transaction ||
    settleJson.txHash ||
    settleJson.transactionHash ||
    ''
  ).trim() || null;
  const payer = String(
    settleJson.payer ||
    verifyJson.payer ||
    ''
  ).trim() || undefined;

  const outputBody = {
    ok: true,
    conformance: 'x402-base-sepolia-dvp-receipt-v0',
    network: 'eip155:84532',
    asset: BASE_SEPOLIA_USDC,
    payTo: paymentRequirements.payTo,
    amountAtomic: paymentRequirements.maxAmountRequired,
    settlementTxHash: txHash,
    ...(payer ? { payer } : {}),
    issuerKeyId: signingKey.keyId,
    issuerPublicKey: signingKey.publicKey,
    receiptHeaderName: 'Payment-Receipt',
    verifyEndpoint: 'https://api.paxiom.org/v1/receipt/verify',
    verifyLiveEndpoint: 'https://api.paxiom.org/v1/receipt/verify-live',
    echo: parsedEchoInput
  };

  const issued = issueReceipt({
    privateKey: signingKey.privateKeyPem,
    issuer: {
      name: env.PAXIOM_ISSUER_NAME || 'Paxiom Base Sepolia Conformance Authority',
      uri: env.PAXIOM_ISSUER_URI || 'https://paxiom.org',
      keyId: signingKey.keyId,
      keysUri: signingKey.keysUri
    },
    service: {
      name: 'Paxiom Base Sepolia x402 Conformance Echo',
      resource: paymentRequirements.resource,
      method
    },
    request: {
      method,
      resource: paymentRequirements.resource,
      body: method === 'POST' ? rawBodyText : ''
    },
    payment: {
      scheme: 'exact',
      network: 'eip155:84532',
      asset: BASE_SEPOLIA_USDC,
      amountAtomic: paymentRequirements.maxAmountRequired,
      amountDisplay: '0.001',
      payTo: paymentRequirements.payTo,
      ...(payer ? { payer } : {}),
      paymentRequirements,
      paymentPayload: decodedPaymentPayload,
      settlement: {
        status: txHash ? 'claimed_not_checked' : 'not_required',
        ...(txHash ? { transactionHash: txHash } : {}),
        checkedByVerifier: false
      }
    },
    output: outputBody,
    statusCode: 200
  });

  const encodedPaymentResponse = Buffer.from(JSON.stringify(settleJson), 'utf8').toString('base64');

  return {
    status: 200,
    headers: {
      'PAYMENT-RESPONSE': encodedPaymentResponse,
      'X-PAYMENT-RESPONSE': encodedPaymentResponse,
      'Payment-Receipt': issued.receiptHeader,
      'X-Paxiom-Receipt': issued.receiptHeader
    },
    body: outputBody
  };
}

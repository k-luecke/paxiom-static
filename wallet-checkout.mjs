// Paxiom 1-Click Browser Wallet (MetaMask / EIP-1193) Gasless EIP-3009 Base USDC Checkout.
// Zero external dependencies. Enforces client-side Base Mainnet USDC contract & exact 6-decimal
// quote-bomb verification BEFORE requesting eth_signTypedData_v4 ($0.00 ETH gas required).

const PAXIOM_API_ORIGIN = 'https://api.paxiom.org';
const BASE_CHAIN_ID_DEC = 8453;
const BASE_CHAIN_ID_HEX = '0x2105';
const CANONICAL_BASE_USDC_LOWER = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';
const SUPPORTED_TIERS_USD = new Set([1, 5, 25, 100]);

const state = {
  connectedAccount: null,
  busy: false,
  lastMintedKey: ''
};

function byId(id) {
  return document.getElementById(id);
}

function setStatus(message, tone = 'info') {
  const el = byId('wallet-status-banner');
  if (!el) return;
  el.textContent = message;
  el.dataset.tone = tone;
  el.hidden = !message;
}

function shortenAddr(addr) {
  const s = String(addr || '').trim();
  if (s.length < 12) return s;
  return `${s.slice(0, 6)}...${s.slice(-4)}`;
}

function randomBytes32Hex() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let out = '0x';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function normalizeEip712Signature(rawSig) {
  const clean = String(rawSig || '').trim();
  if (!/^0x[0-9a-fA-F]{130}$/.test(clean)) {
    throw new Error('Wallet returned a non-standard 65-byte ECDSA signature.');
  }
  const vByte = parseInt(clean.slice(-2), 16);
  if (vByte === 0 || vByte === 1) {
    return clean.slice(0, -2) + (vByte + 27).toString(16).padStart(2, '0');
  }
  return clean;
}

function encodeBase64Utf8(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function decodeBase64FlexibleJson(b64) {
  if (!b64) return null;
  try {
    const norm = String(b64).trim().replace(/-/g, '+').replace(/_/g, '/');
    const padded = norm + '='.repeat((4 - (norm.length % 4)) % 4);
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null;
  }
}

async function ensureBaseMainnet(eth) {
  const currentChainHex = await eth.request({ method: 'eth_chainId' });
  if (parseInt(String(currentChainHex), 16) === BASE_CHAIN_ID_DEC) {
    return;
  }
  try {
    await eth.request({
      method: 'wallet_switchEthereumChain',
      params: [{ chainId: BASE_CHAIN_ID_HEX }]
    });
  } catch (switchErr) {
    if (switchErr && (switchErr.code === 4902 || switchErr?.data?.originalError?.code === 4902)) {
      await eth.request({
        method: 'wallet_addEthereumChain',
        params: [
          {
            chainId: BASE_CHAIN_ID_HEX,
            chainName: 'Base',
            nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
            rpcUrls: ['https://mainnet.base.org'],
            blockExplorerUrls: ['https://basescan.org']
          }
        ]
      });
      return;
    }
    throw new Error('Please switch your wallet network to Base Mainnet (chainId 8453) to sign gasless USDC.');
  }
}

async function connectWallet() {
  const eth = globalThis.ethereum;
  if (!eth || typeof eth.request !== 'function') {
    throw new Error(
      'No browser wallet detected. Open this page with MetaMask, Coinbase Wallet, Rabby, or Brave Wallet enabled, or mint from terminal via npx -y @paxiom/x402-guard buy-credits.'
    );
  }
  const accounts = await eth.request({ method: 'eth_requestAccounts' });
  if (!Array.isArray(accounts) || !accounts[0]) {
    throw new Error('No wallet account authorized.');
  }
  await ensureBaseMainnet(eth);
  state.connectedAccount = String(accounts[0]);
  updateWalletBadge();
  return state.connectedAccount;
}

function updateWalletBadge() {
  const btn = byId('connect-wallet-btn');
  const pill = byId('wallet-account-pill');
  if (state.connectedAccount) {
    if (btn) btn.textContent = `Connected: ${shortenAddr(state.connectedAccount)}`;
    if (pill) {
      pill.textContent = `Base Mainnet (8453) · ${shortenAddr(state.connectedAccount)} · $0.00 ETH gas`;
      pill.hidden = false;
    }
  } else {
    if (btn) btn.textContent = 'Connect MetaMask / Browser Wallet';
    if (pill) pill.hidden = true;
  }
}

function verifyPreSignCreditChallenge(challenge, expectedUsd) {
  if (!challenge || !Array.isArray(challenge.accepts) || challenge.accepts.length === 0) {
    throw new Error('Malformed HTTP 402 challenge: missing accepts specification.');
  }
  const acc = challenge.accepts[0];
  const transferMethod = String(acc?.extra?.assetTransferMethod || '').toLowerCase();
  if (transferMethod && transferMethod !== 'eip3009' && transferMethod !== 'transferwithauthorization') {
    throw new Error(`Pre-sign guard blocked non-EIP-3009 transfer method: ${transferMethod}`);
  }
  if (String(acc.network || '') !== 'eip155:8453') {
    throw new Error(`Pre-sign guard blocked unexpected network: ${acc.network}`);
  }
  if (String(acc.asset || '').toLowerCase() !== CANONICAL_BASE_USDC_LOWER) {
    throw new Error(`Pre-sign guard blocked non-canonical USDC contract: ${acc.asset}`);
  }
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(acc.payTo || ''))) {
    throw new Error('Pre-sign guard blocked invalid payTo address.');
  }
  const quotedAtomic = BigInt(String(acc.amount ?? acc.maxAmountRequired ?? '0'));
  const expectedAtomic = BigInt(expectedUsd) * 1_000_000n;
  if (quotedAtomic !== expectedAtomic) {
    throw new Error(
      `Pre-sign quote guard blocked amount mismatch: server quoted ${quotedAtomic} atomic units, expected ${expectedAtomic}.`
    );
  }
  return acc;
}

function renderMintedKeyResult(result, usd) {
  const panel = byId('minted-key-panel');
  const keyCode = byId('minted-api-key-value');
  const summaryEl = byId('minted-key-summary');
  const txLink = byId('minted-tx-link');
  const snippetEl = byId('minted-sdk-snippet');
  if (!panel || !keyCode) return;

  const token = String(result.bearerCreditToken || result.apiKey || '');
  state.lastMintedKey = token;
  keyCode.textContent = token;

  const totalUsd = (Number(result.creditUnitsAtomic || 0) / 1e6).toFixed(2);
  const modeLabel = result.toppedUpExistingKey
    ? `Refilled existing OPENAI_API_KEY (+$${usd}.00 added, zero key rotation required)`
    : `Minted new $${usd}.00 OPENAI_API_KEY credit pack`;
  if (summaryEl) {
    summaryEl.textContent =
      `${modeLabel} · Active Balance: $${totalUsd} USDC (${result.creditUnitsAtomic} atomic units · ~${result.approxMonad1Calls || Math.floor(Number(result.creditUnitsAtomic || 0) / 4500)} Monad-1 calls or ${result.approxByokCalls || Math.floor(Number(result.creditUnitsAtomic || 0) / 500)} Enclave BYOK calls).`;
  }

  if (txLink) {
    if (result.settlementTxHash && /^0x[0-9a-fA-F]{64}$/.test(result.settlementTxHash)) {
      txLink.href = `https://basescan.org/tx/${result.settlementTxHash}`;
      txLink.textContent = `View Base Mainnet Settlement Tx (${shortenAddr(result.settlementTxHash)})`;
      txLink.hidden = false;
    } else {
      txLink.hidden = true;
    }
  }

  if (snippetEl) {
    snippetEl.textContent =
      `export OPENAI_BASE_URL="https://api.paxiom.org/v1"
` +
      `export OPENAI_API_KEY="${token}"

` +
      `curl -sX POST https://api.paxiom.org/v1/chat/completions \
` +
      `  -H "Authorization: Bearer $OPENAI_API_KEY" \
` +
      `  -H "Content-Type: application/json" \
` +
      `  -d '{"model":"paxiom/monad-1","messages":[{"role":"user","content":"Verify silicon-attested inference."}]}'`;
  }

  panel.hidden = false;
  panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function buyOrRefillPack(packUsd) {
  if (state.busy) return;
  const usd = Number(packUsd);
  if (!SUPPORTED_TIERS_USD.has(usd)) {
    setStatus('Unsupported credit pack tier.', 'error');
    return;
  }

  const topUpInput = byId('topup-token-input');
  const topUpToken = topUpInput && topUpInput.value.trim() ? topUpInput.value.trim() : null;

  state.busy = true;
  const buttons = document.querySelectorAll('[data-buy-pack-usd]');
  buttons.forEach((b) => { b.disabled = true; });

  try {
    setStatus('Connecting browser wallet on Base Mainnet (chainId 8453)...', 'info');
    const payer = await connectWallet();

    const endpoint = `${PAXIOM_API_ORIGIN}/v1/infer/credits/buy?packUsd=${usd}`;
    const bodyJson = JSON.stringify({
      packUsd: usd,
      ...(topUpToken ? { topUpToken } : {})
    });

    setStatus(`Requesting x402 quote & running pre-sign wire guard for $${usd}.00 Base USDC...`, 'info');
    const knockRes = await fetch(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: bodyJson
    });
    const knockText = await knockRes.text();
    if (knockRes.status === 404) {
      throw new Error('Public credit-pack checkout opens at the scheduled morning launch window.');
    }
    if (knockRes.status === 400) {
      let errMsg = 'Invalid request parameters.';
      try {
        const parsedErr = JSON.parse(knockText);
        errMsg = parsedErr?.error?.message || parsedErr?.error || errMsg;
      } catch {}
      throw new Error(errMsg);
    }
    if (knockRes.status !== 402) {
      throw new Error(`Unexpected quote status (${knockRes.status}).`);
    }

    const challenge =
      decodeBase64FlexibleJson(knockRes.headers.get('payment-required') || '') ||
      JSON.parse(knockText);
    const acceptSpec = verifyPreSignCreditChallenge(challenge, usd);

    const nowSec = Math.floor(Date.now() / 1000);
    const windowSec = Math.max(30, Math.min(Number(acceptSpec.maxTimeoutSeconds || 300), 180));
    const validAfter = String(Math.max(0, nowSec - 30));
    const validBefore = String(nowSec + windowSec);
    const nonce = randomBytes32Hex();

    const typedData = {
      types: {
        EIP712Domain: [
          { name: 'name', type: 'string' },
          { name: 'version', type: 'string' },
          { name: 'chainId', type: 'uint256' },
          { name: 'verifyingContract', type: 'address' }
        ],
        TransferWithAuthorization: [
          { name: 'from', type: 'address' },
          { name: 'to', type: 'address' },
          { name: 'value', type: 'uint256' },
          { name: 'validAfter', type: 'uint256' },
          { name: 'validBefore', type: 'uint256' },
          { name: 'nonce', type: 'bytes32' }
        ]
      },
      domain: {
        name: acceptSpec.extra?.name || 'USD Coin',
        version: acceptSpec.extra?.version || '2',
        chainId: BASE_CHAIN_ID_DEC,
        verifyingContract: acceptSpec.asset
      },
      primaryType: 'TransferWithAuthorization',
      message: {
        from: payer,
        to: acceptSpec.payTo,
        value: String(acceptSpec.amount),
        validAfter,
        validBefore,
        nonce
      }
    };

    setStatus(
      `Confirm the gasless $${usd}.00 Base USDC EIP-3009 signature in your wallet ($0.00 ETH gas)...`,
      'info'
    );
    const rawSig = await globalThis.ethereum.request({
      method: 'eth_signTypedData_v4',
      params: [payer, JSON.stringify(typedData)]
    });
    const signature = normalizeEip712Signature(rawSig);

    const paymentPayload = {
      x402Version: Number(challenge.x402Version) || 2,
      resource: challenge.resource || { url: endpoint },
      accepted: acceptSpec,
      payload: {
        signature,
        authorization: typedData.message
      }
    };
    const encodedHeader = encodeBase64Utf8(JSON.stringify(paymentPayload));

    setStatus('Settling T+0 Base Mainnet USDC & minting Ed25519-signed OPENAI_API_KEY...', 'info');
    const paidRes = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json',
        'PAYMENT-SIGNATURE': encodedHeader,
        'X-PAYMENT': encodedHeader
      },
      body: bodyJson
    });
    const paidText = await paidRes.text();
    if (paidRes.status !== 200) {
      let failMsg = `Settlement returned HTTP ${paidRes.status}.`;
      try {
        const failJson = JSON.parse(paidText);
        failMsg = failJson?.error?.message || failJson?.error || failMsg;
      } catch {}
      throw new Error(failMsg);
    }

    const result = JSON.parse(paidText);
    renderMintedKeyResult(result, usd);
    setStatus(
      result.toppedUpExistingKey
        ? `Success: added +$${usd}.00 USDC credits onto your existing OPENAI_API_KEY with zero rotation.`
        : `Success: minted $${usd}.00 OPENAI_API_KEY credit pack via T+0 Base Mainnet USDC.`,
      'ok'
    );
  } catch (err) {
    setStatus(err?.message || String(err), 'error');
  } finally {
    state.busy = false;
    buttons.forEach((b) => { b.disabled = false; });
  }
}

async function checkExistingBalance() {
  const topUpInput = byId('topup-token-input');
  const outEl = byId('balance-check-result');
  const tok = topUpInput && topUpInput.value.trim() ? topUpInput.value.trim() : state.lastMintedKey;
  if (!tok) {
    setStatus('Paste an existing OPENAI_API_KEY credit token in the refill field first to check its balance.', 'error');
    return;
  }
  try {
    setStatus('Checking live credit balance ($0.00)...', 'info');
    const res = await fetch(`${PAXIOM_API_ORIGIN}/v1/infer/credits/balance`, {
      method: 'GET',
      headers: { authorization: `Bearer ${tok}`, accept: 'application/json' }
    });
    const json = await res.json();
    if (res.status !== 200 || !json.ok) {
      throw new Error(json?.error?.message || `Balance lookup returned HTTP ${res.status}.`);
    }
    const expDate = new Date(Number(json.expiresAtSec) * 1000).toISOString().slice(0, 10);
    const msg =
      `Active Key (${json.packId}): $${Number(json.remainingUsd).toFixed(4)} USDC remaining ` +
      `(${json.remainingUnitsAtomic} atomic units · ~${json.approxMonad1Calls} Monad-1 calls or ${json.approxByokCalls} BYOK calls · valid through ${expDate}).`;
    if (outEl) {
      outEl.textContent = msg;
      outEl.hidden = false;
    }
    setStatus(msg, 'ok');
  } catch (err) {
    setStatus(err?.message || String(err), 'error');
  }
}

function initWalletCheckout() {
  const connectBtn = byId('connect-wallet-btn');
  if (connectBtn) {
    connectBtn.addEventListener('click', async () => {
      try {
        await connectWallet();
        setStatus('Wallet connected on Base Mainnet. Select a $1, $5, $25, or $100 credit pack below.', 'ok');
      } catch (err) {
        setStatus(err?.message || String(err), 'error');
      }
    });
  }

  document.querySelectorAll('[data-buy-pack-usd]').forEach((btn) => {
    btn.addEventListener('click', () => {
      buyOrRefillPack(btn.getAttribute('data-buy-pack-usd'));
    });
  });

  const checkBalBtn = byId('check-balance-btn');
  if (checkBalBtn) {
    checkBalBtn.addEventListener('click', checkExistingBalance);
  }

  const copyBtn = byId('copy-minted-key-btn');
  if (copyBtn) {
    copyBtn.addEventListener('click', async () => {
      if (!state.lastMintedKey) return;
      try {
        await navigator.clipboard.writeText(state.lastMintedKey);
        copyBtn.textContent = 'Copied OPENAI_API_KEY';
        setTimeout(() => { copyBtn.textContent = 'Copy OPENAI_API_KEY'; }, 2000);
      } catch {
        setStatus('Select and copy the OPENAI_API_KEY string directly from the box.', 'info');
      }
    });
  }

  if (globalThis.ethereum && typeof globalThis.ethereum.on === 'function') {
    globalThis.ethereum.on('accountsChanged', (accs) => {
      state.connectedAccount = Array.isArray(accs) && accs[0] ? String(accs[0]) : null;
      updateWalletBadge();
    });
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initWalletCheckout);
} else {
  initWalletCheckout();
}

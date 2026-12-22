// Paxiom Blind STU Compute Exchange Live Terminal & Gasless EIP-3009 Forward Block Desk.
// Strict CSP script-src 'self' compliant, zero external dependencies.

const API_ORIGIN = 'https://api.paxiom.org';
const BASE_CHAIN_ID_DEC = 8453;
const BASE_CHAIN_ID_HEX = '0x2105';
const CANONICAL_BASE_USDC_LOWER = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';

const state = {
  connectedAccount: null,
  busy: false,
  lastMintedToken: ''
};

function byId(id) {
  return document.getElementById(id);
}

function setBanner(msg, tone = 'info') {
  const el = byId('exchange-status-banner');
  if (!el) return;
  el.textContent = msg;
  el.dataset.tone = tone;
  el.hidden = !msg;
}

function shorten(s) {
  const clean = String(s || '').trim();
  return clean.length > 14 ? `${clean.slice(0, 6)}...${clean.slice(-4)}` : clean;
}

function randomBytes32Hex() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let out = '0x';
  for (let i = 0; i < bytes.length; i += 1) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function normalizeEip712Sig(rawSig) {
  const clean = String(rawSig || '').trim();
  if (!/^0x[0-9a-fA-F]{130}$/.test(clean)) {
    throw new Error('Wallet returned a non-standard 65-byte ECDSA signature.');
  }
  const v = parseInt(clean.slice(-2), 16);
  return (v === 0 || v === 1) ? clean.slice(0, -2) + (v + 27).toString(16).padStart(2, '0') : clean;
}

function encodeBase64Utf8(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function decodeBase64Json(b64) {
  if (!b64) return null;
  try {
    const norm = String(b64).trim().replace(/-/g, '+').replace(/_/g, '/');
    const pad = norm + '='.repeat((4 - (norm.length % 4)) % 4);
    const bin = atob(pad);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null;
  }
}

async function ensureBaseChain(eth) {
  const curHex = await eth.request({ method: 'eth_chainId' });
  if (parseInt(String(curHex), 16) === BASE_CHAIN_ID_DEC) return;
  try {
    await eth.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: BASE_CHAIN_ID_HEX }] });
  } catch (err) {
    if (err && (err.code === 4902 || err?.data?.originalError?.code === 4902)) {
      await eth.request({
        method: 'wallet_addEthereumChain',
        params: [{
          chainId: BASE_CHAIN_ID_HEX,
          chainName: 'Base',
          nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
          rpcUrls: ['https://mainnet.base.org'],
          blockExplorerUrls: ['https://basescan.org']
        }]
      });
      return;
    }
    throw new Error('Switch wallet network to Base Mainnet (chainId 8453) to sign gasless USDC.');
  }
}

async function connectWallet() {
  const eth = globalThis.ethereum;
  if (!eth || typeof eth.request !== 'function') {
    throw new Error('No EVM browser wallet detected. Open with MetaMask / Coinbase Wallet / Rabby for Base USDC, or use Card / Apple Pay on Paxiom Cloud.');
  }
  const accounts = await eth.request({ method: 'eth_requestAccounts' });
  if (!Array.isArray(accounts) || !accounts[0]) throw new Error('No wallet account authorized.');
  await ensureBaseChain(eth);
  state.connectedAccount = String(accounts[0]);
  const btn = byId('connect-exchange-wallet-btn');
  if (btn) btn.textContent = `Base (8453): ${shorten(state.connectedAccount)}`;
  return state.connectedAccount;
}

async function loadOrderbook() {
  try {
    const res = await fetch(`${API_ORIGIN}/v1/exchange/orderbook`, { headers: { accept: 'application/json' } });
    if (!res.ok) return;
    const data = await res.json();
    if (!data || !data.ok) return;

    const fast = (data.markets || []).find((m) => m.symbol === 'STU-FAST-32B');
    const frontier = (data.markets || []).find((m) => m.symbol === 'STU-FRONTIER-70B');
    if (fast && byId('kpi-fast-ask')) byId('kpi-fast-ask').textContent = `$${Number(fast.bestAskUsdPerMillionStu).toFixed(2)}`;
    if (frontier && byId('kpi-frontier-ask')) byId('kpi-frontier-ask').textContent = `$${Number(frontier.bestAskUsdPerMillionStu).toFixed(2)}`;
    if (byId('kpi-seller-pods')) {
      const pods = Number(data.summary?.activeVerifiedSellerPods || 0);
      byId('kpi-seller-pods').textContent = pods > 0 ? `${pods} Verified + Reserve` : 'Reserve Active';
    }

    const tbody = byId('orderbook-tbody');
    if (tbody && Array.isArray(data.markets)) {
      tbody.textContent = '';
      for (const m of data.markets) {
        const tr = document.createElement('tr');
        const cells = [
          m.symbol,
          `$${Number(m.bestAskUsdPerMillionStu).toFixed(4)}`,
          `$${Number(m.reserveAskUsdPerMillionStu).toFixed(4)}`,
          m.activeVerifiedSellerPods > 0 ? `${m.activeVerifiedSellerPods} Verified + Reserve` : 'Reserve Active',
          'auto (SEV-SNP Surrogate / GPU-TEE)',
          (m.referenceModels || []).slice(0, 4).join(', ')
        ];
        cells.forEach((val, idx) => {
          const td = document.createElement('td');
          if (idx === 0 || idx === 4) {
            const c = document.createElement('code');
            c.textContent = val;
            td.appendChild(c);
          } else if (idx === 1) {
            const b = document.createElement('strong');
            b.textContent = val;
            td.appendChild(b);
          } else {
            td.textContent = val;
          }
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      }
    }

    const tapeBody = byId('cleared-tape-tbody');
    if (tapeBody) {
      const tape = Array.isArray(data.recentClearedTape) ? data.recentClearedTape : [];
      tapeBody.textContent = '';
      if (tape.length === 0) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 6;
        td.style.color = '#71717A';
        td.textContent = 'Orderbook live and ready. Physical STU deliveries appear here in real time as forward and spot calls clear.';
        tr.appendChild(td);
        tapeBody.appendChild(tr);
      } else {
        for (const row of tape.slice(0, 12)) {
          const tr = document.createElement('tr');
          const cols = [
            String(row.tsIso || '').replace('T', ' ').slice(0, 19),
            row.marketSymbol || 'STU-FAST-32B',
            Number(row.stuUnits || 0).toLocaleString(),
            `$${Number(row.clearedUsdPerMillionStu || 0).toFixed(4)}`,
            row.liquiditySource || 'paxiom_reserve_desk',
            row.blindModeApplied || 'auto'
          ];
          cols.forEach((cVal, cIdx) => {
            const td = document.createElement('td');
            if (cIdx === 1 || cIdx === 4 || cIdx === 5) {
              const code = document.createElement('code');
              code.textContent = String(cVal);
              td.appendChild(code);
            } else {
              td.textContent = String(cVal);
            }
            tr.appendChild(td);
          });
          tapeBody.appendChild(tr);
        }
      }
    }
  } catch {
    // non-fatal offline fallback
  }
}

async function buyStuForwardBlock(blockId, usdAmount) {
  if (state.busy) return;
  const usd = Number(usdAmount);
  const deliveryClass = byId('delivery-class-select')?.value || 'blind_anywhere';
  const topUpToken = byId('stu-topup-input')?.value?.trim() || null;

  state.busy = true;
  const btns = document.querySelectorAll('[data-buy-stu-block]');
  btns.forEach((b) => { b.disabled = true; });

  try {
    setBanner('Connecting Base Mainnet wallet (chainId 8453)...', 'info');
    const payer = await connectWallet();
    const endpoint = `${API_ORIGIN}/v1/exchange/blocks/buy?block=${encodeURIComponent(blockId)}`;
    const reqBody = JSON.stringify({
      block: blockId,
      deliveryClass,
      ...(topUpToken ? { topUpToken } : {})
    });

    setBanner(`Requesting x402 STU Forward quote ($${usd}.00 Base USDC) & running pre-sign wire guard...`, 'info');
    const knockRes = await fetch(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: reqBody
    });
    const knockText = await knockRes.text();
    if (knockRes.status !== 402) {
      let msg = `Unexpected quote response (${knockRes.status}).`;
      try { msg = JSON.parse(knockText)?.error?.message || msg; } catch {}
      throw new Error(msg);
    }

    const challenge = decodeBase64Json(knockRes.headers.get('payment-required') || '') || JSON.parse(knockText);
    const acc = Array.isArray(challenge?.accepts) ? challenge.accepts[0] : null;
    if (!acc) throw new Error('Malformed 402 challenge.');
    if (String(acc.network || '') !== 'eip155:8453') throw new Error(`Blocked unexpected network: ${acc.network}`);
    if (String(acc.asset || '').toLowerCase() !== CANONICAL_BASE_USDC_LOWER) throw new Error('Blocked non-canonical USDC asset.');
    const expectedAtomic = BigInt(usd) * 1_000_000n;
    if (BigInt(String(acc.amount || '0')) !== expectedAtomic) {
      throw new Error(`Blocked quote mismatch: expected ${expectedAtomic}, got ${acc.amount}`);
    }

    const nowSec = Math.floor(Date.now() / 1000);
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
        name: acc.extra?.name || 'USD Coin',
        version: acc.extra?.version || '2',
        chainId: BASE_CHAIN_ID_DEC,
        verifyingContract: acc.asset
      },
      primaryType: 'TransferWithAuthorization',
      message: {
        from: payer,
        to: acc.payTo,
        value: String(acc.amount),
        validAfter: String(Math.max(0, nowSec - 30)),
        validBefore: String(nowSec + 180),
        nonce: randomBytes32Hex()
      }
    };

    setBanner(`Sign gasless $${usd}.00 Base USDC EIP-3009 authorization in your wallet ($0.00 ETH gas)...`, 'info');
    const rawSig = await globalThis.ethereum.request({
      method: 'eth_signTypedData_v4',
      params: [payer, JSON.stringify(typedData)]
    });
    const signature = normalizeEip712Sig(rawSig);
    const paymentHeader = encodeBase64Utf8(JSON.stringify({
      x402Version: Number(challenge.x402Version) || 2,
      resource: challenge.resource || { url: endpoint },
      accepted: acc,
      payload: { signature, authorization: typedData.message }
    }));

    setBanner('Settling Base USDC & minting Ed25519-signed Deliverable STU Forward Token...', 'info');
    const paidRes = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json',
        'PAYMENT-SIGNATURE': paymentHeader,
        'X-PAYMENT': paymentHeader
      },
      body: reqBody
    });
    const paidJson = await paidRes.json();
    if (!paidRes.ok || !paidJson.ok) {
      throw new Error(paidJson?.error?.message || paidJson?.error || `Settlement HTTP ${paidRes.status}`);
    }

    const tok = String(paidJson.stuBlockToken || paidJson.apiKey || '');
    state.lastMintedToken = tok;
    byId('minted-stu-token').textContent = tok;
    byId('minted-stu-summary').textContent =
      `Contract ${paidJson.contractId} · ${Number(paidJson.remainingStuUnits || 0).toLocaleString()} STUs active · Delivery posture: ${paidJson.deliveryClass}`;
    const txLink = byId('minted-stu-tx-link');
    if (txLink && paidJson.settlementTxHash) {
      txLink.href = `https://basescan.org/tx/${paidJson.settlementTxHash}`;
      txLink.textContent = `BaseScan Tx (${shorten(paidJson.settlementTxHash)})`;
      txLink.hidden = false;
    }
    byId('minted-stu-snippet').textContent =
      `export OPENAI_BASE_URL="https://api.paxiom.org/v1"
` +
      `export OPENAI_API_KEY="${tok}"

` +
      `curl -sX POST https://api.paxiom.org/v1/chat/completions \
` +
      `  -H "Authorization: Bearer $OPENAI_API_KEY" \
` +
      `  -H "Content-Type: application/json" \
` +
      `  -d '{"model":"paxiom/monad-1","messages":[{"role":"user","content":"Review facility terms for Acme Holdings LLC (cfo@acme.com)."}]}'`;

    byId('minted-stu-panel').hidden = false;
    setBanner('Deliverable 6-month STU Forward Contract minted and ready.', 'ok');
    loadOrderbook();
  } catch (err) {
    setBanner(String(err?.message || err), 'error');
  } finally {
    state.busy = false;
    btns.forEach((b) => { b.disabled = false; });
  }
}

async function inspectStuBalance() {
  const tok = byId('inspect-stu-input')?.value?.trim() || '';
  const out = byId('inspect-stu-output');
  if (!out) return;
  if (!tok) {
    out.textContent = 'Paste a stu_live_... token first.';
    return;
  }
  out.textContent = 'Checking enclave ledger...';
  try {
    const res = await fetch(`${API_ORIGIN}/v1/exchange/blocks/status`, {
      headers: { authorization: `Bearer ${tok}`, accept: 'application/json' }
    });
    const body = await res.json();
    if (!res.ok || !body.ok) {
      out.textContent = body?.error || `Invalid token (HTTP ${res.status})`;
      return;
    }
    out.textContent = `${Number(body.remainingStuUnits).toLocaleString()} / ${Number(body.totalStuUnits).toLocaleString()} STUs remaining (${body.callsCount} calls · ${body.deliveryClass})`;
  } catch (err) {
    out.textContent = `Check failed: ${String(err?.message || err)}`;
  }
}

document.addEventListener('DOMContentLoaded', () => {
  loadOrderbook();
  byId('refresh-orderbook-btn')?.addEventListener('click', loadOrderbook);
  byId('connect-exchange-wallet-btn')?.addEventListener('click', () => {
    connectWallet().catch((e) => setBanner(String(e?.message || e), 'error'));
  });
  byId('inspect-stu-btn')?.addEventListener('click', inspectStuBalance);
  byId('copy-stu-token-btn')?.addEventListener('click', () => {
    if (state.lastMintedToken && navigator.clipboard) {
      navigator.clipboard.writeText(state.lastMintedToken).then(() => {
        byId('copy-stu-token-btn').textContent = 'Copied!';
        setTimeout(() => { byId('copy-stu-token-btn').textContent = 'Copy stu_live_ Key'; }, 1600);
      });
    }
  });
  document.querySelectorAll('[data-buy-stu-block]').forEach((btn) => {
    btn.addEventListener('click', () => {
      buyStuForwardBlock(btn.getAttribute('data-buy-stu-block'), btn.getAttribute('data-buy-stu-usd'));
    });
  });
});

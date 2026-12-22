// Zero-dependency empirical x402 seller ratings engine (paxiom.x402.ratings.v1.1).
// Serves offline, sub-millisecond lookups over the 580-day macro + 50,709-endpoint
// Bazaar catalog + 48h Base Mainnet EIP-3009 on-chain graph + 4-continent live census.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_RATINGS_PATH = path.join(__dirname, 'data', 'x402-seller-ratings.json');

const VALID_GRADES = new Set(['A', 'B', 'C', 'D', 'F', 'UNRATED']);
const VALID_SORTS = new Set(['score', 'revenue', 'onchain', 'payers']);

let cachedPath = null;
let cachedDataset = null;
let cachedExpandedDomains = null;

function resolveDatasetPath(env = process.env) {
  if (env && typeof env.PAXIOM_SELLER_RATINGS_PATH === 'string' && env.PAXIOM_SELLER_RATINGS_PATH.trim()) {
    return env.PAXIOM_SELLER_RATINGS_PATH.trim();
  }
  return DEFAULT_RATINGS_PATH;
}

export function loadRatingsDataset(env = process.env) {
  const targetPath = resolveDatasetPath(env);
  if (cachedDataset && cachedPath === targetPath) {
    return cachedDataset;
  }
  const raw = readFileSync(targetPath, 'utf8');
  const parsed = JSON.parse(raw);
  cachedPath = targetPath;
  cachedDataset = parsed;
  cachedExpandedDomains = null;
  return cachedDataset;
}

export function normalizeSellerDomain(input) {
  if (typeof input !== 'string') return '';
  let s = input.trim();
  if (!s) return '';
  if (/^https?:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      return u.hostname.toLowerCase().replace(/\.+$/, '');
    } catch {
      return '';
    }
  }
  s = s.replace(/^\/+/, '');
  const slashIdx = s.indexOf('/');
  if (slashIdx >= 0) s = s.slice(0, slashIdx);
  const qIdx = s.indexOf('?');
  if (qIdx >= 0) s = s.slice(0, qIdx);
  const colonIdx = s.indexOf(':');
  if (colonIdx >= 0) s = s.slice(0, colonIdx);
  return s.toLowerCase().replace(/\.+$/, '');
}

export function normalizeWalletAddress(input) {
  if (typeof input !== 'string') return '';
  return input.trim().toLowerCase();
}

function expandDomainRecord(domain, rec, dataset) {
  const pillarsArr = Array.isArray(rec.p) ? rec.p : [0, 0, 0, 0];
  return {
    domain,
    origin: `https://${domain}`,
    grade: rec.g,
    score: rec.s,
    pillars: {
      organic_demand: pillarsArr[0] ?? 0,
      protocol_hygiene: pillarsArr[1] ?? 0,
      live_reliability: pillarsArr[2] ?? 0,
      proof_readiness: pillarsArr[3] ?? 0
    },
    cohort: rec.c || null,
    payers_30d: rec.py ?? 0,
    calls_30d: rec.cl ?? 0,
    est_rev_30d_usd: rec.rv ?? 0,
    onchain_base_48h_txs: rec.oc ?? 0,
    probe_coverage: rec.pr || 'catalog_only',
    median_latency_ms: rec.lt ?? null,
    has_mpp: Boolean(rec.mpp),
    has_delivery_receipt: Boolean(rec.rc),
    has_signer_keys: Boolean(rec.ky),
    flags: Array.isArray(rec.fl) ? rec.fl : [],
    listed: true,
    source: 'paxiom_empirical_x402_ratings_v1.1',
    schemaVersion: dataset.schemaVersion || 'paxiom.x402.ratings.v1.1',
    generatedAt: dataset.generatedAt || null
  };
}

function expandDarkWalletRecord(wallet, rec, dataset) {
  return {
    domain: null,
    origin: null,
    payTo: wallet,
    grade: rec.g || 'D',
    score: rec.s ?? 42.0,
    pillars: {
      organic_demand: 0,
      protocol_hygiene: 0,
      live_reliability: 0,
      proof_readiness: 0
    },
    cohort: 'unlisted_dark_b2b',
    payers_30d: 0,
    calls_30d: rec.cl ?? 0,
    est_rev_30d_usd: rec.rv ?? 0,
    onchain_base_48h_txs: rec.cl ?? 0,
    probe_coverage: 'onchain_base_48h_only',
    median_latency_ms: null,
    has_mpp: false,
    has_delivery_receipt: false,
    has_signer_keys: false,
    flags: Array.isArray(rec.fl) ? rec.fl : ['UNLISTED_DARK_B2B', 'NO_DELIVERY_RECEIPT'],
    listed: false,
    source: 'paxiom_empirical_x402_ratings_v1.1',
    schemaVersion: dataset.schemaVersion || 'paxiom.x402.ratings.v1.1',
    generatedAt: dataset.generatedAt || null
  };
}

export function getRatingsSummary(env = process.env) {
  const dataset = loadRatingsDataset(env);
  return {
    ok: true,
    schemaVersion: dataset.schemaVersion || 'paxiom.x402.ratings.v1.1',
    generatedAt: dataset.generatedAt || null,
    source: 'paxiom_empirical_x402_ratings_v1.1',
    macroBaseline: dataset.macroBaseline || {},
    summary: dataset.summary || {},
    methodology: {
      scale: '0-100',
      grades: {
        A: 'score >= 85 AND proof_readiness >= 10 (cryptographic Payment-Receipt required)',
        B: 'score >= 70',
        C: 'score >= 50',
        D: 'score >= 30',
        F: 'score < 30',
        UNRATED: 'calls_30d < 5, onchain_48h_txs == 0, unprobed, and zero critical hazards'
      },
      pillars: {
        organic_demand: '0-35 pts (30d unique payers, 48h Base on-chain settlement, minus bot-farm/sybil/dominance penalties)',
        protocol_hygiene: '0-25 pts (schema validity minus boilerplate schema theater, wire amount/payTo drift, decimal quote bombs)',
        live_reliability: '0-20 pts (4-continent live HTTP probes + canary latency; POST body-before-402 neutral 10/20)',
        proof_readiness: '0-20 pts (cryptographic Payment-Receipt, .well-known/x402-keys.json or did.json, MPP dual-rail)'
      }
    }
  };
}

export function lookupSellerRating({ domain, origin, payTo } = {}, env = process.env) {
  const dataset = loadRatingsDataset(env);
  const domainsMap = dataset.domains || {};
  const walletsMap = dataset.wallets || {};

  const normalizedDomain = normalizeSellerDomain(domain || origin || '');
  if (normalizedDomain) {
    let rec = Object.hasOwn(domainsMap, normalizedDomain) ? domainsMap[normalizedDomain] : null;
    let matchedDomain = normalizedDomain;
    if (!rec && normalizedDomain.startsWith('www.')) {
      const stripped = normalizedDomain.slice(4);
      if (Object.hasOwn(domainsMap, stripped) && domainsMap[stripped]) {
        rec = domainsMap[stripped];
        matchedDomain = stripped;
      }
    } else if (!rec) {
      const wwwDomain = `www.${normalizedDomain}`;
      if (Object.hasOwn(domainsMap, wwwDomain) && domainsMap[wwwDomain]) {
        rec = domainsMap[wwwDomain];
        matchedDomain = wwwDomain;
      }
    }
    if (rec && typeof rec === 'object' && !Array.isArray(rec)) {
      return {
        ok: true,
        found: true,
        matchType: 'domain',
        rating: expandDomainRecord(matchedDomain, rec, dataset)
      };
    }
  }

  const normalizedWallet = normalizeWalletAddress(payTo || '');
  if (normalizedWallet && Object.hasOwn(walletsMap, normalizedWallet)) {
    const entry = walletsMap[normalizedWallet];
    if (typeof entry === 'string' && Object.hasOwn(domainsMap, entry) && domainsMap[entry]) {
      const expanded = expandDomainRecord(entry, domainsMap[entry], dataset);
      return {
        ok: true,
        found: true,
        matchType: 'payTo_to_domain',
        rating: { ...expanded, payTo: normalizedWallet }
      };
    }
    if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
      return {
        ok: true,
        found: true,
        matchType: 'unlisted_dark_b2b_wallet',
        rating: expandDarkWalletRecord(normalizedWallet, entry, dataset)
      };
    }
  }

  return {
    ok: false,
    found: false,
    query: {
      ...(normalizedDomain ? { domain: normalizedDomain } : {}),
      ...(normalizedWallet ? { payTo: normalizedWallet } : {})
    },
    source: 'paxiom_empirical_x402_ratings_v1.1',
    schemaVersion: dataset.schemaVersion || 'paxiom.x402.ratings.v1.1',
    generatedAt: dataset.generatedAt || null
  };
}

function getAllExpandedDomains(dataset) {
  if (cachedExpandedDomains) return cachedExpandedDomains;
  const domainsMap = dataset.domains || {};
  const list = [];
  for (const [domain, rec] of Object.entries(domainsMap)) {
    list.push(expandDomainRecord(domain, rec, dataset));
  }
  cachedExpandedDomains = list;
  return cachedExpandedDomains;
}

export function getRatingsLeaderboard(
  { grade, flag, cohort, sort = 'score', limit = 40, offset = 0 } = {},
  env = process.env
) {
  const dataset = loadRatingsDataset(env);
  const all = getAllExpandedDomains(dataset);

  const normalizedGrade = typeof grade === 'string' && grade.trim() ? grade.trim().toUpperCase() : '';
  const normalizedFlag = typeof flag === 'string' && flag.trim() ? flag.trim().toUpperCase() : '';
  const normalizedCohort = typeof cohort === 'string' && cohort.trim() ? cohort.trim().toLowerCase() : '';
  const normalizedSort = typeof sort === 'string' && VALID_SORTS.has(sort.trim().toLowerCase())
    ? sort.trim().toLowerCase()
    : 'score';

  const safeLimit = Math.max(1, Math.min(200, Number.isFinite(Number(limit)) ? Math.floor(Number(limit)) : 40));
  const safeOffset = Math.max(0, Number.isFinite(Number(offset)) ? Math.floor(Number(offset)) : 0);

  let filtered = all;
  if (normalizedGrade && VALID_GRADES.has(normalizedGrade)) {
    filtered = filtered.filter((r) => r.grade === normalizedGrade);
  }
  if (normalizedFlag) {
    filtered = filtered.filter((r) => Array.isArray(r.flags) && r.flags.includes(normalizedFlag));
  }
  if (normalizedCohort) {
    filtered = filtered.filter((r) => (r.cohort || '').toLowerCase() === normalizedCohort);
  }

  const sorted = filtered.slice().sort((a, b) => {
    if (normalizedSort === 'revenue') {
      return (b.est_rev_30d_usd - a.est_rev_30d_usd) || (b.score - a.score) || a.domain.localeCompare(b.domain);
    }
    if (normalizedSort === 'onchain') {
      return (b.onchain_base_48h_txs - a.onchain_base_48h_txs) || (b.score - a.score) || a.domain.localeCompare(b.domain);
    }
    if (normalizedSort === 'payers') {
      return (b.payers_30d - a.payers_30d) || (b.score - a.score) || a.domain.localeCompare(b.domain);
    }
    const aUnrated = a.grade === 'UNRATED' ? 1 : 0;
    const bUnrated = b.grade === 'UNRATED' ? 1 : 0;
    if (aUnrated !== bUnrated) return aUnrated - bUnrated;
    return (b.score - a.score) || (b.est_rev_30d_usd - a.est_rev_30d_usd) || a.domain.localeCompare(b.domain);
  });

  const page = sorted.slice(safeOffset, safeOffset + safeLimit);
  return {
    ok: true,
    schemaVersion: dataset.schemaVersion || 'paxiom.x402.ratings.v1.1',
    generatedAt: dataset.generatedAt || null,
    source: 'paxiom_empirical_x402_ratings_v1.1',
    filters: {
      grade: normalizedGrade || null,
      flag: normalizedFlag || null,
      cohort: normalizedCohort || null,
      sort: normalizedSort,
      limit: safeLimit,
      offset: safeOffset
    },
    totalMatched: sorted.length,
    count: page.length,
    sellers: page
  };
}

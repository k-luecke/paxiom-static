import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import {
  evaluatePreSignPolicy,
  DECIMAL_BOMB_THRESHOLD_6DEC,
  createMemorySpendLedger
} from '../src/guard.mjs';
import {
  getSellerRating,
  getRatingsLeaderboard,
  getRatingsSummary
} from '../src/index.mjs';

const require = createRequire(import.meta.url);
const cjsIndex = require('../cjs/index.cjs');

test('v0.7.2 guard blocks 18-decimal quote bombs (>= 1e12 on 6-dec USDC) with decimal_scale_bomb', () => {
  assert.equal(DECIMAL_BOMB_THRESHOLD_6DEC, 1_000_000_000_000n);
  const ledger = createMemorySpendLedger();
  const challenge = {
    accepts: [{
      scheme: 'exact',
      network: 'eip155:8453',
      asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
      payTo: '0x47d3394c7234714e4b9e9b74827c12be847f9dda',
      maxAmountRequired: '1000000000000000000'
    }]
  };
  const blocked = evaluatePreSignPolicy(
    { url: 'https://api.k-agentpay.com/v1/call', challenge },
    {},
    ledger
  );
  assert.equal(blocked.allow, false);
  assert.equal(blocked.code, 'decimal_scale_bomb');

  const allowed = evaluatePreSignPolicy(
    { url: 'https://api.k-agentpay.com/v1/call', challenge },
    { allowDecimalScaleBomb: true },
    ledger
  );
  assert.equal(allowed.allow, true);
});

test('v0.7.2 SDK exports getSellerRating, getRatingsLeaderboard, and getRatingsSummary (ESM + CJS)', async () => {
  assert.equal(typeof cjsIndex.getSellerRating, 'function');
  assert.equal(typeof cjsIndex.getRatingsLeaderboard, 'function');
  assert.equal(typeof cjsIndex.getRatingsSummary, 'function');

  const calls = [];
  const fakeFetch = async (url) => {
    calls.push(String(url));
    if (url.includes('/v1/ratings/summary')) {
      return new Response(JSON.stringify({ ok: true, summary: { total_domains_rated: 3925 } }), { status: 200 });
    }
    if (url.includes('/v1/ratings/leaderboard')) {
      return new Response(JSON.stringify({ ok: true, totalMatched: 9, count: 1, sellers: [{ domain: 'api.vapinetwork.ai', grade: 'B', score: 77.3 }] }), { status: 200 });
    }
    if (url.includes('/v1/ratings/seller')) {
      return new Response(JSON.stringify({ ok: true, found: true, matchType: 'domain', rating: { domain: 'console.ax1.vc', grade: 'C', score: 63.0, flags: ['COORDINATED_BOT_FARM'] } }), { status: 200 });
    }
    return new Response('{}', { status: 404 });
  };

  const sum = await getRatingsSummary({ baseUrl: 'https://api.paxiom.org', fetchImpl: fakeFetch });
  assert.equal(sum.ok, true);
  assert.equal(sum.summary.summary.total_domains_rated, 3925);

  const lb = await getRatingsLeaderboard({ grade: 'B', limit: 10 }, { baseUrl: 'https://api.paxiom.org', fetchImpl: fakeFetch });
  assert.equal(lb.ok, true);
  assert.equal(lb.sellers[0].domain, 'api.vapinetwork.ai');

  const sr = await getSellerRating({ domain: 'console.ax1.vc' }, { baseUrl: 'https://api.paxiom.org', fetchImpl: fakeFetch });
  assert.equal(sr.ok, true);
  assert.equal(sr.found, true);
  assert.ok(sr.rating.flags.includes('COORDINATED_BOT_FARM'));
  assert.equal(calls.length, 3);
});

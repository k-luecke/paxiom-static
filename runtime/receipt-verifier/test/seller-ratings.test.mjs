import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from '../server.mjs';

async function withServer(options, fn) {
  const srv = createServer(options);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    return await fn(base);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}

test('GET /v1/ratings/summary returns calibrated v1.1 macro baseline and grade distribution', async () => {
  await withServer({ env: {} }, async (base) => {
    const res = await fetch(`${base}/v1/ratings/summary`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, true);
    assert.equal(body.schemaVersion, 'paxiom.x402.ratings.v1.1');
    assert.equal(body.macroBaseline.days_indexed, 580);
    assert.equal(body.macroBaseline.onchain_base_48h_edges, 39003);
    assert.equal(body.summary.total_domains_rated, 3925);
    assert.equal(body.summary.grade_distribution.B, 9);
    assert.equal(body.summary.grade_distribution.UNRATED, 1454);
    assert.equal(body.summary.top_hazard_flags.COORDINATED_BOT_FARM, 2);
    assert.equal(body.summary.top_hazard_flags.BOILERPLATE_SCHEMA_THEATER, 1865);
  });
});

test('GET /v1/ratings/seller resolves Grade B, bot-farm, sybil, quote-bomb, payTo, and dark-B2B wallets', async () => {
  await withServer({ env: {} }, async (base) => {
    // 1. Top Grade B domain (with full URL normalization)
    const vapiRes = await fetch(`${base}/v1/ratings/seller?origin=${encodeURIComponent('https://API.VAPINETWORK.AI/v1/call')}`);
    assert.equal(vapiRes.status, 200);
    const vapi = await vapiRes.json();
    assert.equal(vapi.ok, true);
    assert.equal(vapi.found, true);
    assert.equal(vapi.matchType, 'domain');
    assert.equal(vapi.rating.domain, 'api.vapinetwork.ai');
    assert.equal(vapi.rating.grade, 'B');
    assert.equal(vapi.rating.score, 77.3);
    assert.equal(vapi.rating.probe_coverage, '4continent_4of4');

    // 2. Coordinated bot farm downgrade
    const ax1Res = await fetch(`${base}/v1/ratings/seller?domain=console.ax1.vc`);
    assert.equal(ax1Res.status, 200);
    const ax1 = await ax1Res.json();
    assert.equal(ax1.rating.grade, 'C');
    assert.equal(ax1.rating.score, 63.0);
    assert.ok(ax1.rating.flags.includes('COORDINATED_BOT_FARM'));
    assert.equal(ax1.rating.onchain_base_48h_txs, 24527);

    // 3. Sybil 1:1 fan-in
    const sybilRes = await fetch(`${base}/v1/ratings/seller?domain=keyring-agent.blockchhub.link`);
    assert.equal(sybilRes.status, 200);
    const sybil = await sybilRes.json();
    assert.equal(sybil.rating.grade, 'D');
    assert.ok(sybil.rating.flags.includes('SYBIL_1TO1_FANIN'));

    // 4. Decimal quote bomb
    const bombRes = await fetch(`${base}/v1/ratings/seller?domain=api.k-agentpay.com`);
    assert.equal(bombRes.status, 200);
    const bomb = await bombRes.json();
    assert.equal(bomb.rating.grade, 'F');
    assert.ok(bomb.rating.flags.includes('DECIMAL_SCALE_BOMB'));

    // 5. payTo wallet -> listed domain (case-insensitive)
    const payToRes = await fetch(`${base}/v1/ratings/seller?payTo=0x47D3394C7234714E4B9E9B74827C12BE847F9DDA`);
    assert.equal(payToRes.status, 200);
    const payTo = await payToRes.json();
    assert.equal(payTo.matchType, 'payTo_to_domain');
    assert.equal(payTo.rating.domain, 'x402.dtelecom.org');
    assert.ok(payTo.rating.flags.includes('POST_VALIDATES_BODY_BEFORE_402'));
    assert.ok(payTo.rating.flags.includes('BOILERPLATE_SCHEMA_THEATER'));

    // 6. Unlisted dark-B2B wallet
    const darkRes = await fetch(`${base}/v1/ratings/seller?payTo=0x3dcbef58b30fac60a897cd4ed1daed5de33b32e1`);
    assert.equal(darkRes.status, 200);
    const dark = await darkRes.json();
    assert.equal(dark.matchType, 'unlisted_dark_b2b_wallet');
    assert.equal(dark.rating.listed, false);
    assert.ok(dark.rating.flags.includes('UNLISTED_DARK_B2B'));

    // 7. Missing query -> 400; unknown domain -> 404
    const badRes = await fetch(`${base}/v1/ratings/seller`);
    assert.equal(badRes.status, 400);
    const missRes = await fetch(`${base}/v1/ratings/seller?domain=nonexistent-seller-xyz.example`);
    assert.equal(missRes.status, 404);
  });
});

test('GET /v1/ratings/leaderboard supports grade, flag, and revenue sorting', async () => {
  await withServer({ env: {} }, async (base) => {
    const bRes = await fetch(`${base}/v1/ratings/leaderboard?grade=B&limit=20`);
    assert.equal(bRes.status, 200);
    const bBody = await bRes.json();
    assert.equal(bBody.totalMatched, 9);
    assert.equal(bBody.count, 9);
    assert.equal(bBody.sellers[0].domain, 'api.vapinetwork.ai');

    const botRes = await fetch(`${base}/v1/ratings/leaderboard?flag=COORDINATED_BOT_FARM`);
    assert.equal(botRes.status, 200);
    const botBody = await botRes.json();
    assert.equal(botBody.totalMatched, 2);
    const botDomains = botBody.sellers.map((s) => s.domain).sort();
    assert.deepEqual(botDomains, ['ax1-new.vercel.app', 'console.ax1.vc']);

    const revRes = await fetch(`${base}/v1/ratings/leaderboard?sort=revenue&limit=5`);
    assert.equal(revRes.status, 200);
    const revBody = await revRes.json();
    assert.equal(revBody.count, 5);
    assert.equal(revBody.sellers[0].domain, 'x402.dtelecom.org');

    // Polygon-style open-core soft cap: Top-25 default stays free; bulk offset/limit requires API key
    const topRes = await fetch(`${base}/v1/ratings/leaderboard`);
    assert.equal(topRes.status, 200);
    const topBody = await topRes.json();
    assert.equal(topBody.count, 25);

    const bulkOffsetRes = await fetch(`${base}/v1/ratings/leaderboard?limit=10&offset=25`);
    assert.equal(bulkOffsetRes.status, 402);
    const bulkOffsetBody = await bulkOffsetRes.json();
    assert.equal(bulkOffsetBody.error.code, 'bulk_ratings_api_key_required');

    const bulkLimitRes = await fetch(`${base}/v1/ratings/leaderboard?limit=50&offset=0`);
    assert.equal(bulkLimitRes.status, 402);

    // Billing plans surface Polygon-style openCoreModel without breaking existing plans
    const plansRes = await fetch(`${base}/v1/billing/plans`);
    assert.equal(plansRes.status, 200);
    const plansBody = await plansRes.json();
    assert.ok(plansBody.openCoreModel && Array.isArray(plansBody.openCoreModel.institutionalOffers));
    assert.equal(plansBody.openCoreModel.institutionalOffers.length, 3);
    assert.deepEqual(plansBody.openCoreModel.prepaidCreditPackTiersUsd, [1, 5, 25, 100, 250]);
  });
});

test('GET /v1/ratings/leaderboard allows authenticated bulk pagination without consuming quota', async () => {
  await withServer({ env: { PAXIOM_API_KEYS: 'pxm_test_ratings_bulk_key' } }, async (base) => {
    const res = await fetch(`${base}/v1/ratings/leaderboard?limit=30&offset=25`, {
      headers: { authorization: 'Bearer pxm_test_ratings_bulk_key' }
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.count, 30);
    assert.equal(body.filters.offset, 25);
  });
});

test('MCP check_seller_reputation serves empirical ratings when PAXIOM_AUTHORITY_UPSTREAM_URL is unset', async () => {
  await withServer({ env: {} }, async (base) => {
    const callTool = async (args) => {
      const res = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: {
            name: 'check_seller_reputation',
            arguments: args
          }
        })
      });
      assert.equal(res.status, 200);
      return await res.json();
    };

    const hit = await callTool({ origin: 'https://console.ax1.vc' });
    assert.equal(hit.result.isError, false);
    assert.equal(hit.result.structuredContent.ok, true);
    assert.equal(hit.result.structuredContent.reputation.grade, 'C');
    assert.ok(hit.result.structuredContent.reputation.flags.includes('COORDINATED_BOT_FARM'));

    const unknown = await callTool({ origin: 'https://never-seen-seller.example' });
    assert.equal(unknown.result.isError, false);
    assert.equal(unknown.result.structuredContent.ok, true);
    assert.equal(unknown.result.structuredContent.reputation.grade, 'UNRATED');
    assert.equal(unknown.result.structuredContent.reputation.found, false);
  });
});

/**
 * Fail-closed 6-invariant DKG v10 Curator Gate (WM -> SWM) for x402
 * settlement + SLA receipts, and Round-2 VerifiableMemoryPromotionManifest.
 */
import { scanLeaks } from './receipt-graph.mjs';

export function evaluateReceiptCuratorGate({
  contextGraph,
  payment,
  sla,
  nonceClaim,
  asset,
  requireSlaPass = false,
}) {
  const checks = [];
  const add = (id, passed, detail) => checks.push({ id, passed: Boolean(passed), detail });

  // 1. Cryptographic payment authorization / facilitator receipt valid
  add(
    'x402-payment-crypto-valid',
    Boolean(payment?.valid),
    payment?.valid
      ? `Verified ${payment.scheme} on ${payment.network} (payer=${payment.payer}, amount=${payment.amountMicroUsdc})`
      : `Payment verification failed: ${(payment?.errors || ['missing payment']).join('; ')}`,
  );

  // 2. Non-zero positive payment amount
  const amt = BigInt(payment?.amountMicroUsdc || '0');
  add(
    'positive-settlement-amount',
    amt > 0n,
    amt > 0n ? `Settled ${amt} micro-units` : 'Zero or negative payment amount',
  );

  // 3. Nonce freshness (replay / double-spend protection)
  add(
    'nonce-freshness',
    Boolean(nonceClaim?.fresh),
    nonceClaim?.fresh
      ? `Nonce ${payment?.nonce} claimed cleanly on ${payment?.network}`
      : `Replay detected: nonce already claimed by receipt ${nonceClaim?.existingReceiptId}`,
  );

  // 4. Deterministic HTTP request/response SHA-256 commitment
  const commitsOk =
    /^[a-f0-9]{64}$/.test(sla?.requestSha256 || '') &&
    /^[a-f0-9]{64}$/.test(sla?.responseSha256 || '');
  add(
    'http-payload-commitment',
    commitsOk,
    commitsOk
      ? `req=${sla.requestSha256.slice(0, 12)}... resp=${sla.responseSha256.slice(0, 12)}...`
      : 'Missing 64-hex request/response SHA-256 commitments',
  );

  // 5. Optional strict SLA pass requirement (false allows publishing SLA breach receipts for reputation!)
  const slaCheckOk = !requireSlaPass || Boolean(sla?.slaMet);
  add(
    'sla-policy-check',
    slaCheckOk,
    sla?.slaMet
      ? `SLA met (HTTP ${sla.statusCode}, ${sla.latencyMs}ms <= ${sla.maxLatencyMs}ms)`
      : `SLA breach recorded (${(sla?.violations || []).join('; ')})`,
  );

  // 6. Zero leaked secrets / local machine paths in canonical N-Quads + valid ContextGraph
  const leaks = scanLeaks(asset?.nquads || '');
  const graphOk = typeof contextGraph === 'string' && contextGraph.trim().length > 0 && (asset?.quadCount ?? 0) > 0;
  add(
    'zero-secret-leaks-and-graph',
    leaks.length === 0 && graphOk,
    leaks.length === 0 && graphOk
      ? `${asset.quadCount} canonical N-Quads clean for ${asset.graphIri}`
      : leaks.length > 0
        ? `Secret/path leak detected in N-Quads (${leaks.length} pattern(s))`
        : 'Missing ContextGraph target or empty N-Quads',
  );

  const approved = checks.every((c) => c.passed);
  return {
    approved,
    decision: approved ? 'APPROVE_SWM_PROMOTION' : 'REJECT_FAIL_CLOSED',
    checks,
    blockingReasons: checks.filter((c) => !c.passed).map((c) => `${c.id}: ${c.detail}`),
  };
}

export function buildX402VerifiableMemoryManifest({
  assertionName,
  contextGraph,
  payment,
  sla,
  asset,
  curatorDecision,
  payoutNetwork = 'base',
}) {
  if (!curatorDecision?.approved) {
    throw new Error(
      `Curator Gate rejected SWM promotion: ${(curatorDecision?.blockingReasons || []).join('; ')}`,
    );
  }
  return {
    schemaVersion: '1.0.0',
    kind: 'VerifiableMemoryPromotionManifest',
    targetRound: 'dkg-v10-round-2-verifiable-memory',
    assertionName,
    sourceLayer: 'WM',
    promotedLayer: 'SWM',
    nextLayer: 'VM',
    contextGraphIri: asset.graphIri,
    contextGraphName: contextGraph,
    receiptCommitment: {
      receiptId: asset.receiptId,
      receiptNodeIri: asset.receiptNode,
      quadCount: asset.quadCount,
      nquadsSha256: asset.contentHash,
      merkleRootSha256: asset.merkleRoot,
    },
    settlementSummary: {
      scheme: payment.scheme,
      network: payment.network,
      asset: payment.asset,
      payer: payment.payer,
      payee: payment.payee,
      amountMicroUsdc: payment.amountMicroUsdc,
      nonce: payment.nonce,
      txHash: payment.txHash,
      slaMet: sla.slaMet,
      latencyMs: sla.latencyMs,
    },
    oracleHooks: {
      paranetReputationSparql: `SELECT ?seller (COUNT(?r) AS ?calls) WHERE { GRAPH <${asset.graphIri}> { ?r <https://x402.org/vocab#payee> ?s . ?s <https://x402.org/vocab#payoutAddress> ?seller . ?r <https://x402.org/vocab#slaMet> "true"^^<http://www.w3.org/2001/XMLSchema#boolean> } } GROUP BY ?seller`,
      convictionNetworkPreference: payoutNetwork,
      requiresOnChainPublishApproval: true,
    },
    curatorChecks: curatorDecision.checks,
    generatedAt: new Date().toISOString(),
  };
}

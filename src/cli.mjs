#!/usr/bin/env node
/**
 * CLI for dkg-x402-receipts:
 *   dkg-x402 demo
 *   dkg-x402 verify --bundle <json> [--context-graph <name>] [--publish]
 *   dkg-x402 mcp
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  BASE_USDC_DOMAIN,
  privateKeyToAddress,
  hashEip3009TypedData,
  signDigestSecp256k1,
  encodeX402Header,
  verifyEvmX402Payment,
  evaluateEndpointSla,
  NonceRegistry,
  buildX402ReceiptAsset,
  aggregateSellerReputation,
  evaluateReceiptCuratorGate,
  buildX402VerifiableMemoryManifest,
  DkgNodeBridge,
  buildSellerReputationSparql,
  createInMemoryDkgNode,
} from './index.mjs';
import { startMcpStdioServer } from './mcp.mjs';

async function runDemo() {
  // Ephemeral demo-only secp256k1 buyer key (never holds real funds)
  const demoBuyerPriv = '0x' + crypto.randomBytes(32).toString('hex');
  const demoBuyerAddr = privateKeyToAddress(demoBuyerPriv);
  const sellerAddr = '0xE30A013BA2d32cE51481006Ca5c06F6EDe188024';
  const nowSec = Math.floor(Date.now() / 1000);
  const nonce = '0x' + crypto.randomBytes(32).toString('hex');

  const paymentRequired = {
    x402Version: 2,
    scheme: 'exact',
    network: 'eip155:8453',
    asset: BASE_USDC_DOMAIN.verifyingContract,
    payTo: sellerAddr,
    maxAmountRequired: '50000', // $0.05 USDC (6 decimals)
    resource: 'https://api.example.org/x402/v1/code-audit',
  };

  const authorization = {
    from: demoBuyerAddr,
    to: sellerAddr,
    value: '50000',
    validAfter: String(nowSec - 60),
    validBefore: String(nowSec + 600),
    nonce,
  };

  const digest = hashEip3009TypedData(BASE_USDC_DOMAIN, authorization);
  const signature = signDigestSecp256k1(digest, demoBuyerPriv);
  const paymentSignatureHeader = encodeX402Header({
    x402Version: 2,
    scheme: 'exact',
    network: 'eip155:8453',
    payload: { signature, authorization },
  });
  const paymentResponseHeader = encodeX402Header({
    success: true,
    transaction: '0x' + crypto.createHash('sha256').update(nonce).digest('hex'),
    network: 'eip155:8453',
  });

  const payment = verifyEvmX402Payment({
    paymentRequired: encodeX402Header(paymentRequired),
    paymentSignature: paymentSignatureHeader,
    paymentResponse: paymentResponseHeader,
    nowSec,
  });

  const sla = evaluateEndpointSla({
    endpointUrl: paymentRequired.resource,
    method: 'POST',
    requestBody: { repo: 'acme/contracts', commit: 'abc1234' },
    statusCode: 200,
    responseBody: { findings: 0, riskScore: 'LOW' },
    latencyMs: 312,
    maxLatencyMs: 2500,
  });

  const contextGraph = 'swm:x402-receipts:base-prod';
  const asset = buildX402ReceiptAsset({ contextGraph, payment, sla });
  const registry = new NonceRegistry();
  const nonceClaim = registry.claim(payment.network, payment.nonce, asset.receiptId);
  const curator = evaluateReceiptCuratorGate({ contextGraph, payment, sla, nonceClaim, asset });
  const manifest = buildX402VerifiableMemoryManifest({
    assertionName: `x402-${asset.receiptId.slice(0, 16)}`,
    contextGraph,
    payment,
    sla,
    asset,
    curatorDecision: curator,
  });

  const { server } = createInMemoryDkgNode();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const bridge = new DkgNodeBridge({ apiUrl: `http://127.0.0.1:${port}` });

  try {
    await bridge.createContextGraph(contextGraph, 'Agentic x402 settlement & SLA receipts');
    await bridge.createAssertion(manifest.assertionName, contextGraph);
    await bridge.writeAssertion(manifest.assertionName, asset);
    const promoted = await bridge.promoteAssertion(manifest.assertionName, { contextGraph, manifest });
    const sparql = buildSellerReputationSparql({ sellerAddress: sellerAddr, graphIri: asset.graphIri });
    const queryRes = await bridge.sparqlQuery(sparql);
    const rep = aggregateSellerReputation([{ payment, sla }]);

    console.log(
      JSON.stringify(
        {
          step1_eip3009_ecrecover: { valid: payment.valid, payer: payment.payer, payee: payment.payee, amountMicroUsdc: payment.amountMicroUsdc },
          step2_sla_commitment: { slaMet: sla.slaMet, latencyMs: sla.latencyMs, responseSha256: sla.responseSha256 },
          step3_rdf_merkle: { graphIri: asset.graphIri, quadCount: asset.quadCount, merkleRoot: asset.merkleRoot },
          step4_curator_gate: { approved: curator.approved, decision: curator.decision },
          step5_swm_promotion: promoted,
          step6_paranet_reputation: rep[0],
          step7_sparql_hits: queryRes.results.length,
        },
        null,
        2,
      ),
    );
  } finally {
    server.close();
  }
}

async function main() {
  const cmd = process.argv[2] || 'demo';
  if (cmd === 'demo') return runDemo();
  if (cmd === 'mcp') return startMcpStdioServer();
  if (cmd === 'verify') {
    const idx = process.argv.indexOf('--bundle');
    if (idx === -1 || !process.argv[idx + 1]) throw new Error('Missing --bundle <path>');
    const bundle = JSON.parse(fs.readFileSync(process.argv[idx + 1], 'utf8'));
    const payment = verifyEvmX402Payment(bundle);
    const sla = evaluateEndpointSla(bundle.slaInput);
    const contextGraph = bundle.contextGraph || 'swm:x402-receipts:default';
    const asset = buildX402ReceiptAsset({ contextGraph, payment, sla });
    const nonceClaim = new NonceRegistry().claim(payment.network, payment.nonce, asset.receiptId);
    const curator = evaluateReceiptCuratorGate({ contextGraph, payment, sla, nonceClaim, asset });
    console.log(JSON.stringify({ payment, sla, curator, asset }, null, 2));
    if (!curator.approved) process.exitCode = 2;
    return;
  }
  throw new Error(`Unknown command: ${cmd}. Use demo | verify | mcp`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}

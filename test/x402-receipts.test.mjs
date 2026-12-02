import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  keccak256Hex,
  toChecksumAddress,
  privateKeyToAddress,
  signDigestSecp256k1,
  ecRecover,
  hashEip712Domain,
  hashEip3009TypedData,
  BASE_USDC_DOMAIN,
  encodeX402Header,
  decodeX402Header,
  verifyEvmX402Payment,
  signSolanaFacilitatorReceipt,
  verifySolanaX402Receipt,
  evaluateEndpointSla,
  NonceRegistry,
  scanLeaks,
  merkleRootOverLines,
  buildX402ReceiptAsset,
  aggregateSellerReputation,
  evaluateReceiptCuratorGate,
  buildX402VerifiableMemoryManifest,
  DkgNodeBridge,
  buildSellerReputationSparql,
  createInMemoryDkgNode,
} from '../src/index.mjs';
import { createMcpHandler } from '../src/mcp.mjs';

const TEST_PRIV = '0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';
const TEST_BUYER = privateKeyToAddress(TEST_PRIV);
const SELLER_ADDR = '0xE30A013BA2d32cE51481006Ca5c06F6EDe188024';
const NOW = 1796250000;

function makeSignedEvmBundle(overrides = {}) {
  const nonce = overrides.nonce || '0x' + 'ab'.repeat(32);
  const paymentRequired = {
    x402Version: 2,
    scheme: 'exact',
    network: 'eip155:8453',
    asset: BASE_USDC_DOMAIN.verifyingContract,
    payTo: SELLER_ADDR,
    maxAmountRequired: '50000',
    resource: 'https://api.example.org/x402/audit',
    ...overrides.req,
  };
  const authorization = {
    from: TEST_BUYER,
    to: SELLER_ADDR,
    value: '50000',
    validAfter: String(NOW - 60),
    validBefore: String(NOW + 600),
    nonce,
    ...overrides.auth,
  };
  const digest = hashEip3009TypedData(BASE_USDC_DOMAIN, authorization);
  const signature = overrides.signature || signDigestSecp256k1(digest, TEST_PRIV);
  const paymentSignature = encodeX402Header({
    x402Version: 2,
    scheme: 'exact',
    network: 'eip155:8453',
    payload: { signature, authorization },
  });
  const paymentResponse = encodeX402Header({
    success: true,
    transaction: '0x' + '11'.repeat(32),
  });
  return {
    paymentRequired: encodeX402Header(paymentRequired),
    paymentSignature,
    paymentResponse,
    nowSec: overrides.nowSec ?? NOW,
  };
}

test('1. keccak256 matches canonical Ethereum empty-string and hello vectors', () => {
  assert.equal(keccak256Hex(''), '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  assert.equal(keccak256Hex('hello'), '0x1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8');
});

test('2. privateKeyToAddress matches standard Ethereum test vector', () => {
  // Known Ethereum test key 0x4c0883... -> 0x2c7536E3605D9C16a7a3D7b1898e529396a65c23
  assert.equal(TEST_BUYER, '0x2c7536E3605D9C16a7a3D7b1898e529396a65c23');
});

test('3. toChecksumAddress applies EIP-55 mixed-case checksum', () => {
  assert.equal(
    toChecksumAddress('0xe30a013ba2d32ce51481006ca5c06f6ede188024'),
    '0xE30A013BA2d32cE51481006Ca5c06F6EDe188024',
  );
});

test('4. signDigestSecp256k1 + ecRecover recovers exact Ethereum signer address', () => {
  const digest = Buffer.from(keccak256Hex('x402-test-message').slice(2), 'hex');
  const sig = signDigestSecp256k1(digest, TEST_PRIV);
  assert.equal(ecRecover(digest, sig), TEST_BUYER);
});

test('5. hashEip712Domain computes 32-byte Base USDC domain separator', () => {
  const sep = hashEip712Domain(BASE_USDC_DOMAIN);
  assert.equal(sep.length, 32);
});

test('6. encodeX402Header / decodeX402Header round-trips base64 JSON headers', () => {
  const obj = { x402Version: 2, payTo: SELLER_ADDR };
  assert.deepEqual(decodeX402Header(encodeX402Header(obj)), obj);
});

test('7. verifyEvmX402Payment verifies genuine EIP-3009 Base USDC authorization', () => {
  const res = verifyEvmX402Payment(makeSignedEvmBundle());
  assert.equal(res.valid, true);
  assert.equal(res.payer, TEST_BUYER);
  assert.equal(res.payee, SELLER_ADDR);
  assert.equal(res.amountMicroUsdc, '50000');
});

test('8. verifyEvmX402Payment rejects underpayment', () => {
  const res = verifyEvmX402Payment(makeSignedEvmBundle({ auth: { value: '1000' } }));
  assert.equal(res.valid, false);
  assert.match(res.errors.join(' '), /Underpayment/);
});

test('9. verifyEvmX402Payment rejects payTo address hijack', () => {
  const res = verifyEvmX402Payment(
    makeSignedEvmBundle({ auth: { to: '0x000000000000000000000000000000000000dEaD' } }),
  );
  assert.equal(res.valid, false);
  assert.match(res.errors.join(' '), /payTo mismatch/);
});

test('10. verifyEvmX402Payment rejects expired authorization window', () => {
  const res = verifyEvmX402Payment(makeSignedEvmBundle({ nowSec: NOW + 1200 }));
  assert.equal(res.valid, false);
  assert.match(res.errors.join(' '), /expired/i);
});

test('11. verifyEvmX402Payment rejects forged signature from wrong signer', () => {
  const otherPriv = '0x1111111111111111111111111111111111111111111111111111111111111111';
  const auth = {
    from: TEST_BUYER,
    to: SELLER_ADDR,
    value: '50000',
    validAfter: String(NOW - 60),
    validBefore: String(NOW + 600),
    nonce: '0x' + 'cd'.repeat(32),
  };
  const forgedSig = signDigestSecp256k1(hashEip3009TypedData(BASE_USDC_DOMAIN, auth), otherPriv);
  const res = verifyEvmX402Payment(makeSignedEvmBundle({ auth, signature: forgedSig }));
  assert.equal(res.valid, false);
  assert.match(res.errors.join(' '), /signer mismatch/);
});

test('12. verifySolanaX402Receipt verifies real Ed25519 facilitator attestation', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const receipt = {
    network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    asset: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    payer: '9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin',
    payee: 'F4FVdS3sM7PF2kwxF4sd6deAMc73RX97Gs5xNTedjrpn',
    amountMicroUsdc: '25000',
    txSignature: '5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW',
    nonce: 'sol-nonce-001',
  };
  receipt.facilitatorSig = signSolanaFacilitatorReceipt(receipt, privateKey);
  const res = verifySolanaX402Receipt({
    paymentRequired: { payTo: receipt.payee, maxAmountRequired: '25000' },
    receipt,
    facilitatorPublicKeyPem: pubPem,
  });
  assert.equal(res.valid, true);
  assert.equal(res.scheme, 'exact-solana-spl');
});

test('13. verifySolanaX402Receipt rejects tampered Solana amount', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const receipt = {
    network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    asset: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    payer: '9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin',
    payee: 'F4FVdS3sM7PF2kwxF4sd6deAMc73RX97Gs5xNTedjrpn',
    amountMicroUsdc: '25000',
    txSignature: '5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW',
    nonce: 'sol-nonce-002',
  };
  receipt.facilitatorSig = signSolanaFacilitatorReceipt(receipt, privateKey);
  receipt.amountMicroUsdc = '999999';
  const res = verifySolanaX402Receipt({
    paymentRequired: { payTo: receipt.payee, maxAmountRequired: '25000' },
    receipt,
    facilitatorPublicKeyPem: pubPem,
  });
  assert.equal(res.valid, false);
});

test('14. evaluateEndpointSla passes 200 JSON within latency budget', () => {
  const sla = evaluateEndpointSla({
    endpointUrl: 'https://api.example.org/x402/audit',
    statusCode: 200,
    latencyMs: 180,
    maxLatencyMs: 2000,
    requestBody: { a: 1 },
    responseBody: { ok: true },
  });
  assert.equal(sla.slaMet, true);
  assert.equal(sla.requestSha256.length, 64);
  assert.equal(sla.responseSha256.length, 64);
});

test('15. evaluateEndpointSla flags 503 status and latency breach', () => {
  const sla = evaluateEndpointSla({
    endpointUrl: 'https://api.example.org/x402/audit',
    statusCode: 503,
    latencyMs: 8500,
    maxLatencyMs: 2000,
  });
  assert.equal(sla.slaMet, false);
  assert.equal(sla.violations.length, 2);
});

test('16. NonceRegistry detects replay double-spend on same network+nonce', () => {
  const reg = new NonceRegistry();
  assert.equal(reg.claim('eip155:8453', '0x01', 'r1').fresh, true);
  const dup = reg.claim('eip155:8453', '0x01', 'r2');
  assert.equal(dup.fresh, false);
  assert.equal(dup.existingReceiptId, 'r1');
});

test('17. scanLeaks catches leaked tokens and local machine paths', () => {
  assert.ok(scanLeaks('Bearer abcdefghijklmnopqrstuvwx').length >= 1);
  assert.ok(scanLeaks('/home/alice/keys/wallet.json').length >= 1);
  assert.equal(scanLeaks('https://api.example.org/x402/audit').length, 0);
});

test('18. merkleRootOverLines is deterministic and order-independent', () => {
  const a = ['<1> <p> "a" <g> .', '<2> <p> "b" <g> .', '<3> <p> "c" <g> .'];
  const b = ['<3> <p> "c" <g> .', '<1> <p> "a" <g> .', '<2> <p> "b" <g> .'];
  assert.equal(merkleRootOverLines(a), merkleRootOverLines(b));
});

test('19. buildX402ReceiptAsset produces canonical N-Quads + JSON-LD', () => {
  const payment = verifyEvmX402Payment(makeSignedEvmBundle());
  const sla = evaluateEndpointSla({ endpointUrl: 'https://api.example.org/x402/audit', statusCode: 200, latencyMs: 210 });
  const asset = buildX402ReceiptAsset({ contextGraph: 'swm:x402:prod', payment, sla });
  assert.ok(asset.quadCount >= 18);
  assert.match(asset.nquads, /SettlementReceipt/);
  assert.equal(asset.jsonld['x402:payer'], TEST_BUYER);
});

test('20. Curator Gate approves verified fresh receipt and emits Round-2 VM manifest', () => {
  const payment = verifyEvmX402Payment(makeSignedEvmBundle());
  const sla = evaluateEndpointSla({ endpointUrl: 'https://api.example.org/x402/audit', statusCode: 200, latencyMs: 210 });
  const asset = buildX402ReceiptAsset({ contextGraph: 'swm:x402:prod', payment, sla });
  const nonceClaim = new NonceRegistry().claim(payment.network, payment.nonce, asset.receiptId);
  const gate = evaluateReceiptCuratorGate({ contextGraph: 'swm:x402:prod', payment, sla, nonceClaim, asset });
  assert.equal(gate.approved, true);
  const manifest = buildX402VerifiableMemoryManifest({
    assertionName: 'x402-demo-1',
    contextGraph: 'swm:x402:prod',
    payment,
    sla,
    asset,
    curatorDecision: gate,
  });
  assert.equal(manifest.promotedLayer, 'SWM');
  assert.equal(manifest.nextLayer, 'VM');
  assert.equal(manifest.receiptCommitment.merkleRootSha256, asset.merkleRoot);
});

test('21. Curator Gate fails closed on replayed nonce', () => {
  const payment = verifyEvmX402Payment(makeSignedEvmBundle());
  const sla = evaluateEndpointSla({ endpointUrl: 'https://api.example.org/x402/audit', statusCode: 200, latencyMs: 210 });
  const asset = buildX402ReceiptAsset({ contextGraph: 'swm:x402:prod', payment, sla });
  const reg = new NonceRegistry();
  reg.claim(payment.network, payment.nonce, 'earlier-receipt');
  const dupClaim = reg.claim(payment.network, payment.nonce, asset.receiptId);
  const gate = evaluateReceiptCuratorGate({ contextGraph: 'swm:x402:prod', payment, sla, nonceClaim: dupClaim, asset });
  assert.equal(gate.approved, false);
  assert.ok(gate.blockingReasons.some((r) => r.startsWith('nonce-freshness')));
});

test('22. Curator Gate fails closed when secret/path leaks into N-Quads', () => {
  const payment = verifyEvmX402Payment(makeSignedEvmBundle());
  const sla = evaluateEndpointSla({ endpointUrl: 'https://api.example.org/x402/audit', statusCode: 200, latencyMs: 210 });
  const asset = buildX402ReceiptAsset({ contextGraph: 'swm:x402:prod', payment, sla });
  asset.nquads += '<urn:a> <urn:b> "ghp_1234567890abcdefghijklmnop" <urn:g> .\n';
  const nonceClaim = new NonceRegistry().claim(payment.network, payment.nonce, asset.receiptId);
  const gate = evaluateReceiptCuratorGate({ contextGraph: 'swm:x402:prod', payment, sla, nonceClaim, asset });
  assert.equal(gate.approved, false);
  assert.ok(gate.blockingReasons.some((r) => r.startsWith('zero-secret-leaks-and-graph')));
});

test('23. aggregateSellerReputation computes SLA rate, settled volume, and p50/p95 latency', () => {
  const rep = aggregateSellerReputation([
    { payment: { payee: SELLER_ADDR, amountMicroUsdc: '50000' }, sla: { slaMet: true, latencyMs: 120 } },
    { payment: { payee: SELLER_ADDR, amountMicroUsdc: '50000' }, sla: { slaMet: true, latencyMs: 240 } },
    { payment: { payee: SELLER_ADDR, amountMicroUsdc: '50000' }, sla: { slaMet: false, latencyMs: 6000 } },
  ]);
  assert.equal(rep[0].totalCalls, 3);
  assert.equal(rep[0].totalSettledMicroUsdc, '150000');
  assert.equal(rep[0].slaSuccessRate, 0.6667);
  assert.equal(rep[0].p50LatencyMs, 240);
});

test('24. End-to-end DKG v10 HTTP lifecycle (WM -> Curator Gate -> SWM -> SPARQL)', async () => {
  const { server, store } = createInMemoryDkgNode();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const bridge = new DkgNodeBridge({ apiUrl: `http://127.0.0.1:${port}` });
  try {
    const payment = verifyEvmX402Payment(makeSignedEvmBundle());
    const sla = evaluateEndpointSla({ endpointUrl: 'https://api.example.org/x402/audit', statusCode: 200, latencyMs: 195 });
    const asset = buildX402ReceiptAsset({ contextGraph: 'swm:x402:e2e', payment, sla });
    const nonceClaim = new NonceRegistry().claim(payment.network, payment.nonce, asset.receiptId);
    const gate = evaluateReceiptCuratorGate({ contextGraph: 'swm:x402:e2e', payment, sla, nonceClaim, asset });
    const manifest = buildX402VerifiableMemoryManifest({
      assertionName: 'x402-e2e-1',
      contextGraph: 'swm:x402:e2e',
      payment,
      sla,
      asset,
      curatorDecision: gate,
    });
    await bridge.createContextGraph('swm:x402:e2e', 'E2E x402');
    await bridge.createAssertion('x402-e2e-1', 'swm:x402:e2e');
    await bridge.writeAssertion('x402-e2e-1', asset);
    const promo = await bridge.promoteAssertion('x402-e2e-1', { contextGraph: 'swm:x402:e2e', manifest });
    assert.equal(promo.layer, 'SWM');
    assert.equal(store.assertions.get('x402-e2e-1').layer, 'SWM');

    const sparql = buildSellerReputationSparql({ sellerAddress: SELLER_ADDR, graphIri: asset.graphIri });
    const q = await bridge.sparqlQuery(sparql);
    assert.equal(q.results.length, 1);
    assert.equal(q.results[0].layer, 'SWM');
  } finally {
    server.close();
  }
});

test('25. MCP server handles initialize, tools/list, and x402_verify_receipt + replay rejection', () => {
  const handle = createMcpHandler();
  assert.equal(handle({ id: 1, method: 'initialize' }).result.serverInfo.name, 'dkg-x402-receipts');
  assert.equal(handle({ id: 2, method: 'tools/list' }).result.tools.length, 2);

  const bundle = makeSignedEvmBundle();
  const call1 = handle({
    id: 3,
    method: 'tools/call',
    params: {
      name: 'x402_verify_receipt',
      arguments: {
        scheme: 'evm-eip3009',
        ...bundle,
        slaInput: { endpointUrl: 'https://api.example.org/x402/audit', statusCode: 200, latencyMs: 150 },
      },
    },
  });
  const res1 = JSON.parse(call1.result.content[0].text);
  assert.equal(res1.curator.approved, true);
  assert.equal(res1.manifest.promotedLayer, 'SWM');

  // Replay exact same nonce -> must fail closed!
  const call2 = handle({
    id: 4,
    method: 'tools/call',
    params: {
      name: 'x402_verify_receipt',
      arguments: {
        scheme: 'evm-eip3009',
        ...bundle,
        slaInput: { endpointUrl: 'https://api.example.org/x402/audit', statusCode: 200, latencyMs: 150 },
      },
    },
  });
  const res2 = JSON.parse(call2.result.content[0].text);
  assert.equal(res2.curator.approved, false);
});

test('26. MCP server x402_seller_reputation returns aggregated stats and SPARQL', () => {
  const handle = createMcpHandler();
  const call = handle({
    id: 5,
    method: 'tools/call',
    params: {
      name: 'x402_seller_reputation',
      arguments: {
        sellerAddress: SELLER_ADDR,
        records: [{ payment: { payee: SELLER_ADDR, amountMicroUsdc: '50000' }, sla: { slaMet: true, latencyMs: 100 } }],
      },
    },
  });
  const payload = JSON.parse(call.result.content[0].text);
  assert.equal(payload.reputation[0].slaSuccessRate, 1);
  assert.match(payload.sparql, /SettlementReceipt/);
});

/**
 * Nonce replay/double-spend registry, Seller SLA Reputation Aggregator,
 * canonical RDF N-Quads + JSON-LD ContextGraph emitter, and SHA-256 Merkle root.
 */
import crypto from 'node:crypto';
import { sha256Hex } from './x402.mjs';

const SECRET_SCAN = [
  /ghp_[A-Za-z0-9]{20,}/,
  /github_pat_[A-Za-z0-9_]{20,}/,
  /sk-[A-Za-z0-9_-]{20,}/,
  /Bearer\s+[A-Za-z0-9._-]{20,}/i,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /(?:\/home\/[A-Za-z0-9._-]+|\/Users\/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)/,
];

export function scanLeaks(text) {
  const str = String(text ?? '');
  return SECRET_SCAN.filter((re) => re.test(str)).map((re) => re.source);
}

export class NonceRegistry {
  constructor() {
    this._seen = new Map();
  }
  has(network, nonce) {
    return this._seen.has(`${network}::${nonce}`);
  }
  claim(network, nonce, receiptId) {
    const key = `${network}::${nonce}`;
    if (this._seen.has(key)) {
      return { fresh: false, existingReceiptId: this._seen.get(key) };
    }
    this._seen.set(key, receiptId);
    return { fresh: true, existingReceiptId: null };
  }
  size() {
    return this._seen.size;
  }
}

export function slugify(raw) {
  return (
    String(raw || '')
      .normalize('NFKD')
      .replace(/[\u0300-\u036f]/g, '')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'x402-receipt'
  );
}

export function merkleRootOverLines(lines) {
  if (!lines.length) return sha256Hex('');
  let layer = [...lines].sort().map((l) => Buffer.from(sha256Hex(l), 'hex'));
  while (layer.length > 1) {
    const next = [];
    for (let i = 0; i < layer.length; i += 2) {
      const a = layer[i];
      const b = i + 1 < layer.length ? layer[i + 1] : a;
      next.push(crypto.createHash('sha256').update(Buffer.concat([a, b])).digest());
    }
    layer = next;
  }
  return layer[0].toString('hex');
}

const NS = {
  rdf: 'http://www.w3.org/1999/02/22-rdf-syntax-ns#',
  xsd: 'http://www.w3.org/2001/XMLSchema#',
  schema: 'https://schema.org/',
  x402: 'https://x402.org/vocab#',
  dkg: 'https://origintrail.io/dkg/v10#',
};

const iri = (u) => `<${String(u).replace(/[<>" {}|\\^`]/g, encodeURIComponent)}>`;
const lit = (s, dt = null) => {
  const esc = String(s ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
  return dt ? `"${esc}"^^<${dt}>` : `"${esc}"`;
};

/**
 * Emit canonical RDF N-Quads + JSON-LD Knowledge Asset for a verified x402
 * payment + endpoint SLA receipt.
 */
export function buildX402ReceiptAsset({
  contextGraph = 'swm:x402-receipts:default',
  payment,
  sla,
  timestamp = new Date().toISOString(),
}) {
  const graphIri = `urn:dkg:context-graph:${slugify(contextGraph)}`;
  const receiptId = sha256Hex(`${payment.network}|${payment.nonce}|${sla.endpointUrl}|${sla.responseSha256}`).slice(0, 32);
  const receiptNode = `urn:dkg:x402-receipt:${receiptId}`;
  const sellerNode = `urn:dkg:x402-seller:${sha256Hex(String(payment.payee).toLowerCase()).slice(0, 24)}`;
  const endpointNode = `urn:dkg:x402-endpoint:${sha256Hex(sla.endpointUrl).slice(0, 24)}`;

  const quads = [];
  const add = (s, p, o) => quads.push(`${s} ${p} ${o} ${iri(graphIri)} .`);

  add(iri(receiptNode), iri(`${NS.rdf}type`), iri(`${NS.x402}SettlementReceipt`));
  add(iri(receiptNode), iri(`${NS.x402}scheme`), lit(payment.scheme));
  add(iri(receiptNode), iri(`${NS.x402}network`), lit(payment.network));
  add(iri(receiptNode), iri(`${NS.x402}asset`), lit(payment.asset));
  add(iri(receiptNode), iri(`${NS.x402}payer`), lit(payment.payer));
  add(iri(receiptNode), iri(`${NS.x402}payee`), iri(sellerNode));
  add(iri(receiptNode), iri(`${NS.x402}amountMicroUsdc`), lit(payment.amountMicroUsdc, `${NS.xsd}integer`));
  add(iri(receiptNode), iri(`${NS.x402}nonce`), lit(payment.nonce));
  if (payment.txHash) add(iri(receiptNode), iri(`${NS.x402}settlementTx`), lit(payment.txHash));
  add(iri(receiptNode), iri(`${NS.x402}endpoint`), iri(endpointNode));
  add(iri(receiptNode), iri(`${NS.x402}httpStatus`), lit(String(sla.statusCode), `${NS.xsd}integer`));
  add(iri(receiptNode), iri(`${NS.x402}latencyMs`), lit(String(sla.latencyMs), `${NS.xsd}integer`));
  add(iri(receiptNode), iri(`${NS.x402}slaMet`), lit(String(sla.slaMet), `${NS.xsd}boolean`));
  add(iri(receiptNode), iri(`${NS.x402}requestSha256`), lit(sla.requestSha256));
  add(iri(receiptNode), iri(`${NS.x402}responseSha256`), lit(sla.responseSha256));
  add(iri(receiptNode), iri(`${NS.schema}dateCreated`), lit(timestamp, `${NS.xsd}dateTime`));

  add(iri(sellerNode), iri(`${NS.rdf}type`), iri(`${NS.x402}Seller`));
  add(iri(sellerNode), iri(`${NS.x402}payoutAddress`), lit(payment.payee));

  add(iri(endpointNode), iri(`${NS.rdf}type`), iri(`${NS.x402}PaidEndpoint`));
  add(iri(endpointNode), iri(`${NS.schema}url`), lit(sla.endpointUrl));
  add(iri(endpointNode), iri(`${NS.x402}httpMethod`), lit(sla.method));

  const canonical = [...new Set(quads)].sort();
  const nquads = canonical.join('\n') + '\n';
  const merkleRoot = merkleRootOverLines(canonical);
  const contentHash = sha256Hex(nquads);

  return {
    receiptId,
    graphIri,
    receiptNode,
    sellerNode,
    endpointNode,
    quadCount: canonical.length,
    nquads,
    contentHash,
    merkleRoot,
    jsonld: {
      '@context': { schema: NS.schema, x402: NS.x402, dkg: NS.dkg },
      '@id': receiptNode,
      '@type': 'x402:SettlementReceipt',
      'x402:network': payment.network,
      'x402:payer': payment.payer,
      'x402:payee': payment.payee,
      'x402:amountMicroUsdc': payment.amountMicroUsdc,
      'x402:slaMet': sla.slaMet,
      'x402:latencyMs': sla.latencyMs,
      'dkg:merkleRootSha256': merkleRoot,
      'dkg:contentHashSha256': contentHash,
    },
  };
}

/**
 * Aggregate Paranet seller reputation metrics across verified x402 receipts.
 */
export function aggregateSellerReputation(records) {
  const bySeller = new Map();
  for (const r of records) {
    const key = String(r.payment.payee);
    if (!bySeller.has(key)) {
      bySeller.set(key, { seller: key, totalCalls: 0, slaPasses: 0, totalMicroUsdc: 0n, latencies: [] });
    }
    const s = bySeller.get(key);
    s.totalCalls += 1;
    if (r.sla.slaMet) s.slaPasses += 1;
    s.totalMicroUsdc += BigInt(r.payment.amountMicroUsdc || '0');
    s.latencies.push(r.sla.latencyMs);
  }
  const out = [];
  for (const s of bySeller.values()) {
    const sorted = [...s.latencies].sort((a, b) => a - b);
    const p50 = sorted[Math.floor((sorted.length - 1) * 0.5)] ?? 0;
    const p95 = sorted[Math.floor((sorted.length - 1) * 0.95)] ?? 0;
    out.push({
      seller: s.seller,
      totalCalls: s.totalCalls,
      slaSuccessRate: Number((s.slaPasses / s.totalCalls).toFixed(4)),
      totalSettledMicroUsdc: s.totalMicroUsdc.toString(),
      p50LatencyMs: p50,
      p95LatencyMs: p95,
    });
  }
  return out.sort((a, b) => b.slaSuccessRate - a.slaSuccessRate || b.totalCalls - a.totalCalls);
}

/**
 * OriginTrail DKG v10 HTTP API bridge (WM create/write, SWM promote, SPARQL)
 * plus a zero-dependency in-process mock DKG v10 node for tests & demos.
 */
import http from 'node:http';

export class DkgNodeBridge {
  constructor({ apiUrl = process.env.DKG_API_URL || 'http://127.0.0.1:9200', authToken = process.env.DKG_AUTH_TOKEN || '' } = {}) {
    this.apiUrl = apiUrl.replace(/\/+$/, '');
    this.authToken = authToken;
  }

  async _call(method, path, body = null) {
    const headers = { 'Content-Type': 'application/json' };
    if (this.authToken) headers.Authorization = `Bearer ${this.authToken}`;
    const res = await fetch(`${this.apiUrl}${path}`, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let parsed = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = { raw: text };
    }
    if (!res.ok) throw new Error(`DKG HTTP ${res.status} on ${method} ${path}: ${text.slice(0, 240)}`);
    return parsed;
  }

  createContextGraph(name, description = '') {
    return this._call('POST', '/api/context-graph/create', { name, description });
  }
  createAssertion(name, contextGraph) {
    return this._call('POST', '/api/assertion/create', { name, contextGraph, layer: 'WM' });
  }
  writeAssertion(name, { nquads, jsonld, contentHash, merkleRoot }) {
    return this._call('POST', `/api/assertion/${encodeURIComponent(name)}/write`, {
      nquads,
      jsonld,
      contentHash,
      merkleRoot,
    });
  }
  promoteAssertion(name, { contextGraph, manifest }) {
    return this._call('POST', `/api/assertion/${encodeURIComponent(name)}/promote`, {
      targetLayer: 'SWM',
      contextGraph,
      manifest,
    });
  }
  sparqlQuery(query) {
    return this._call('POST', '/api/sparql/query', { query });
  }
}

export function buildSellerReputationSparql({ sellerAddress = null, graphIri = null } = {}) {
  const filter = sellerAddress
    ? `FILTER(LCASE(?seller) = "${String(sellerAddress).toLowerCase().replace(/"/g, '\\"')}")`
    : '';
  const pattern = `
    ?receipt a <https://x402.org/vocab#SettlementReceipt> .
    ?receipt <https://x402.org/vocab#payee> ?sellerNode .
    ?sellerNode <https://x402.org/vocab#payoutAddress> ?seller .
    ?receipt <https://x402.org/vocab#amountMicroUsdc> ?amount .
    ?receipt <https://x402.org/vocab#latencyMs> ?latency .
    ?receipt <https://x402.org/vocab#slaMet> ?slaMet .
    ${filter}
  `.trim();
  const body = graphIri ? `GRAPH <${graphIri}> {\n    ${pattern}\n  }` : pattern;
  return `SELECT ?seller ?amount ?latency ?slaMet WHERE {\n  ${body}\n}`;
}

export function createInMemoryDkgNode() {
  const store = { graphs: new Map(), assertions: new Map() };
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      const url = new URL(req.url, 'http://127.0.0.1');
      const body = raw ? JSON.parse(raw) : {};
      const send = (status, obj) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(obj));
      };
      if (req.method === 'POST' && url.pathname === '/api/context-graph/create') {
        store.graphs.set(body.name, body);
        return send(201, { ok: true, name: body.name });
      }
      if (req.method === 'POST' && url.pathname === '/api/assertion/create') {
        store.assertions.set(body.name, { ...body, layer: 'WM' });
        return send(201, { ok: true, name: body.name, layer: 'WM' });
      }
      const wm = url.pathname.match(/^\/api\/assertion\/([^/]+)\/write$/);
      if (req.method === 'POST' && wm) {
        const a = store.assertions.get(decodeURIComponent(wm[1]));
        if (!a) return send(404, { error: 'Not found' });
        Object.assign(a, body);
        return send(200, { ok: true, name: a.name, merkleRoot: body.merkleRoot });
      }
      const pm = url.pathname.match(/^\/api\/assertion\/([^/]+)\/promote$/);
      if (req.method === 'POST' && pm) {
        const a = store.assertions.get(decodeURIComponent(pm[1]));
        if (!a) return send(404, { error: 'Not found' });
        a.layer = 'SWM';
        a.manifest = body.manifest;
        return send(200, { ok: true, name: a.name, layer: 'SWM', contextGraph: body.contextGraph });
      }
      if (req.method === 'POST' && url.pathname === '/api/sparql/query') {
        const rows = [];
        for (const [name, a] of store.assertions.entries()) {
          if (a.nquads && a.nquads.includes('SettlementReceipt')) {
            rows.push({
              assertion: name,
              layer: a.layer,
              payee: a.jsonld?.['x402:payee'],
              amountMicroUsdc: a.jsonld?.['x402:amountMicroUsdc'],
              slaMet: a.jsonld?.['x402:slaMet'],
            });
          }
        }
        return send(200, { ok: true, results: rows });
      }
      return send(404, { error: 'Route not found' });
    });
  });
  return { server, store };
}

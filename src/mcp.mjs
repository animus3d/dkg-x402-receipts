/**
 * Zero-dependency JSON-RPC 2.0 MCP (Model Context Protocol) stdio server
 * exposing DKG v10 x402 Settlement & SLA Receipt tools to AI agents.
 */
import readline from 'node:readline';
import {
  verifyEvmX402Payment,
  verifySolanaX402Receipt,
  evaluateEndpointSla,
  NonceRegistry,
  buildX402ReceiptAsset,
  aggregateSellerReputation,
  evaluateReceiptCuratorGate,
  buildX402VerifiableMemoryManifest,
  buildSellerReputationSparql,
} from './index.mjs';

export const MCP_TOOLS = [
  {
    name: 'x402_verify_receipt',
    description:
      'Cryptographically verify an HTTP x402 payment (EVM EIP-3009 Base USDC or Solana SPL facilitator Ed25519), check endpoint SLA & replay nonce, run the fail-closed DKG Curator Gate, and emit canonical N-Quads + Round-2 VerifiableMemoryPromotionManifest.',
    inputSchema: {
      type: 'object',
      required: ['scheme', 'paymentRequired', 'slaInput'],
      properties: {
        scheme: { type: 'string', enum: ['evm-eip3009', 'solana-spl'] },
        paymentRequired: { type: ['object', 'string'] },
        paymentSignature: { type: ['object', 'string'] },
        paymentResponse: { type: ['object', 'string'] },
        solanaReceipt: { type: 'object' },
        facilitatorPublicKeyPem: { type: 'string' },
        slaInput: { type: 'object' },
        contextGraph: { type: 'string' },
        nowSec: { type: 'number' },
      },
    },
  },
  {
    name: 'x402_seller_reputation',
    description:
      'Aggregate Paranet seller SLA success rate, p50/p95 latency, and settled micro-USDC across verified x402 receipts and generate a DKG v10 SPARQL query.',
    inputSchema: {
      type: 'object',
      required: ['records'],
      properties: {
        records: { type: 'array' },
        sellerAddress: { type: 'string' },
        graphIri: { type: 'string' },
      },
    },
  },
];

export function createMcpHandler(nonceRegistry = new NonceRegistry()) {
  return function handleMcpRequest(req) {
    const { id = null, method, params = {} } = req || {};
    if (method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2025-03-26',
          serverInfo: { name: 'dkg-x402-receipts', version: '0.1.0' },
          capabilities: { tools: {} },
        },
      };
    }
    if (method === 'tools/list') {
      return { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } };
    }
    if (method === 'tools/call') {
      const name = params.name;
      const args = params.arguments || {};
      try {
        if (name === 'x402_verify_receipt') {
          const payment =
            args.scheme === 'solana-spl'
              ? verifySolanaX402Receipt({
                  paymentRequired: args.paymentRequired,
                  receipt: args.solanaReceipt,
                  facilitatorPublicKeyPem: args.facilitatorPublicKeyPem,
                })
              : verifyEvmX402Payment({
                  paymentRequired: args.paymentRequired,
                  paymentSignature: args.paymentSignature,
                  paymentResponse: args.paymentResponse,
                  nowSec: args.nowSec,
                });
          const sla = evaluateEndpointSla(args.slaInput);
          const contextGraph = args.contextGraph || 'swm:x402-receipts:default';
          const asset = buildX402ReceiptAsset({ contextGraph, payment, sla });
          const nonceClaim = payment.nonce
            ? nonceRegistry.claim(payment.network, payment.nonce, asset.receiptId)
            : { fresh: false, existingReceiptId: null };
          const curator = evaluateReceiptCuratorGate({
            contextGraph,
            payment,
            sla,
            nonceClaim,
            asset,
          });
          const manifest = curator.approved
            ? buildX402VerifiableMemoryManifest({
                assertionName: `x402-${asset.receiptId.slice(0, 16)}`,
                contextGraph,
                payment,
                sla,
                asset,
                curatorDecision: curator,
              })
            : null;
          return {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: JSON.stringify({ payment, sla, curator, asset, manifest }, null, 2) }],
            },
          };
        }
        if (name === 'x402_seller_reputation') {
          const reputation = aggregateSellerReputation(args.records || []);
          const sparql = buildSellerReputationSparql({
            sellerAddress: args.sellerAddress || null,
            graphIri: args.graphIri || null,
          });
          return {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: JSON.stringify({ reputation, sparql }, null, 2) }],
            },
          };
        }
        return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${name}` } };
      } catch (err) {
        return { jsonrpc: '2.0', id, error: { code: -32000, message: err.message } };
      }
    }
    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
  };
}

export function startMcpStdioServer() {
  const handle = createMcpHandler();
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      const res = handle(req);
      if (req.id !== undefined) process.stdout.write(`${JSON.stringify(res)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } })}\n`,
      );
    }
  });
}

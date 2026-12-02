# DKG x402 Receipts (`dkg-x402-receipts`)

**HTTP `x402` Agentic Micropayment Settlement & Deterministic Endpoint SLA Receipt ContextGraph Integration for OriginTrail DKG v10.**

Zero-dependency Node.js/ESM library, CLI, and JSON-RPC 2.0 MCP server that cryptographically verifies HTTP `x402` v1/v2 micropayment flows — both **Base USDC EIP-3009 (`TransferWithAuthorization`)** via pure-JS Keccak-256 + EIP-712 + secp256k1 `ecrecover` and **Solana SPL facilitator Ed25519 receipts** — pairs them with deterministic HTTP request/response SHA-256 & SLA latency commitments, enforces a fail-closed 6-invariant **DKG v10 Curator Gate (`WM → SWM`)**, and publishes queryable Paranet Seller Reputation ContextGraphs + Round-2 `VerifiableMemoryPromotionManifest` outputs.

## Why This Matters for Agentic Commerce on DKG v10

Autonomous agents paying per-request over HTTP `402` currently have no shared, verifiable memory of *which paid endpoints honor their SLA, return valid payloads, and settle honestly*. `dkg-x402-receipts` gives any DKG v10 node or MCP-connected agent:

1. **Zero-Dependency Cryptographic Payment Verification**:
   - **EVM (`eip155:8453` Base USDC)**: Pure-JS Keccak-256, EIP-712 typed-data hashing, and secp256k1 `ecrecover` verify `TransferWithAuthorization` (`EIP-3009`) signatures, `payTo` address, amount, and `validAfter`/`validBefore` bounds.
   - **Solana (`solana:mainnet`)**: Native `node:crypto` Ed25519 verification over canonical facilitator settlement tuples + base58 validation.
2. **Deterministic SLA & Payload Commitments**: Computes SHA-256 digests of HTTP request/response bodies and enforces status-code, content-type, and latency SLA thresholds.
3. **Fail-Closed 6-Invariant Curator Gate (`WM → SWM`)**: Blocks Shared Working Memory promotion on invalid cryptographic signatures, zero/under-payment, replayed nonces (double-spend protection), missing payload commitments, policy violations, or leaked secrets/local paths in canonical N-Quads.
4. **Paranet Seller Reputation & SPARQL Queries**: Aggregates per-seller SLA success rate, settled micro-USDC volume, and p50/p95 latency across a shared DKG v10 ContextGraph.
5. **Round-2 Verifiable Memory Readiness**: Emits a `VerifiableMemoryPromotionManifest` with the binary SHA-256 Merkle root over sorted canonical N-Quads and Paranet Oracle SPARQL query hooks (never performs silent on-chain writes).

## Quick Start

```bash
git clone https://github.com/animus3d/dkg-x402-receipts.git
cd dkg-x402-receipts
npm test          # 26/26 cryptographic, replay, SLA, HTTP lifecycle & MCP tests
npm run demo      # Full offline EIP-3009 -> Curator Gate -> SWM -> SPARQL demo
node src/cli.mjs mcp  # Start JSON-RPC 2.0 MCP stdio server
```

## Architecture & Demo

- Architecture Brief: [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md)
- Walkthrough Video: [`demo/walkthrough.mp4`](./demo/walkthrough.mp4)

## License

MIT

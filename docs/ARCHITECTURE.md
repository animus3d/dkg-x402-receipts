# Architecture Brief — `dkg-x402-receipts`

## 1. DKG v10 Memory Layer Mapping

| Layer | Role in `dkg-x402-receipts` | Write Authority |
|---|---|---|
| **Working Memory (`WM`)** | Ephemeral per-call ingestion of HTTP `x402` headers (`PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`) and HTTP SLA measurements via `POST /api/assertion/create` and `POST /api/assertion/:name/write`. | Local Agent (`WM`) |
| **Curator Gate (`WM → SWM`)** | Fail-closed 6-invariant verifier (`evaluateReceiptCuratorGate`): cryptographic EIP-3009 / Solana Ed25519 validity, positive amount, fresh nonce (anti-replay), request/response SHA-256 commitments, SLA policy, and zero secret/path leaks in N-Quads. | Curator Policy |
| **Shared Working Memory (`SWM`)** | Shared Paranet Seller Reputation ContextGraph (`urn:dkg:context-graph:<slug>`) promoted via `POST /api/assertion/:name/promote` and queried via `POST /api/sparql/query`. | Curator-Approved (`SWM`) |
| **Verifiable Memory (`VM`, Round 2)** | `VerifiableMemoryPromotionManifest` commits the binary SHA-256 Merkle root of sorted canonical N-Quads, settlement tuple, and Paranet Oracle SPARQL query hooks for future on-chain conviction publishing (requires explicit operator approval). | Manifest Only in R1 |

## 2. Verification & Reputation Pipeline

```text
x402 PAYMENT-REQUIRED / SIGNATURE / RESPONSE ─┐
  • EVM Base USDC EIP-3009 (Keccak-256 + ecrecover)
  • Solana SPL Facilitator Ed25519 Receipt     ├─► Canonical RDF N-Quads + SHA-256 Merkle Root
HTTP Request/Response SHA-256 + SLA Latency   ┘         │
                                                        ├─► NonceRegistry (Replay Protection)
                                                        ├─► 6-Check Fail-Closed Curator Gate
                                                        ├─► DKG v10 HTTP API (WM -> SWM -> SPARQL)
                                                        └─► Round-2 VerifiableMemoryPromotionManifest
```

## 3. Security & Non-Custodial Posture

- **Zero external runtime dependencies**: Pure Node.js standard library (`node:crypto`, `node:http`, `node:readline`, `node:fs`) + audited pure-JS Keccak-256 & secp256k1 arithmetic.
- **Zero third-party network egress by default**: Communicates exclusively with the operator's local `DKG_API_URL`.
- **No private key custody**: Verifier/MCP server only verifies signatures and never requests or stores buyer spending keys.

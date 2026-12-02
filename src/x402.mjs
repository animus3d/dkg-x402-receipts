/**
 * HTTP x402 v1/v2 wire header parser, EIP-3009 (Base USDC) cryptographic
 * verifier, Solana SPL facilitator Ed25519 receipt verifier, and deterministic
 * HTTP SLA & payload-commitment verifier.
 */
import crypto from 'node:crypto';
import { hashEip3009TypedData, ecRecover, toChecksumAddress } from './eip712.mjs';

export const BASE_USDC_DOMAIN = {
  name: 'USD Coin',
  version: '2',
  chainId: 8453,
  verifyingContract: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
};

const BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]{32,88}$/;

export function sha256Hex(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data ?? ''), 'utf8');
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function decodeX402Header(headerValue) {
  if (!headerValue) return null;
  if (typeof headerValue === 'object') return headerValue;
  const raw = String(headerValue).trim();
  if (raw.startsWith('{')) return JSON.parse(raw);
  return JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
}

export function encodeX402Header(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

/**
 * Verify an EVM EIP-3009 TransferWithAuthorization x402 payment payload against
 * the seller's PAYMENT-REQUIRED terms and current timestamp.
 */
export function verifyEvmX402Payment({
  paymentRequired,
  paymentSignature,
  paymentResponse = null,
  domain = BASE_USDC_DOMAIN,
  nowSec = Math.floor(Date.now() / 1000),
}) {
  const errors = [];
  const req = decodeX402Header(paymentRequired);
  const sig = decodeX402Header(paymentSignature);
  const res = paymentResponse ? decodeX402Header(paymentResponse) : null;

  if (!req || !sig) {
    return { valid: false, network: 'eip155:8453', errors: ['Missing paymentRequired or paymentSignature'] };
  }

  const auth = sig.payload?.authorization;
  const rawSig = sig.payload?.signature;
  if (!auth || !rawSig) {
    return { valid: false, network: req.network || 'eip155:8453', errors: ['Missing EIP-3009 authorization or signature'] };
  }

  const requiredAmount = BigInt(req.maxAmountRequired ?? req.amount ?? '0');
  const paidAmount = BigInt(auth.value ?? '0');
  if (paidAmount < requiredAmount) {
    errors.push(`Underpayment: paid ${paidAmount} < required ${requiredAmount}`);
  }

  let expectedPayTo;
  let actualTo;
  let declaredFrom;
  try {
    expectedPayTo = toChecksumAddress(req.payTo);
    actualTo = toChecksumAddress(auth.to);
    declaredFrom = toChecksumAddress(auth.from);
    if (actualTo !== expectedPayTo) {
      errors.push(`payTo mismatch: signed for ${actualTo}, expected ${expectedPayTo}`);
    }
  } catch (err) {
    errors.push(`Address error: ${err.message}`);
  }

  const validAfter = Number(auth.validAfter ?? 0);
  const validBefore = Number(auth.validBefore ?? 0);
  if (nowSec < validAfter) errors.push(`Authorization not yet valid (now=${nowSec} < validAfter=${validAfter})`);
  if (nowSec > validBefore) errors.push(`Authorization expired (now=${nowSec} > validBefore=${validBefore})`);

  let recoveredSigner = null;
  try {
    const digest = hashEip3009TypedData(domain, auth);
    recoveredSigner = ecRecover(digest, rawSig);
    if (declaredFrom && recoveredSigner !== declaredFrom) {
      errors.push(`EIP-712 signer mismatch: recovered ${recoveredSigner} != declared ${declaredFrom}`);
    }
  } catch (err) {
    errors.push(`EIP-712 ecrecover failed: ${err.message}`);
  }

  const txHash = res?.transaction || res?.txHash || null;
  if (txHash && !/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
    errors.push(`Invalid EVM settlement txHash: ${txHash}`);
  }

  return {
    valid: errors.length === 0,
    scheme: 'exact-eip3009',
    network: req.network || `eip155:${domain.chainId}`,
    asset: req.asset || domain.verifyingContract,
    payer: recoveredSigner || declaredFrom || null,
    payee: expectedPayTo || req.payTo,
    amountMicroUsdc: paidAmount.toString(),
    nonce: auth.nonce,
    txHash,
    errors,
  };
}

/**
 * Canonical message signed by a Solana x402 facilitator over settlement receipt fields.
 */
export function solanaFacilitatorMessage(receipt) {
  return Buffer.from(
    [
      'x402-solana-receipt-v1',
      receipt.network,
      receipt.asset,
      receipt.payer,
      receipt.payee,
      String(receipt.amountMicroUsdc),
      receipt.txSignature,
      receipt.nonce,
    ].join('|'),
    'utf8',
  );
}

export function signSolanaFacilitatorReceipt(receipt, ed25519PrivateKeyPem) {
  const msg = solanaFacilitatorMessage(receipt);
  return crypto.sign(null, msg, ed25519PrivateKeyPem).toString('base64');
}

/**
 * Verify a Solana SPL x402 settlement receipt & Ed25519 facilitator attestation.
 */
export function verifySolanaX402Receipt({ paymentRequired, receipt, facilitatorPublicKeyPem }) {
  const errors = [];
  const req = decodeX402Header(paymentRequired);
  if (!req || !receipt) {
    return { valid: false, network: 'solana:mainnet', errors: ['Missing paymentRequired or receipt'] };
  }
  if (!BASE58_RE.test(String(receipt.payer || ''))) errors.push('Invalid Solana payer base58 address');
  if (!BASE58_RE.test(String(receipt.payee || ''))) errors.push('Invalid Solana payee base58 address');
  if (!BASE58_RE.test(String(receipt.txSignature || ''))) errors.push('Invalid Solana txSignature base58');
  if (req.payTo && receipt.payee !== req.payTo) {
    errors.push(`Solana payee mismatch: ${receipt.payee} != ${req.payTo}`);
  }
  if (BigInt(receipt.amountMicroUsdc ?? '0') < BigInt(req.maxAmountRequired ?? req.amount ?? '0')) {
    errors.push('Solana payment below required amount');
  }
  if (!facilitatorPublicKeyPem || !receipt.facilitatorSig) {
    errors.push('Missing facilitator public key or Ed25519 signature');
  } else {
    try {
      const ok = crypto.verify(
        null,
        solanaFacilitatorMessage(receipt),
        facilitatorPublicKeyPem,
        Buffer.from(receipt.facilitatorSig, 'base64'),
      );
      if (!ok) errors.push('Solana facilitator Ed25519 signature invalid');
    } catch (err) {
      errors.push(`Solana signature verify error: ${err.message}`);
    }
  }

  return {
    valid: errors.length === 0,
    scheme: 'exact-solana-spl',
    network: receipt.network || req.network || 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    asset: receipt.asset || req.asset,
    payer: receipt.payer,
    payee: receipt.payee,
    amountMicroUsdc: String(receipt.amountMicroUsdc ?? '0'),
    nonce: receipt.nonce,
    txHash: receipt.txSignature,
    errors,
  };
}

/**
 * Evaluate HTTP endpoint SLA invariants and compute deterministic SHA-256
 * request/response commitments.
 */
export function evaluateEndpointSla({
  endpointUrl,
  method = 'POST',
  requestBody = '',
  statusCode,
  responseBody = '',
  latencyMs,
  maxLatencyMs = 5000,
  expectedContentType = 'application/json',
  actualContentType = 'application/json',
}) {
  const violations = [];
  if (typeof statusCode !== 'number' || statusCode < 200 || statusCode >= 300) {
    violations.push(`Non-2xx HTTP status: ${statusCode}`);
  }
  if (typeof latencyMs !== 'number' || latencyMs < 0 || latencyMs > maxLatencyMs) {
    violations.push(`SLA latency breach: ${latencyMs}ms > ${maxLatencyMs}ms`);
  }
  if (expectedContentType && !String(actualContentType || '').toLowerCase().includes(expectedContentType.toLowerCase())) {
    violations.push(`Content-Type mismatch: got "${actualContentType}", expected "${expectedContentType}"`);
  }
  return {
    slaMet: violations.length === 0,
    endpointUrl,
    method: String(method).toUpperCase(),
    statusCode,
    latencyMs,
    maxLatencyMs,
    requestSha256: sha256Hex(typeof requestBody === 'string' ? requestBody : JSON.stringify(requestBody)),
    responseSha256: sha256Hex(typeof responseBody === 'string' ? responseBody : JSON.stringify(responseBody)),
    violations,
  };
}

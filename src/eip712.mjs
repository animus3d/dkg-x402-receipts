/**
 * Pure zero-dependency Ethereum Keccak-256, EIP-712 Typed Data hashing,
 * and secp256k1 ECDSA signing / ecrecover for EIP-3009 TransferWithAuthorization.
 */
import crypto from 'node:crypto';

// --- Keccak-256 (Ethereum / FIPS-202 pre-padding 0x01) ---
const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const RHO = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14],
];
const MASK64 = (1n << 64n) - 1n;

function rotl64(x, n) {
  if (n === 0) return x;
  return ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64;
}

function keccakF1600(state) {
  for (let round = 0; round < 24; round++) {
    const C = new Array(5);
    for (let x = 0; x < 5; x++) {
      C[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    const D = new Array(5);
    for (let x = 0; x < 5; x++) {
      D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        state[x + 5 * y] ^= D[x];
      }
    }
    const B = new Array(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(state[x + 5 * y], RHO[x][y]);
      }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        state[x + 5 * y] = B[x + 5 * y] ^ ((~B[((x + 1) % 5) + 5 * y] & MASK64) & B[((x + 2) % 5) + 5 * y]);
      }
    }
    state[0] ^= RC[round];
  }
}

export function keccak256(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
  const rate = 136; // 1088 bits
  const state = new Array(25).fill(0n);

  const paddedLen = Math.ceil((buf.length + 1) / rate) * rate;
  const padded = Buffer.alloc(paddedLen);
  buf.copy(padded);
  padded[buf.length] ^= 0x01;
  padded[paddedLen - 1] ^= 0x80;

  for (let off = 0; off < paddedLen; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      state[i] ^= padded.readBigUInt64LE(off + i * 8);
    }
    keccakF1600(state);
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) {
    out.writeBigUInt64LE(state[i], i * 8);
  }
  return out;
}

export function keccak256Hex(input) {
  return '0x' + keccak256(input).toString('hex');
}

// --- secp256k1 elliptic curve arithmetic ---
const P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;
const G = { x: GX, y: GY };

function mod(a, m = P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, m) {
  let res = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return res;
}

function modInv(a, m = P) {
  return modPow(mod(a, m), m - 2n, m);
}

function pointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  if (p1.x === p2.x) {
    if (mod(p1.y + p2.y) === 0n) return null;
    const lam = mod(3n * p1.x * p1.x * modInv(2n * p1.y));
    const x3 = mod(lam * lam - 2n * p1.x);
    const y3 = mod(lam * (p1.x - x3) - p1.y);
    return { x: x3, y: y3 };
  }
  const lam = mod((p2.y - p1.y) * modInv(p2.x - p1.x));
  const x3 = mod(lam * lam - p1.x - p2.x);
  const y3 = mod(lam * (p1.x - x3) - p1.y);
  return { x: x3, y: y3 };
}

function pointMul(k, pt = G) {
  let acc = null;
  let addend = pt;
  let n = mod(k, N);
  while (n > 0n) {
    if (n & 1n) acc = pointAdd(acc, addend);
    addend = pointAdd(addend, addend);
    n >>= 1n;
  }
  return acc;
}

function toBytes32(n) {
  return Buffer.from(n.toString(16).padStart(64, '0'), 'hex');
}

function bytesToBigInt(buf) {
  return BigInt('0x' + buf.toString('hex'));
}

export function publicKeyToAddress(pt) {
  const uncompressed = Buffer.concat([toBytes32(pt.x), toBytes32(pt.y)]);
  const hash = keccak256(uncompressed).subarray(12).toString('hex');
  return toChecksumAddress('0x' + hash);
}

export function toChecksumAddress(addr) {
  const clean = String(addr || '').toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{40}$/.test(clean)) throw new Error(`Invalid Ethereum address: ${addr}`);
  const hash = keccak256(Buffer.from(clean, 'ascii')).toString('hex');
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    out += parseInt(hash[i], 16) >= 8 ? clean[i].toUpperCase() : clean[i];
  }
  return out;
}

export function privateKeyToAddress(privKeyHex) {
  const d = BigInt('0x' + String(privKeyHex).replace(/^0x/, ''));
  if (d <= 0n || d >= N) throw new Error('Invalid secp256k1 private key');
  return publicKeyToAddress(pointMul(d, G));
}

/**
 * Deterministic RFC-6979-like (HMAC-SHA256) secp256k1 signing returning 65-byte r||s||v hex.
 */
export function signDigestSecp256k1(digest32, privKeyHex) {
  const z = bytesToBigInt(digest32);
  const d = BigInt('0x' + String(privKeyHex).replace(/^0x/, ''));
  if (d <= 0n || d >= N) throw new Error('Invalid secp256k1 private key');

  // Deterministic nonce k derived via HMAC-SHA256(privKey, digest)
  let k = 0n;
  let counter = 0;
  while (k <= 0n || k >= N) {
    const h = crypto
      .createHmac('sha256', toBytes32(d))
      .update(digest32)
      .update(Buffer.from([counter++]))
      .digest();
    k = bytesToBigInt(h) % N;
  }

  const R = pointMul(k, G);
  const r = mod(R.x, N);
  let s = mod(modInv(k, N) * (z + r * d), N);
  let recId = Number(R.y & 1n);
  // Enforce low-s (EIP-2)
  if (s > N >> 1n) {
    s = N - s;
    recId ^= 1;
  }
  const v = 27 + recId;
  return '0x' + toBytes32(r).toString('hex') + toBytes32(s).toString('hex') + v.toString(16).padStart(2, '0');
}

/**
 * Recover checksummed Ethereum address from 32-byte digest and 65-byte hex signature (r||s||v).
 */
export function ecRecover(digest32, sigHex) {
  const clean = String(sigHex || '').replace(/^0x/, '');
  if (!/^[0-9a-fA-F]{130}$/.test(clean)) {
    throw new Error('Signature must be 65 bytes (130 hex chars)');
  }
  const r = BigInt('0x' + clean.slice(0, 64));
  const s = BigInt('0x' + clean.slice(64, 128));
  let v = parseInt(clean.slice(128, 130), 16);
  if (v === 27 || v === 28) v -= 27;
  if (v !== 0 && v !== 1) throw new Error(`Invalid recovery id v=${v}`);
  if (r <= 0n || r >= N || s <= 0n || s >= N) throw new Error('Signature scalar out of range');

  // Recover point R with x = r
  const ySq = mod(modPow(r, 3n, P) + 7n, P);
  let y = modPow(ySq, (P + 1n) / 4n, P);
  if (mod(y * y, P) !== ySq) throw new Error('Invalid curve point R');
  if (Number(y & 1n) !== v) y = P - y;
  const R = { x: r, y };

  const z = bytesToBigInt(digest32);
  const rInv = modInv(r, N);
  const u1 = mod(N - mod(z * rInv, N), N);
  const u2 = mod(s * rInv, N);
  const Q = pointAdd(pointMul(u1, G), pointMul(u2, R));
  if (!Q) throw new Error('Point at infinity during ecrecover');
  return publicKeyToAddress(Q);
}

// --- EIP-712 for EIP-3009 TransferWithAuthorization ---
const EIP712_DOMAIN_TYPEHASH = keccak256(
  'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)',
);
const TRANSFER_WITH_AUTH_TYPEHASH = keccak256(
  'TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)',
);

function padAddress(addr) {
  const clean = String(addr).toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{40}$/.test(clean)) throw new Error(`Invalid address: ${addr}`);
  return Buffer.from(clean.padStart(64, '0'), 'hex');
}

function padUint256(val) {
  const n = BigInt(val);
  if (n < 0n) throw new Error('uint256 cannot be negative');
  return toBytes32(n);
}

function padBytes32(hexStr) {
  const clean = String(hexStr).replace(/^0x/, '');
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) throw new Error(`Invalid bytes32: ${hexStr}`);
  return Buffer.from(clean, 'hex');
}

export function hashEip712Domain({ name, version, chainId, verifyingContract }) {
  return keccak256(
    Buffer.concat([
      EIP712_DOMAIN_TYPEHASH,
      keccak256(String(name)),
      keccak256(String(version)),
      padUint256(chainId),
      padAddress(verifyingContract),
    ]),
  );
}

export function hashTransferWithAuthorization({ from, to, value, validAfter, validBefore, nonce }) {
  return keccak256(
    Buffer.concat([
      TRANSFER_WITH_AUTH_TYPEHASH,
      padAddress(from),
      padAddress(to),
      padUint256(value),
      padUint256(validAfter),
      padUint256(validBefore),
      padBytes32(nonce),
    ]),
  );
}

export function hashEip3009TypedData(domain, message) {
  return keccak256(
    Buffer.concat([
      Buffer.from([0x19, 0x01]),
      hashEip712Domain(domain),
      hashTransferWithAuthorization(message),
    ]),
  );
}

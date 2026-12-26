// secp256k1 ECDSA with RFC 6979 deterministic k, low-s, and public-key recovery.
// Pure BigInt math, zero deps. This is the signer side of the EIP-712 varsig codec:
// a wallet (MetaMask/passkey-wrapped EOA) produces exactly this signature shape.
import { createHmac } from 'node:crypto';
import { keccak256 } from './keccak.js';

export const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = {
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
};
const mod = (a, m = P) => ((a % m) + m) % m;
function modInv(a, m) {
  let [oldR, r] = [mod(a, m), m], [oldS, s] = [1n, 0n];
  while (r) { const q = oldR / r; [oldR, r] = [r, oldR - q*r]; [oldS, s] = [s, oldS - q*s]; }
  return mod(oldS, m);
}
const add = (p, q) => {
  if (!p) return q; if (!q) return p;
  if (p.x === q.x && mod(p.y + q.y) === 0n) return null;
  const l = p.x === q.x && p.y === q.y
    ? mod(3n*p.x*p.x * modInv(2n*p.y, P))
    : mod((q.y - p.y) * modInv(q.x - p.x, P));
  const x = mod(l*l - p.x - q.x);
  return { x, y: mod(l*(p.x - x) - p.y) };
};
function mul(k, point = G) {
  let r = null, a = point;
  k = mod(k, N);
  while (k) { if (k & 1n) r = add(r, a); a = add(a, a); k >>= 1n; }
  return r;
}
export const privToPub = (priv) => mul(BigInt(priv));
export function pubToAddress(pub) {
  const raw = Buffer.concat([
    Buffer.from(pub.x.toString(16).padStart(64, '0'), 'hex'),
    Buffer.from(pub.y.toString(16).padStart(64, '0'), 'hex'),
  ]);
  return '0x' + keccak256(raw).subarray(12).toString('hex');
}
export const privToAddress = (priv) => pubToAddress(privToPub(priv));

function rfc6979(priv, digest) {
  const bx = Buffer.concat([
    Buffer.from(BigInt(priv).toString(16).padStart(64, '0'), 'hex'),
    Buffer.from(mod(BigInt('0x' + digest.toString('hex')), N).toString(16).padStart(64, '0'), 'hex'),
  ]);
  let v = Buffer.alloc(32, 1), k = Buffer.alloc(32, 0);
  const hmac = (key, data) => createHmac('sha256', key).update(data).digest();
  k = hmac(k, Buffer.concat([v, Buffer.from([0]), bx])); v = hmac(k, v);
  k = hmac(k, Buffer.concat([v, Buffer.from([1]), bx])); v = hmac(k, v);
  for (;;) {
    v = hmac(k, v);
    const cand = BigInt('0x' + v.toString('hex'));
    if (cand >= 1n && cand < N) return cand;
    k = hmac(k, Buffer.concat([v, Buffer.from([0])])); v = hmac(k, v);
  }
}

/** Sign a 32-byte digest. Returns {r, s, v} with v in {27,28}, s low. */
export function signDigest(priv, digest) {
  const d = BigInt(priv), z = BigInt('0x' + digest.toString('hex'));
  const k = rfc6979(d, digest);
  const R = mul(k);
  const r = mod(R.x, N);
  let s = mod(modInv(k, N) * (z + r * d), N);
  let v = 27 + Number(R.y & 1n);
  if (s > N / 2n) { s = N - s; v = v === 27 ? 28 : 27; }
  return { r, s, v };
}
export const sigToHex = ({ r, s, v }) =>
  '0x' + r.toString(16).padStart(64, '0') + s.toString(16).padStart(64, '0') + v.toString(16).padStart(2, '0');
export function sigFromHex(hex) {
  const b = Buffer.from(hex.replace(/^0x/, ''), 'hex');
  if (b.length !== 65) throw new Error('signature must be 65 bytes');
  return { r: BigInt('0x' + b.subarray(0, 32).toString('hex')),
           s: BigInt('0x' + b.subarray(32, 64).toString('hex')), v: b[64] };
}

/** Recover signer address from digest + signature (ecrecover semantics). */
export function recoverAddress(digest, sig) {
  const { r, s, v } = typeof sig === 'string' ? sigFromHex(sig) : sig;
  if (r < 1n || r >= N || s < 1n || s >= N) throw new Error('signature scalars out of range');
  const recId = v - 27;
  if (recId < 0 || recId > 1) throw new Error('v must be 27 or 28');
  const x = r; // recId < 2 => x = r (overflow case x = r + N is negligible and rejected by wallets too)
  const alpha = mod(x*x*x + 7n);
  let y = 1n, base = alpha, exp = (P + 1n) / 4n; // p % 4 == 3
  while (exp) { if (exp & 1n) y = mod(y * base); base = mod(base * base); exp >>= 1n; }
  if (mod(y*y) !== alpha) throw new Error('no curve point for r');
  if (Number(y & 1n) !== recId) y = P - y;
  const R = { x, y };
  const z = mod(BigInt('0x' + digest.toString('hex')), N);
  const rInv = modInv(r, N);
  const pub = add(mul(mod(s * rInv, N), R), mul(mod(-z * rInv, N)));
  if (!pub) throw new Error('recovery produced point at infinity');
  return pubToAddress(pub);
}

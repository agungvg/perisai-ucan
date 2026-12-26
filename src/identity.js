// Identities: Ed25519 did:key (UCAN-native) + secp256k1 EVM address (wallet-native).
// Ed25519 via node:crypto; signatures are RFC 8032 deterministic, so test vectors reproduce.
import { createPrivateKey, createPublicKey, sign, verify, randomBytes } from 'node:crypto';
import { privToAddress } from './secp256k1.js';

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function base58btcEncode(buf) {
  let n = BigInt('0x' + (buf.toString('hex') || '0'));
  let out = '';
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  for (const b of buf) { if (b === 0) out = '1' + out; else break; }
  return out || '1';
}
export function base58btcDecode(str) {
  let n = 0n;
  for (const ch of str) {
    const i = B58.indexOf(ch);
    if (i < 0) throw new Error('invalid base58 character');
    n = n * 58n + BigInt(i);
  }
  let hex = n === 0n ? '' : n.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  let lead = 0; while (str[lead] === '1') lead++;
  return Buffer.concat([Buffer.alloc(lead), Buffer.from(hex, 'hex')]);
}

const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function ed25519FromSeed(seedHex) {
  const seed = Buffer.from(seedHex, 'hex');
  if (seed.length !== 32) throw new Error('Ed25519 seed must be 32 bytes');
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed]), format: 'der', type: 'pkcs8' });
  const spki = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  const publicKeyRaw = spki.subarray(spki.length - 32);
  return { kind: 'ed25519', privateKey, publicKeyRaw, did: didKeyFromPublic(publicKeyRaw) };
}
export const ed25519Generate = () => ed25519FromSeed(randomBytes(32).toString('hex'));

/** did:key for Ed25519: multicodec varint 0xed 0x01 + raw public key, base58btc, 'z' prefix. */
export function didKeyFromPublic(pubRaw) {
  return 'did:key:z' + base58btcEncode(Buffer.concat([Buffer.from([0xed, 0x01]), pubRaw]));
}
export function publicFromDidKey(did) {
  if (!did.startsWith('did:key:z')) throw new Error('not a did:key');
  const decoded = base58btcDecode(did.slice('did:key:z'.length));
  if (decoded[0] !== 0xed || decoded[1] !== 0x01 || decoded.length !== 34)
    throw new Error('did:key is not Ed25519');
  return decoded.subarray(2);
}
export function edSign(identity, message) {
  return sign(null, Buffer.from(message), identity.privateKey).toString('hex');
}
export function edVerify(did, message, sigHex) {
  try {
    const pub = createPublicKey({
      key: Buffer.concat([SPKI_PREFIX, publicFromDidKey(did)]), format: 'der', type: 'spki',
    });
    return verify(null, Buffer.from(message), pub, Buffer.from(sigHex, 'hex'));
  } catch { return false; }
}

/** EVM identity: issuer string is the checksummed-less lowercase address; wallet signs EIP-712. */
export function evmFromPrivate(privHex) {
  const priv = BigInt(privHex.startsWith('0x') ? privHex : '0x' + privHex);
  return { kind: 'evm', privateKey: priv, address: privToAddress(priv) };
}
export const isEvmAddress = (s) => /^0x[0-9a-fA-F]{40}$/.test(s ?? '');

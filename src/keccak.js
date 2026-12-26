// Keccak-256 (original Keccak padding 0x01, NOT NIST SHA3-256), pure JS, zero deps.
// Needed for EIP-712 hashing in environments without a keccak binding.
const RC = [
  0x0000000000000001n,0x0000000000008082n,0x800000000000808an,0x8000000080008000n,
  0x000000000000808bn,0x0000000080000001n,0x8000000080008081n,0x8000000000008009n,
  0x000000000000008an,0x0000000000000088n,0x0000000080008009n,0x000000008000000an,
  0x000000008000808bn,0x800000000000008bn,0x8000000000008089n,0x8000000000008003n,
  0x8000000000008002n,0x8000000000000080n,0x000000000000800an,0x800000008000000an,
  0x8000000080008081n,0x8000000000008080n,0x0000000080000001n,0x8000000080008008n];
const RHO = [0,1,62,28,27, 36,44,6,55,20, 3,10,43,25,39, 41,45,15,21,8, 18,2,61,56,14];
const PI = [0,10,20,5,15, 16,1,11,21,6, 7,17,2,12,22, 23,8,18,3,13, 14,24,9,19,4];
const MASK = (1n << 64n) - 1n;
const rotl = (x, n) => n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK;

function keccakF(state) {
  for (let round = 0; round < 24; round++) {
    const C = [], D = [];
    for (let x = 0; x < 5; x++) C[x] = state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20];
    for (let x = 0; x < 5; x++) D[x] = C[(x+4)%5] ^ rotl(C[(x+1)%5], 1);
    for (let i = 0; i < 25; i++) state[i] ^= D[i % 5];
    const B = new Array(25);
    for (let i = 0; i < 25; i++) B[PI[i]] = rotl(state[i], RHO[i]);
    for (let y = 0; y < 5; y++) for (let x = 0; x < 5; x++) {
      const i = x + 5*y;
      state[i] = B[i] ^ ((~B[((x+1)%5) + 5*y] & MASK) & B[((x+2)%5) + 5*y]);
    }
    state[0] ^= RC[round];
  }
}

export function keccak256(data) {
  const bytes = typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data);
  const rate = 136; // 1088-bit rate for 256-bit output
  const state = new Array(25).fill(0n);
  const padded = Buffer.alloc(Math.ceil((bytes.length + 1) / rate) * rate);
  bytes.copy(padded);
  padded[bytes.length] = 0x01;
  padded[padded.length - 1] |= 0x80;
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      let lane = 0n;
      for (let j = 7; j >= 0; j--) lane = (lane << 8n) | BigInt(padded[off + i*8 + j]);
      state[i] ^= lane;
    }
    keccakF(state);
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) {
    let lane = state[i];
    for (let j = 0; j < 8; j++) { out[i*8+j] = Number(lane & 0xffn); lane >>= 8n; }
  }
  return out;
}
export const keccak256Hex = (d) => '0x' + keccak256(d).toString('hex');

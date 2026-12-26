import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  keccak256Hex, ed25519FromSeed, edSign, edVerify, evmFromPrivate, privToAddress,
  signDigest, sigToHex, recoverAddress, delegate, revoke, verifyChain, verifyTokenSignature,
  attenuationViolations, invoke, StoragePayService, auditReceipts, hashDelegation,
  typedDataDigest, delegationTypedData, base58btcEncode, base58btcDecode, publicFromDidKey,
} from '../src/index.js';

const NOW = 1767225600, DAY = 86400;
const owner = evmFromPrivate('0x' + '11'.repeat(32));
const agent = ed25519FromSeed('22'.repeat(32));
const worker = ed25519FromSeed('33'.repeat(32));
const serviceId = ed25519FromSeed('44'.repeat(32));
const rootArgs = {
  signer: owner, audience: agent.did, resource: `filecoin-pay://${owner.address}`,
  ability: 'storage/pay',
  caveats: { maxSpendMicro: 50_000_000, currency: 'USDFC', providers: ['f01234', 'f05678'], maxBytes: 10_000_000_000 },
  notBefore: NOW, expiresAt: NOW + 7 * DAY, nonce: 'aa'.repeat(32),
};
const root = delegate(rootArgs);
const child = delegate({
  signer: agent, audience: worker.did, resource: rootArgs.resource, ability: 'storage/pay',
  caveats: { maxSpendMicro: 5_000_000, currency: 'USDFC', providers: ['f01234'], maxBytes: 1_000_000_000 },
  notBefore: NOW, expiresAt: NOW + DAY, parent: root, nonce: 'bb'.repeat(32),
});

// --- primitives against published vectors ---
test('keccak256 empty + abc (published vectors)', () => {
  assert.equal(keccak256Hex(''), '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  assert.equal(keccak256Hex('abc'), '0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45');
});
test('Ed25519 RFC 8032 test vector 1 (verify) + did:key encoding', () => {
  const pub = Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex');
  const did = 'did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw';
  assert.deepEqual(publicFromDidKey(did), pub);
  const sig = 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';
  assert.equal(edVerify(did, '', sig), true);
  assert.equal(edVerify(did, 'x', sig), false);
});
test('secp256k1 privkey 1 -> known address, sign/recover roundtrip', () => {
  assert.equal(privToAddress(1n), '0x7e5f4552091a69125d5dfcb7b8c2659029395bdf');
  const digest = Buffer.from(keccak256Hex('perisai').slice(2), 'hex');
  const sig = sigToHex(signDigest(1n, digest));
  assert.equal(recoverAddress(digest, sig), '0x7e5f4552091a69125d5dfcb7b8c2659029395bdf');
  const other = Buffer.from(keccak256Hex('tampered').slice(2), 'hex');
  assert.notEqual(recoverAddress(other, sig), '0x7e5f4552091a69125d5dfcb7b8c2659029395bdf');
});
test('base58btc roundtrip', () => {
  const buf = Buffer.from([0, 0, 0xed, 0x01, 1, 2, 3, 250]);
  assert.deepEqual(base58btcDecode(base58btcEncode(buf)), buf);
});

// --- delegation chain ---
test('EIP-712 root + Ed25519 child chain verifies', () => {
  const r = verifyChain([root, child], { now: NOW + 60, trustedRoots: [owner.address] });
  assert.equal(r.ok, true, r.errors.join());
  assert.equal(r.effectiveCap.caveats.maxSpendMicro, 5_000_000);
});
test('typed data is wallet-readable and matches signed payload', () => {
  const td = delegationTypedData(root.payload);
  assert.equal(td.primaryType, 'Delegation');
  assert.equal(td.message.maxSpendMicroUSDFC, '50000000');
  assert.equal(td.domain.chainId, 314);
});
test('tampered payload fails signature', () => {
  const forged = structuredClone(root);
  forged.payload.cap.caveats.maxSpendMicro = 999_000_000;
  assert.equal(verifyTokenSignature(forged), false);
  assert.equal(verifyChain([forged], { now: NOW + 60 }).ok, false);
});
test('attenuation widening is rejected on every dimension', () => {
  const mk = (patch) => delegate({
    signer: agent, audience: worker.did, resource: rootArgs.resource, ability: 'storage/pay',
    caveats: { maxSpendMicro: 5_000_000, currency: 'USDFC', providers: ['f01234'], maxBytes: 1_000_000_000 },
    notBefore: NOW, expiresAt: NOW + DAY, parent: root, nonce: 'cc'.repeat(32), ...patch,
  });
  assert.match(attenuationViolations(root, mk({ caveats: { maxSpendMicro: 60_000_000, currency: 'USDFC' } })).join(), /spend cap widened/);
  assert.match(attenuationViolations(root, mk({ expiresAt: NOW + 30 * DAY })).join(), /expiry widened/);
  assert.match(attenuationViolations(root, mk({ ability: 'storage' })).join(), /ability widened/);
  assert.match(attenuationViolations(root, mk({ resource: 'filecoin-pay://0x0000000000000000000000000000000000000000' })).join(), /resource widened/);
  assert.match(attenuationViolations(root, mk({ caveats: { maxSpendMicro: 5_000_000, currency: 'USDFC', providers: ['f09999'] } })).join(), /allowlist widened/);
  assert.match(attenuationViolations(root, mk({ notBefore: NOW - DAY })).join(), /notBefore widened/);
});
test('expired and not-yet-valid chains rejected', () => {
  assert.match(verifyChain([root], { now: NOW + 8 * DAY }).errors.join(), /expired/);
  assert.match(verifyChain([root], { now: NOW - 1 }).errors.join(), /not yet valid/);
});
test('untrusted root rejected', () => {
  assert.match(verifyChain([root], { now: NOW + 60, trustedRoots: ['0x0000000000000000000000000000000000000001'] }).errors.join(), /not trusted/);
});
test('revocation by issuer kills chain; non-issuer cannot revoke', () => {
  const rev = revoke({ signer: owner, token: root, ts: NOW + 300 });
  const r = verifyChain([root, child], { now: NOW + 400, revocations: [rev] });
  assert.equal(r.ok, false);
  assert.match(r.errors.join(), /REVOKED/);
  assert.throws(() => revoke({ signer: agent, token: root, ts: NOW }), /only the issuer/);
  const fakeRev = structuredClone(rev); fakeRev.statement.ts = NOW + 999;
  assert.equal(verifyChain([root], { now: NOW + 400, revocations: [fakeRev] }).ok, true);
});

// --- invocation / receipt / audit ---
function freshService() { return new StoragePayService({ identity: serviceId, trustedRoots: [owner.address] }); }
const payInv = (amountMicro, provider = 'f01234', nonce) => invoke({
  agent: worker, chain: [root, child], ts: NOW + 120, nonce,
  action: { type: 'storage/pay', amountMicro, provider, bytes: 500_000_000, dataCid: 'bafy-demo' },
});
test('valid invocation accepted, receipt issued and auditable', () => {
  const svc = freshService();
  const r = svc.execute({ chain: [root, child], invocation: payInv(2_000_000), now: NOW + 120 });
  assert.equal(r.ok, true, r.reason);
  assert.equal(r.receipt.payload.result.simulatedDealId.startsWith('sim-'), true);
  assert.deepEqual(auditReceipts(svc.receipts, { serviceDid: serviceId.did }),
    { ok: true, errors: [], totalMicro: 2_000_000, count: 1 });
});
test('cumulative cap enforced across invocations', () => {
  const svc = freshService();
  assert.equal(svc.execute({ chain: [root, child], invocation: payInv(4_000_000), now: NOW + 120 }).ok, true);
  const r2 = svc.execute({ chain: [root, child], invocation: payInv(2_000_000), now: NOW + 121 });
  assert.equal(r2.ok, false); assert.match(r2.reason, /exceeds cap/);
});
test('provider outside attenuated allowlist rejected', () => {
  const svc = freshService();
  const r = svc.execute({ chain: [root, child], invocation: payInv(1_000_000, 'f05678'), now: NOW + 120 });
  assert.equal(r.ok, false); assert.match(r.reason, /allowlist/);
});
test('replayed invocation nonce rejected', () => {
  const svc = freshService();
  const inv = payInv(1_000_000, 'f01234', 'dd'.repeat(32));
  assert.equal(svc.execute({ chain: [root, child], invocation: inv, now: NOW + 120 }).ok, true);
  assert.match(svc.execute({ chain: [root, child], invocation: inv, now: NOW + 121 }).reason, /replayed/);
});
test('revoked chain invocation rejected by service', () => {
  const svc = freshService();
  const rev = revoke({ signer: owner, token: root, ts: NOW + 100 });
  const r = svc.execute({ chain: [root, child], invocation: payInv(1_000_000), revocations: [rev], now: NOW + 120 });
  assert.equal(r.ok, false); assert.match(r.reason, /REVOKED/);
});
test('receipt tampering and reordering detected by audit', () => {
  const svc = freshService();
  svc.execute({ chain: [root, child], invocation: payInv(1_000_000), now: NOW + 120 });
  svc.execute({ chain: [root, child], invocation: payInv(1_500_000), now: NOW + 121 });
  const tampered = structuredClone(svc.receipts);
  tampered[0].payload.result.amountMicro = 1;
  assert.equal(auditReceipts(tampered, { serviceDid: serviceId.did }).ok, false);
  const reordered = [svc.receipts[1], svc.receipts[0]];
  assert.equal(auditReceipts(reordered, { serviceDid: serviceId.did }).ok, false);
  assert.equal(auditReceipts(svc.receipts, { serviceDid: serviceId.did }).totalMicro, 2_500_000);
});
test('EIP-712 digest is domain-separated (chainId matters)', () => {
  const a = typedDataDigest(hashDelegation(root.payload));
  const b = typedDataDigest(hashDelegation(root.payload), { name: 'Perisai UCAN', version: '1', chainId: 1 });
  assert.notEqual(a.toString('hex'), b.toString('hex'));
});
test('committed interop vectors reproduce exactly', () => {
  const vectors = JSON.parse(readFileSync(new URL('../vectors/vectors.json', import.meta.url)));
  assert.equal(vectors.rootToken.id, root.id);
  assert.equal(vectors.childToken.id, child.id);
  assert.equal(vectors.rootToken.sig, root.sig);
  assert.equal(verifyChain([vectors.rootToken, vectors.childToken], { now: NOW + 60 }).ok, true);
  for (const bad of vectors.invalidChains) {
    const r = verifyChain(bad.chain, { now: bad.now, revocations: bad.revocations ?? [] });
    assert.equal(r.ok, false, bad.name);
    assert.match(r.errors.join(';'), new RegExp(bad.expectError), bad.name);
  }
});

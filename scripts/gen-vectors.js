#!/usr/bin/env node
// Generates vectors/vectors.json — deterministic interop test vectors (seed for the RFP-3
// JS/Rust/Go suite). All keys are published demo seeds; signatures are deterministic
// (RFC 8032 Ed25519 + RFC 6979 secp256k1), so regeneration must byte-match.
import { writeFileSync } from 'node:fs';
import { ed25519FromSeed, evmFromPrivate } from '../src/identity.js';
import { delegate, revoke } from '../src/delegation.js';
import { delegationTypedData, hashDelegation, typedDataDigest, DOMAIN } from '../src/eip712.js';
import { keccak256Hex } from '../src/keccak.js';

const NOW = 1767225600, DAY = 86400;
const owner = evmFromPrivate('0x' + '11'.repeat(32));
const agent = ed25519FromSeed('22'.repeat(32));
const worker = ed25519FromSeed('33'.repeat(32));

const root = delegate({
  signer: owner, audience: agent.did, resource: `filecoin-pay://${owner.address}`,
  ability: 'storage/pay',
  caveats: { maxSpendMicro: 50_000_000, currency: 'USDFC', providers: ['f01234', 'f05678'], maxBytes: 10_000_000_000 },
  notBefore: NOW, expiresAt: NOW + 7 * DAY, nonce: 'aa'.repeat(32),
});
const child = delegate({
  signer: agent, audience: worker.did, resource: `filecoin-pay://${owner.address}`,
  ability: 'storage/pay',
  caveats: { maxSpendMicro: 5_000_000, currency: 'USDFC', providers: ['f01234'], maxBytes: 1_000_000_000 },
  notBefore: NOW, expiresAt: NOW + DAY, parent: root, nonce: 'bb'.repeat(32),
});
const widened = delegate({
  signer: agent, audience: worker.did, resource: `filecoin-pay://${owner.address}`,
  ability: 'storage/pay',
  caveats: { maxSpendMicro: 500_000_000, currency: 'USDFC', providers: ['f01234'] },
  notBefore: NOW, expiresAt: NOW + DAY, parent: root, nonce: 'cc'.repeat(32),
});
const forged = structuredClone(root);
forged.payload.cap.caveats.maxSpendMicro = 999_000_000;
const revocation = revoke({ signer: owner, token: root, ts: NOW + 300 });

const vectors = {
  description: 'Perisai UCAN interop vectors v1 — deterministic; demo keys only, never use in production',
  domain: DOMAIN,
  keccak256: { '': keccak256Hex(''), abc: keccak256Hex('abc') },
  identities: {
    ownerEvm: owner.address, agentDid: agent.did, workerDid: worker.did,
    demoSeeds: { ownerPriv: '0x' + '11'.repeat(32), agentSeed: '22'.repeat(32), workerSeed: '33'.repeat(32) },
  },
  rootTypedData: delegationTypedData(root.payload),
  rootStructHash: '0x' + hashDelegation(root.payload).toString('hex'),
  rootDigest: '0x' + typedDataDigest(hashDelegation(root.payload)).toString('hex'),
  rootToken: root,
  childToken: child,
  validChain: { chain: [root, child], now: NOW + 60 },
  invalidChains: [
    { name: 'attenuation widening (spend cap)', chain: [root, widened], now: NOW + 60, expectError: 'spend cap widened' },
    { name: 'forged root payload', chain: [forged], now: NOW + 60, expectError: 'bad signature' },
    { name: 'expired root', chain: [root], now: NOW + 8 * DAY, expectError: 'expired' },
    { name: 'revoked root', chain: [root, child], now: NOW + 400, revocations: [revocation], expectError: 'REVOKED' },
  ],
};
writeFileSync(new URL('../vectors/vectors.json', import.meta.url), JSON.stringify(vectors, null, 2) + '\n');
console.log('vectors written; root', root.id.slice(0, 16), 'child', child.id.slice(0, 16));

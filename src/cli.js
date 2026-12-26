#!/usr/bin/env node
// Reference flow (RFP 3): wallet owner delegates a narrow storage-pay capability to an AI agent,
// the agent sub-delegates an even narrower slice to a worker, invokes it, gets a signed Receipt,
// then the owner revokes and further invocations are refused. Fully local simulation:
// no Filecoin deal is made, no funds move. Deterministic demo keys (never use in production).
import { ed25519FromSeed, evmFromPrivate } from './identity.js';
import { delegate, revoke, verifyChain } from './delegation.js';
import { invoke, StoragePayService, auditReceipts } from './receipt.js';
import { delegationTypedData } from './eip712.js';

const NOW = 1767225600; // fixed demo clock: 2026-01-01T00:00:00Z
const DAY = 86400;
const usd = (micro) => (micro / 1e6).toFixed(2) + ' USDFC';

// Demo identities (published test seeds — worthless by design)
const owner = evmFromPrivate('0x' + '11'.repeat(32));            // wallet owner (EIP-712 signer)
const agent = ed25519FromSeed('22'.repeat(32));                  // AI agent
const worker = ed25519FromSeed('33'.repeat(32));                 // sub-agent
const serviceId = ed25519FromSeed('44'.repeat(32));              // storage-pay service (simulated)

console.log('Perisai UCAN — reference flow (simulated service, no real deal/funds)\n');
console.log('owner  (EVM wallet) ', owner.address);
console.log('agent  (did:key)    ', agent.did);
console.log('worker (did:key)    ', worker.did);
console.log('service(did:key)    ', serviceId.did);

// 1. Owner delegates: spend up to 50 USDFC on storage/pay, 7 days, two providers only.
const root = delegate({
  signer: owner, audience: agent.did,
  resource: `filecoin-pay://${owner.address}`, ability: 'storage/pay',
  caveats: { maxSpendMicro: 50_000_000, currency: 'USDFC', providers: ['f01234', 'f05678'], maxBytes: 10_000_000_000 },
  notBefore: NOW, expiresAt: NOW + 7 * DAY, nonce: 'aa'.repeat(32),
});
console.log('\n[1] Owner signs EIP-712 delegation (readable in wallet):');
console.log('    ', JSON.stringify(delegationTypedData(root.payload).message));
console.log('     token', root.id.slice(0, 16) + '…  alg', root.alg);

// 2. Agent attenuates: worker gets 5 USDFC, 1 day, one provider.
const child = delegate({
  signer: agent, audience: worker.did,
  resource: `filecoin-pay://${owner.address}`, ability: 'storage/pay',
  caveats: { maxSpendMicro: 5_000_000, currency: 'USDFC', providers: ['f01234'], maxBytes: 1_000_000_000 },
  notBefore: NOW, expiresAt: NOW + DAY, parent: root, nonce: 'bb'.repeat(32),
});
console.log('\n[2] Agent attenuates -> worker: cap 5.00 USDFC, 1 day, provider f01234 only');
console.log('     chain verify:', verifyChain([root, child], { now: NOW + 60, trustedRoots: [owner.address] }));

const service = new StoragePayService({ identity: serviceId, trustedRoots: [owner.address] });
const pay = (who, chain, amountMicro, provider, label, revocations = []) => {
  const inv = invoke({
    agent: who, chain, ts: NOW + 120,
    action: { type: 'storage/pay', amountMicro, provider, bytes: 500_000_000, dataCid: 'bafy-demo-dataset' },
  });
  const r = service.execute({ chain, invocation: inv, revocations, now: NOW + 120 });
  console.log(`\n${label}`);
  console.log(r.ok
    ? `     ACCEPTED  receipt ${r.receipt.hash.slice(0, 16)}…  cumulative ${usd(r.receipt.payload.cumulativeSpentMicro)} / cap ${usd(r.receipt.payload.capMicro)}  deal ${r.receipt.payload.result.simulatedDealId} (simulated)`
    : `     REJECTED  ${r.reason}`);
  return r;
};

pay(worker, [root, child], 2_000_000, 'f01234', '[3] Worker pays 2.00 USDFC for storage (inside cap)');
pay(worker, [root, child], 4_000_000, 'f01234', '[4] Worker tries +4.00 USDFC (cumulative 6 > cap 5)');
pay(worker, [root, child], 1_000_000, 'f05678', '[5] Worker tries provider f05678 (not in attenuated allowlist)');

// 6. Owner revokes the root; everything downstream dies with it.
const rev = revoke({ signer: owner, token: root, ts: NOW + 300 });
console.log('\n[6] Owner revokes root delegation');
pay(worker, [root, child], 1_000_000, 'f01234', '[7] Worker tries again after revocation', [rev]);

// 8. Independent audit of the receipt chain.
const audit = auditReceipts(service.receipts, { serviceDid: serviceId.did });
console.log('\n[8] Independent receipt audit:', audit);
console.log('\nDone. Real signatures throughout (EIP-712/secp256k1 + Ed25519); storage service is simulated.');

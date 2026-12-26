// Invocation + Receipt loop (the unfinished half of UCAN this RFP asks to close):
// agent invokes a capability -> service validates chain + cumulative spend -> service issues a
// signed Receipt, hash-chained to the previous receipt. Anyone can re-verify the audit trail.
// NOTE: the "service" here is a local simulator of a Filecoin Pay storage endpoint.
// No real Filecoin deal is made and no funds move; amounts are simulated USDFC micro-units.
import { canonical, sha256Hex, tokenIdOf, verifyChain } from './delegation.js';
import { edSign, edVerify } from './identity.js';
import { randomBytes } from 'node:crypto';

export function invoke({ agent, chain, action, ts, nonce }) {
  const leaf = chain[chain.length - 1];
  if (agent.did !== leaf.payload.aud) throw new Error('agent is not the leaf audience');
  const payload = {
    v: 1, iss: agent.did, tokenId: tokenIdOf(leaf),
    chainIds: chain.map(tokenIdOf),
    action, ts, nonce: nonce ?? randomBytes(32).toString('hex'),
  };
  return { payload, sig: edSign(agent, canonical(payload)) };
}
export const verifyInvocation = (inv) => edVerify(inv.payload.iss, canonical(inv.payload), inv.sig);
export const invocationHash = (inv) => sha256Hex(canonical({ payload: inv.payload, sig: inv.sig }));

export class StoragePayService {
  constructor({ identity, trustedRoots }) {
    this.identity = identity;           // service Ed25519 identity (receipt signer)
    this.trustedRoots = trustedRoots;   // wallet owners whose root delegations are accepted
    this.receipts = [];                 // hash-chained receipt log
    this.spentByRoot = new Map();       // root tokenId -> cumulative micro-USDFC spent
    this.seenNonces = new Set();        // replay protection
  }

  execute({ chain, invocation, revocations = [], now }) {
    const reject = (reason) => ({ ok: false, reason, receipt: null });
    if (!verifyInvocation(invocation)) return reject('bad invocation signature');
    if (this.seenNonces.has(invocation.payload.nonce)) return reject('replayed invocation nonce');
    const leaf = chain[chain.length - 1];
    if (invocation.payload.tokenId !== tokenIdOf(leaf)) return reject('invocation does not reference leaf token');
    if (invocation.payload.iss !== leaf.payload.aud) return reject('invoker is not leaf audience');

    const { ok, errors, effectiveCap } = verifyChain(chain, { now, trustedRoots: this.trustedRoots, revocations });
    if (!ok) return reject('chain invalid: ' + errors.join('; '));

    const a = invocation.payload.action;
    if (a.type !== effectiveCap.ability && !a.type.startsWith(effectiveCap.ability + '/'))
      return reject(`action ${a.type} outside ability ${effectiveCap.ability}`);
    if (effectiveCap.caveats.providers?.length && !effectiveCap.caveats.providers.includes(a.provider))
      return reject(`provider ${a.provider} not in allowlist`);
    if (effectiveCap.caveats.maxBytes != null && a.bytes > effectiveCap.caveats.maxBytes)
      return reject(`bytes ${a.bytes} exceeds maxBytes ${effectiveCap.caveats.maxBytes}`);

    const rootId = tokenIdOf(chain[0]);
    const already = this.spentByRoot.get(rootId) ?? 0;
    if (already + a.amountMicro > effectiveCap.caveats.maxSpendMicro)
      return reject(`cumulative spend ${already + a.amountMicro} exceeds cap ${effectiveCap.caveats.maxSpendMicro} micro-USDFC`);

    // --- simulated Filecoin Pay storage payment (no real deal, no funds) ---
    this.seenNonces.add(invocation.payload.nonce);
    this.spentByRoot.set(rootId, already + a.amountMicro);
    const prev = this.receipts[this.receipts.length - 1];
    const receiptPayload = {
      v: 1, iss: this.identity.did,
      invocationHash: invocationHash(invocation),
      chainIds: invocation.payload.chainIds,
      result: {
        status: 'simulated-deal-accepted',
        amountMicro: a.amountMicro, currency: effectiveCap.caveats.currency,
        provider: a.provider, bytes: a.bytes, dataCid: a.dataCid ?? null,
        simulatedDealId: 'sim-' + sha256Hex(invocationHash(invocation)).slice(0, 16),
      },
      cumulativeSpentMicro: already + a.amountMicro,
      capMicro: effectiveCap.caveats.maxSpendMicro,
      prevReceiptHash: prev ? prev.hash : null,
      ts: now,
    };
    const receipt = { payload: receiptPayload, sig: edSign(this.identity, canonical(receiptPayload)) };
    receipt.hash = sha256Hex(canonical({ payload: receipt.payload, sig: receipt.sig }));
    this.receipts.push(receipt);
    return { ok: true, reason: null, receipt };
  }
}

/** Independent audit: re-verify receipt signatures, hash chain, and totals. Detects tampering/gaps. */
export function auditReceipts(receipts, { serviceDid }) {
  const errors = [];
  let totalMicro = 0;
  receipts.forEach((r, i) => {
    if (r.payload.iss !== serviceDid) errors.push(`receipt ${i}: wrong issuer`);
    if (!edVerify(serviceDid, canonical(r.payload), r.sig)) errors.push(`receipt ${i}: bad signature`);
    const expectHash = sha256Hex(canonical({ payload: r.payload, sig: r.sig }));
    if (r.hash !== expectHash) errors.push(`receipt ${i}: hash mismatch (tampered)`);
    const expectPrev = i === 0 ? null : receipts[i - 1].hash;
    if (r.payload.prevReceiptHash !== expectPrev) errors.push(`receipt ${i}: prevReceiptHash gap/reorder`);
    totalMicro += r.payload.result.amountMicro;
    if (r.payload.cumulativeSpentMicro !== totalMicro)
      errors.push(`receipt ${i}: cumulative ${r.payload.cumulativeSpentMicro} != audited total ${totalMicro}`);
    if (r.payload.cumulativeSpentMicro > r.payload.capMicro)
      errors.push(`receipt ${i}: spend exceeded cap`);
  });
  return { ok: errors.length === 0, errors, totalMicro, count: receipts.length };
}

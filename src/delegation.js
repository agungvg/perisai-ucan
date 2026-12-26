// UCAN-style delegation chain: issue -> attenuate -> verify -> revoke.
// Capability model (storage-pay profile):
//   resource: "filecoin-pay://<account>"   ability: "storage/pay" (sub-abilities "storage/pay/<x>")
//   caveats:  { maxSpendMicro, currency:"USDFC", providers?: string[], maxBytes?: number }
// Attenuation rule: a child may only NARROW every dimension of its parent. Widening = invalid chain.
import { createHash, randomBytes } from 'node:crypto';
import { edSign, edVerify, isEvmAddress } from './identity.js';
import { hashDelegation, typedDataDigest } from './eip712.js';
import { signDigest, sigToHex, recoverAddress } from './secp256k1.js';

export const canonical = (v) =>
  Array.isArray(v) ? '[' + v.map(canonical).join(',') + ']'
  : v && typeof v === 'object'
    ? '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}'
    : JSON.stringify(v);
export const sha256Hex = (data) => createHash('sha256').update(data).digest('hex');
export const tokenIdOf = (token) => sha256Hex(canonical({ payload: token.payload, sig: token.sig, alg: token.alg }));

const ALG_ED = 'EdDSA';
const ALG_EIP712 = 'EIP712-secp256k1';

/** Issue a delegation. signer: ed25519 identity or evm identity. parent: token being attenuated (optional). */
export function delegate({ signer, audience, resource, ability, caveats, notBefore, expiresAt, parent = null, nonce }) {
  const iss = signer.kind === 'evm' ? signer.address : signer.did;
  const payload = {
    v: 1, iss, aud: audience,
    cap: { resource, ability, caveats },
    nbf: notBefore, exp: expiresAt,
    nonce: nonce ?? randomBytes(32).toString('hex'),
    prf: parent ? tokenIdOf(parent) : null,
  };
  let alg, sig;
  if (signer.kind === 'evm') {
    alg = ALG_EIP712;
    sig = sigToHex(signDigest(signer.privateKey, typedDataDigest(hashDelegation(payload))));
  } else {
    alg = ALG_ED;
    sig = edSign(signer, canonical(payload));
  }
  const token = { alg, payload, sig };
  token.id = tokenIdOf(token);
  return token;
}

export function verifyTokenSignature(token) {
  const { payload, sig, alg } = token;
  if (alg === ALG_ED) return edVerify(payload.iss, canonical(payload), sig);
  if (alg === ALG_EIP712) {
    if (!isEvmAddress(payload.iss)) return false;
    try {
      return recoverAddress(typedDataDigest(hashDelegation(payload)), sig).toLowerCase()
        === payload.iss.toLowerCase();
    } catch { return false; }
  }
  return false;
}

/** Is child capability a valid attenuation (narrowing) of parent? Returns list of violations. */
export function attenuationViolations(parent, child) {
  const out = [];
  const p = parent.payload, c = child.payload;
  if (c.iss !== p.aud) out.push(`issuer ${c.iss} is not parent audience ${p.aud}`);
  if (c.prf !== tokenIdOf(parent)) out.push('prf does not reference parent token');
  if (!(c.cap.resource === p.cap.resource || c.cap.resource.startsWith(p.cap.resource + '/')))
    out.push(`resource widened: ${c.cap.resource} not under ${p.cap.resource}`);
  if (!(c.cap.ability === p.cap.ability || c.cap.ability.startsWith(p.cap.ability + '/')))
    out.push(`ability widened: ${c.cap.ability} not under ${p.cap.ability}`);
  if (c.cap.caveats.maxSpendMicro > p.cap.caveats.maxSpendMicro)
    out.push(`spend cap widened: ${c.cap.caveats.maxSpendMicro} > ${p.cap.caveats.maxSpendMicro}`);
  if (c.cap.caveats.currency !== p.cap.caveats.currency) out.push('currency changed');
  if (p.cap.caveats.providers?.length) {
    const childProviders = c.cap.caveats.providers ?? [];
    if (!childProviders.length || childProviders.some((x) => !p.cap.caveats.providers.includes(x)))
      out.push('provider allowlist widened');
  }
  if (p.cap.caveats.maxBytes != null && (c.cap.caveats.maxBytes == null || c.cap.caveats.maxBytes > p.cap.caveats.maxBytes))
    out.push('maxBytes widened');
  if (c.exp > p.exp) out.push(`expiry widened: ${c.exp} > ${p.exp}`);
  if (c.nbf < p.nbf) out.push(`notBefore widened: ${c.nbf} < ${p.nbf}`);
  return out;
}

/** Signed revocation: only the token's issuer can revoke it. */
export function revoke({ signer, token, ts }) {
  const iss = signer.kind === 'evm' ? signer.address : signer.did;
  if (iss !== token.payload.iss) throw new Error('only the issuer can revoke this token');
  const statement = { type: 'revocation', tokenId: tokenIdOf(token), iss, ts };
  const sig = signer.kind === 'evm'
    ? sigToHex(signDigest(signer.privateKey, Buffer.from(sha256Hex(canonical(statement)), 'hex')))
    : edSign(signer, canonical(statement));
  return { statement, sig, alg: signer.kind === 'evm' ? ALG_EIP712 : ALG_ED };
}
export function verifyRevocation(rev, token) {
  if (rev.statement.tokenId !== tokenIdOf(token)) return false;
  if (rev.statement.iss !== token.payload.iss) return false;
  if (rev.alg === ALG_ED) return edVerify(rev.statement.iss, canonical(rev.statement), rev.sig);
  try {
    return recoverAddress(Buffer.from(sha256Hex(canonical(rev.statement)), 'hex'), rev.sig).toLowerCase()
      === rev.statement.iss.toLowerCase();
  } catch { return false; }
}

/**
 * Verify a full chain root->...->leaf at time `now` (unix seconds).
 * opts: { trustedRoots?: string[], revocations?: revocation[] }
 * Returns { ok, errors[], effectiveCap } — effectiveCap is the leaf capability if ok.
 */
export function verifyChain(chain, { now, trustedRoots = null, revocations = [] } = {}) {
  const errors = [];
  if (!chain?.length) return { ok: false, errors: ['empty chain'], effectiveCap: null };
  chain.forEach((token, i) => {
    if (!verifyTokenSignature(token)) errors.push(`token ${i}: bad signature`);
    if (now < token.payload.nbf) errors.push(`token ${i}: not yet valid (nbf ${token.payload.nbf})`);
    if (now > token.payload.exp) errors.push(`token ${i}: expired (exp ${token.payload.exp})`);
    if (i === 0 && token.payload.prf !== null) errors.push('root token must have prf=null');
    if (i > 0) errors.push(...attenuationViolations(chain[i - 1], token).map((e) => `token ${i}: ${e}`));
    for (const rev of revocations)
      if (verifyRevocation(rev, token)) errors.push(`token ${i}: REVOKED by issuer at ${rev.statement.ts}`);
  });
  if (trustedRoots && !trustedRoots.includes(chain[0].payload.iss))
    errors.push(`root issuer ${chain[0].payload.iss} is not trusted`);
  const leaf = chain[chain.length - 1].payload;
  return { ok: errors.length === 0, errors, effectiveCap: errors.length ? null : leaf.cap };
}

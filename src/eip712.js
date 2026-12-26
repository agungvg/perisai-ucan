// EIP-712 typed-data codec for UCAN delegations & invocations (varsig-style).
// A wallet owner sees readable fields in MetaMask instead of an opaque blob:
//   Delegation(issuer, audience, resource, ability, maxSpendMicroUSDFC, notBefore, expiresAt, nonce, parent)
// This is the RFP-3 "EIP-712 varsig codec" deliverable, prototyped end to end.
import { keccak256 } from './keccak.js';

export const DOMAIN = { name: 'Perisai UCAN', version: '1', chainId: 314 }; // 314 = Filecoin mainnet
const DOMAIN_TYPE = 'EIP712Domain(string name,string version,uint256 chainId)';

export const DELEGATION_TYPE =
  'Delegation(string issuer,string audience,string resource,string ability,uint256 maxSpendMicroUSDFC,uint64 notBefore,uint64 expiresAt,bytes32 nonce,bytes32 parent)';
export const INVOCATION_TYPE =
  'Invocation(string issuer,string tokenId,string action,uint256 amountMicroUSDFC,string provider,uint64 timestamp,bytes32 nonce)';

const u256 = (n) => Buffer.from(BigInt(n).toString(16).padStart(64, '0'), 'hex');
const b32 = (hex) => {
  const b = Buffer.from(String(hex).replace(/^0x/, '').padStart(64, '0'), 'hex');
  if (b.length !== 32) throw new Error('bytes32 field must be 32 bytes');
  return b;
};
const hashStr = (s) => keccak256(Buffer.from(String(s), 'utf8'));

export function domainSeparator(domain = DOMAIN) {
  return keccak256(Buffer.concat([
    keccak256(Buffer.from(DOMAIN_TYPE)), hashStr(domain.name), hashStr(domain.version), u256(domain.chainId),
  ]));
}
export function hashDelegation(p) {
  return keccak256(Buffer.concat([
    keccak256(Buffer.from(DELEGATION_TYPE)),
    hashStr(p.iss), hashStr(p.aud), hashStr(p.cap.resource), hashStr(p.cap.ability),
    u256(p.cap.caveats.maxSpendMicro), u256(p.nbf), u256(p.exp),
    b32(p.nonce), b32(p.prf ?? '0'.repeat(64)),
  ]));
}
export function hashInvocation(p) {
  return keccak256(Buffer.concat([
    keccak256(Buffer.from(INVOCATION_TYPE)),
    hashStr(p.iss), hashStr(p.tokenId), hashStr(p.action.type),
    u256(p.action.amountMicro), hashStr(p.action.provider ?? ''), u256(p.ts), b32(p.nonce),
  ]));
}
/** Final EIP-712 digest: keccak256(0x1901 || domainSeparator || hashStruct). */
export const typedDataDigest = (structHash, domain = DOMAIN) =>
  keccak256(Buffer.concat([Buffer.from([0x19, 0x01]), domainSeparator(domain), structHash]));

/** The exact JSON a wallet would render via eth_signTypedData_v4. */
export function delegationTypedData(p, domain = DOMAIN) {
  return {
    types: {
      EIP712Domain: [
        { name: 'name', type: 'string' }, { name: 'version', type: 'string' },
        { name: 'chainId', type: 'uint256' },
      ],
      Delegation: [
        { name: 'issuer', type: 'string' }, { name: 'audience', type: 'string' },
        { name: 'resource', type: 'string' }, { name: 'ability', type: 'string' },
        { name: 'maxSpendMicroUSDFC', type: 'uint256' }, { name: 'notBefore', type: 'uint64' },
        { name: 'expiresAt', type: 'uint64' }, { name: 'nonce', type: 'bytes32' },
        { name: 'parent', type: 'bytes32' },
      ],
    },
    primaryType: 'Delegation',
    domain,
    message: {
      issuer: p.iss, audience: p.aud, resource: p.cap.resource, ability: p.cap.ability,
      maxSpendMicroUSDFC: String(p.cap.caveats.maxSpendMicro),
      notBefore: p.nbf, expiresAt: p.exp,
      nonce: '0x' + p.nonce, parent: '0x' + (p.prf ?? '0'.repeat(64)),
    },
  };
}

# Perisai UCAN — scoped, revocable permissions for AI agents

![Perisai UCAN logo](assets/logo-256.png)

**Delegate a slice. Revoke it in one stamp. Never hand an agent your keys.**

A wallet owner grants an AI agent a narrow UCAN capability — *spend up to 50 USDFC on
Filecoin storage, for 7 days, two providers only*. The agent can only narrow it further
(attenuation). Every action returns a signed **Receipt** anyone can audit. Revoking the
root kills the whole chain below it.

Built as a working prototype for **Filecoin Public Goods Funding R&D RFP 3 —
Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents**
(https://www.filpgf.io/rnd/#rfps). *Perisai* is Indonesian for *shield*.

- **Live demo:** https://agungvg.github.io/perisai-ucan/web/ (guest, no wallet)
- **Repo:** https://github.com/agungvg/perisai-ucan
- **Video:** `video/perisai-ucan-demo.mp4`

## What runs today (real crypto, zero dependencies, Node ≥ 18)

| Piece | Implementation |
|---|---|
| EIP-712 varsig codec | `Delegation`/`Invocation` typed-data schemas, pure-JS keccak-256, EIP-712 hashing, domain bound to Filecoin chainId 314 — readable fields in a wallet instead of an opaque blob |
| Wallet signer | secp256k1 ECDSA, RFC 6979 deterministic k, low-s, `ecrecover`-style address recovery (pure BigInt) |
| Agent identity | Ed25519 `did:key` (multicodec 0xed01, base58btc), RFC 8032 signatures via `node:crypto` |
| Delegation chain | issue → attenuate → verify; child may only narrow spend cap, expiry, not-before, resource, ability, provider allowlist, byte limit |
| Revocation | issuer-signed revocation statements; revoking a root invalidates descendants |
| Invocation + Receipt | agent invokes, service validates chain + cumulative spend + replay nonce, issues service-signed receipt hash-chained to the previous one |
| Audit | independent receipt re-verification: signatures, hash chain, totals, cap compliance; tamper/reorder detection |
| Interop vectors | `vectors/vectors.json` — deterministic (valid chain, widening, forged, expired, revoked); regeneration must byte-match |

## Quick start

```bash
git clone https://github.com/agungvg/perisai-ucan && cd perisai-ucan
node src/cli.js                    # reference flow (see below)
node --test "tests/*.test.js"      # 19 tests
node scripts/gen-vectors.js        # regenerate interop vectors
```

Reference flow output (abridged, full log in `evidence/cli-demo.txt`):

```
[1] Owner signs EIP-712 delegation  cap 50.00 USDFC · 7 days · providers f01234,f05678
[2] Agent attenuates -> worker      cap 5.00 USDFC · 1 day · provider f01234 only
[3] Worker pays 2.00 USDFC          ACCEPTED  receipt fa17663d… cumulative 2.00/5.00
[4] Worker tries +4.00 USDFC        REJECTED  cumulative spend exceeds cap
[5] Worker tries provider f05678    REJECTED  not in attenuated allowlist
[6] Owner revokes root
[7] Worker tries again              REJECTED  token 0: REVOKED by issuer
[8] Independent receipt audit       { ok: true, totalMicro: 2000000, count: 1 }
```

## How it maps to RFP 3

RFP 3 scope: EIP-712 varsig codec · finalised Receipt spec · WebAuthn in varsig ·
interop test vectors (JS/Rust/Go) · core spec refinement · AI-agent reference flow.
Out of scope: production agent framework/wallet, new signature schemes, on-chain UCAN
verification. This prototype covers the codec, the receipt loop, the reference flow,
and a deterministic vector seed. WebAuthn and cross-library validation are proposed
grant milestones — see `GRANT-APPLICATION-DRAFT.md` (ask $32,000 USDC, 4 milestones).

## Honest limits

- The storage-pay **service is a local simulator**: no Filecoin deal is made, no USDFC
  moves, no on-chain verification. Simulated deal IDs are labelled `sim-…`.
- Cumulative spend is ledgered per root token and checked against the leaf cap
  (conservative: sibling branches share the root budget).
- Pure-BigInt secp256k1 verify/recover takes ~50–100 ms per signature — fine for a
  prototype and test vectors, not a hot path. Optimization is a milestone item.
- Demo keys are published test seeds (`0x1111…`, `0x2222…`), worthless by design.
- Token IDs are SHA-256 hex digests, not IPFS CIDs; canonical JSON signing payload is a
  prototype encoding pending alignment with the UCAN spec's DAG-CBOR form.

## Layout

```
src/        keccak · secp256k1 · identity (did:key) · eip712 · delegation · receipt · cli
tests/      19 tests incl. published keccak/RFC 8032/secp256k1 vectors + vector reproduction
vectors/    deterministic interop test vectors
web/        single-file interactive demo (WebCrypto signatures, permission-tree visual)
evidence/   CLI demo log + test output
scripts/    logo, video, vector generation
```

MIT · Agung Premana (Lyso) · github.com/agungvg

# PoC Report — Perisai UCAN prototype

Date: 2026-12-26 · Node v24 · zero dependencies · 19/19 tests (`evidence/test-output.txt`)

## Claim

A wallet owner can delegate a narrow, revocable, attenuable storage-pay capability to an
AI agent using readable EIP-712 typed data; the agent can sub-delegate a narrower slice;
a service can validate the full chain and cumulative spend before acting; and every action
produces a signed, hash-chained Receipt that a third party can audit — with forgery,
widening, expiry, replay, and post-revocation use all rejected.

## Evidence

### Reference flow (`node src/cli.js`, full log `evidence/cli-demo.txt`)
Deterministic demo keys. Owner (EVM `0x19e7…aff2a`) signs EIP-712 delegation:
50 USDFC cap, 7 days, providers f01234+f05678, chainId 314 domain.
Agent (did:key) attenuates to worker: 5 USDFC, 1 day, f01234 only.
Worker pays 2 USDFC → accepted, receipt issued. +4 USDFC → rejected (cumulative > cap).
Provider f05678 → rejected (outside attenuated allowlist). Owner revokes root →
further payment rejected (`REVOKED`). Independent audit: ok, total 2.00 USDFC, 1 receipt.

### Test coverage (19 tests)
- Primitives vs published vectors: keccak-256 (empty/abc), Ed25519 RFC 8032 vector 1
  (verify + did:key encoding), secp256k1 privkey 1 → known address, sign/recover,
  base58btc roundtrip.
- Chain: EIP-712 root + Ed25519 child verifies; typed-data matches signed payload;
  tampered payload fails; widening rejected on spend/expiry/ability/resource/allowlist/
  not-before; expired/not-yet-valid rejected; untrusted root rejected.
- Revocation: issuer revocation kills chain; non-issuer cannot revoke; forged
  revocation statement ignored.
- Invocation/receipt: valid pay + auditable receipt; cumulative cap across invocations;
  allowlist enforcement; replay nonce rejected; revoked chain rejected by service;
  receipt tampering and reordering detected; totals exact.
- Domain separation: same delegation under chainId 1 vs 314 → different digest.
- Vectors: committed `vectors/vectors.json` reproduces exactly; all 4 invalid-chain
  vectors fail with the expected error.

### Determinism
Ed25519 (RFC 8032) and secp256k1 (RFC 6979) signatures are deterministic; fixed nonces
and demo seeds make the CLI output and vectors byte-reproducible across runs/machines.

## What is NOT proven / not claimed

- No real Filecoin deal, USDFC transfer, or Filecoin Pay contract interaction — the
  service is a local simulator; deal IDs are `sim-…`.
- No WebAuthn/passkey signing yet.
- Vectors not yet validated against external JS/Rust/Go UCAN libraries.
- Payload encoding is canonical JSON, not UCAN DAG-CBOR; token IDs are SHA-256 hex,
  not CIDs. Interop alignment is milestone work.
- Performance: pure-BigInt secp256k1 recovery ~50–100 ms/signature (prototype-grade).
- Cumulative-spend ledger is in-memory and per-root; a production service needs durable,
  concurrency-safe accounting (noted, out of prototype scope).

## Reproduce

```bash
git clone https://github.com/agungvg/perisai-ucan && cd perisai-ucan
node src/cli.js
node --test "tests/*.test.js"
node scripts/gen-vectors.js && git diff --exit-code vectors/   # must be clean
```

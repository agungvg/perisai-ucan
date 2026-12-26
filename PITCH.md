# Pitch — Perisai UCAN (Filecoin PGF R&D RFP 3)

**One line:** UCAN delegations a wallet owner can actually read, sign, narrow, revoke —
and audit afterwards — prototyped end to end for the AI-agent storage-pay flow.

## The gap (RFP 3's own words, paraphrased)

Agents increasingly pay for storage and call contracts for users. Today that means a
private key or an unlimited approval. UCAN is the hardened alternative — capability-based,
attenuable, time-bound — but three gaps block mainstream use: (1) UCANs can't be signed as
readable EIP-712 typed data in wallets people already use, (2) the Receipt spec that proves
what an invocation did is unfinished, so agent actions can't be audited end to end, and
(3) JS/Rust/Go libraries drift without shared test vectors.

## What I built before asking for anything

A zero-dependency Node prototype that closes the loop locally with real cryptography:

- **EIP-712 varsig codec** — Delegation/Invocation typed-data schemas, pure-JS keccak-256,
  EIP-712 domain bound to Filecoin (chainId 314), secp256k1 RFC 6979 signing + ecrecover.
  The owner sees *issuer / audience / resource / ability / maxSpendMicroUSDFC / expiry*
  as readable wallet fields.
- **Attenuation enforced on every dimension** — spend cap, expiry, not-before, resource,
  ability, provider allowlist, byte limit. Widening any one invalidates the chain (tested).
- **Revocation** — issuer-signed; revoking the root kills all descendants.
- **Receipt loop** — invocation → chain + cumulative-spend + replay validation →
  service-signed, hash-chained receipt → independent audit that detects tampering,
  gaps, and reordering.
- **Deterministic interop vectors** — valid chain plus widened/forged/expired/revoked
  cases; regeneration byte-matches, ready to validate against other libraries.
- **Reference flow** — CLI + guest web demo: delegate 50 USDFC/7d → attenuate to
  5 USDFC/1d/one provider → pay 2 → overspend rejected → wrong provider rejected →
  revoke → everything rejected → audit passes. 19/19 tests.

## Why me

Solo builder (Agung Premana, Indonesia) with a security-research background: agent
guardrail work (Perisai/Guard), smart-contract and API bug bounty across multiple
platforms, and a run of shipped grant/hackathon prototypes with the same discipline —
real implementation first, honest gaps stated, reproducible evidence. This RFP sits
exactly on that seam: permission systems + adversarial testing of the edges
(widening, replay, forgery, revocation races) is the work I already do.

## The ask

**$32,000 USDC over ~4 months, 4 milestones** (cap is $100k; this is scoped to what one
builder can verifiably deliver). Detail in `GRANT-APPLICATION-DRAFT.md`:

1. EIP-712 varsig codec hardening + wallet interop — $8,000
2. Receipt spec draft + cross-library (JS/Rust/Go) vector validation — $9,000
3. WebAuthn/passkey varsig support — $7,000
4. Filecoin Pay testnet reference flow + security review pass — $8,000

## Honest gaps today

Storage service is simulated (no real deal/funds — labelled everywhere); WebAuthn not
yet implemented; vectors validated only against this implementation so far; canonical
JSON payload pending DAG-CBOR alignment; pure-BigInt secp256k1 is prototype-speed.
Each gap maps to a milestone above — nothing is claimed as done that isn't.

# Grant Application Draft — Filecoin PGF R&D RFP 3

> Status: DRAFT for Lyso's review/tap. Not submitted. Apply at app.filpgf.io, select RFP 3.
> Program facts (checked 2026-12-26): rolling applications, response within ~2 weeks,
> projects 3–6 months, generally capped at 100,000 USDC, milestone payments after
> identity verification + invoice. Source: filpgf.io R&D page + blog post.

## Title
Perisai UCAN: EIP-712 varsig codec, Receipt loop, and interop vectors for agent delegation

## RFP
RFP 3 — Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents

## Applicant
Agung Premana (Lyso) — solo builder, Indonesia. GitHub: github.com/agungvg.
Background: security research / bug bounty (smart contracts, APIs), agent-guardrail
tooling (Perisai/Guard), shipped grant & hackathon prototypes with reproducible evidence.

## Summary
Wallet owners should be able to give an AI agent a narrow, revocable permission —
"spend up to 50 USDFC on Filecoin storage for 7 days, these providers only" — sign it as
readable EIP-712 typed data in the wallet they already use, let the agent attenuate it
further, and afterwards audit signed Receipts of everything the agent did. I have built a
working zero-dependency prototype of exactly this loop (repo + live demo below) and am
requesting funding to harden it into spec-aligned, cross-library-validated deliverables:
EIP-712 varsig codec, Receipt specification draft, WebAuthn varsig support, interop test
vectors validated against JS/Rust/Go libraries, and a Filecoin Pay testnet reference flow.

## Existing work (verifiable today)
- Repo: https://github.com/agungvg/perisai-ucan (MIT, zero deps, Node ≥18)
- Live demo: https://agungvg.github.io/perisai-ucan/web/ (guest, no wallet)
- EIP-712 Delegation/Invocation schemas + keccak/EIP-712 hashing + secp256k1 RFC 6979
  sign/ecrecover, domain chainId 314.
- Ed25519 did:key agent identities; attenuation enforced on spend/expiry/resource/
  ability/provider allowlist/bytes; issuer-signed revocation.
- Invocation → validation (chain, cumulative spend, replay) → hash-chained signed
  Receipt → independent audit with tamper/reorder detection.
- Deterministic interop vectors (valid/widened/forged/expired/revoked), 19/19 tests.
- Honest limit: storage service is currently a local simulator — no real deal or funds.
  Testnet integration is Milestone 4, not claimed as done.

## Ask: $32,000 USDC, ~4 months, 4 milestones

### Milestone 1 — EIP-712 varsig codec hardening + wallet interop ($8,000, weeks 1–4)
- Align codec with varsig spec conventions; DAG-CBOR payload encoding option alongside
  canonical JSON; CID token identifiers.
- Verify signatures produced by mainstream wallets (eth_signTypedData_v4) against the
  codec; document the typed-data schemas as a reusable spec section.
- Performance pass on secp256k1 recovery (or optional native binding) with benchmarks.
- Deliverable: tagged release + interop report + updated vectors. Verify: test suite +
  wallet-produced signature fixtures in repo.

### Milestone 2 — Receipt specification draft + cross-library vectors ($9,000, weeks 5–8)
- Write Receipt spec draft (invocation binding, result, hash-chaining, audit rules,
  error/rejection receipts) suitable for upstream UCAN discussion.
- Expand vector suite (expiry edges, EIP-712/WebAuthn edge cases, deep chains,
  sibling-branch budgets) and validate against JS, Rust, and Go UCAN libraries;
  file issues/PRs for divergences found.
- Deliverable: spec draft in repo + vector suite + cross-library validation matrix.

### Milestone 3 — WebAuthn/passkey varsig support ($7,000, weeks 9–12)
- WebAuthn signer/verifier behind the same codec interface (ES256 passkeys),
  did:key encoding for P-256, browser demo with real passkey delegation.
- Vectors for WebAuthn edge cases (attestation formats, counter, origin binding).
- Deliverable: release + demo + vectors. Verify: passkey-signed chain in test fixtures.

### Milestone 4 — Filecoin Pay testnet reference flow + security pass ($8,000, weeks 13–16)
- Replace simulated service with Filecoin Pay on Calibration testnet: owner delegates
  USDFC storage-pay cap → agent invokes → real testnet payment → Receipt anchored to
  the transaction; audit tool verifies end to end.
- Adversarial security pass (widening, replay, revocation timing, sibling-branch
  double-spend, receipt forgery) with written report; fix findings.
- Deliverable: testnet tx links + audit report + final demo/video + handover docs.

## Out of scope (per RFP)
No production agent framework or wallet product; no new signature schemes beyond
EIP-712/WebAuthn; no on-chain UCAN verification or on-chain storage of delegations.

## Risks & mitigations
- Upstream spec ambiguity (Receipt/varsig): draft is written for discussion, divergences
  documented rather than silently forked.
- Cross-library gaps: validation matrix reports exact pass/fail per library; fixes via
  upstream issues where the bug is theirs.
- Testnet dependency (faucet/USDFC availability): flow is service-agnostic; if testnet
  rails block, deliverable falls back to a second simulated provider + documented blocker.

## Verification for reviewers
`node src/cli.js` (reference flow), `node --test "tests/*.test.js"` (19 tests),
`node scripts/gen-vectors.js` (vectors byte-match), live demo link above.
Each milestone payment requested only after its deliverable is public in the repo.

# Demo Script — Perisai UCAN (~90 seconds)

Live demo: https://agungvg.github.io/perisai-ucan/web/ · CLI: `node src/cli.js`

## 0:00 — Hook (hero)
"Never hand an agent your keys. Delegate a slice — revoke it in one stamp."
Point at the permission tree: Owner → AI Agent → Worker, seals shrinking as caps narrow.

## 0:10 — Delegate (click "1 · Sign delegation chain")
Owner signs a readable EIP-712 delegation: 50 USDFC cap, 7 days, two providers.
Agent attenuates to the worker: 5 USDFC, 1 day, one provider. Seals pop, links draw,
signature prefixes appear on the chain. Ledger shows real WebCrypto signatures verified
in-tab. Note: CLI version signs with EIP-712/secp256k1 (owner) + Ed25519 (agent).

## 0:30 — Pay inside the cap (click "2 · Worker pays 2 USDFC")
Accepted. Receipt issued, hash-chained (prev=∅ first time), cumulative 2/5 USDFC.
"Every action returns a signed Receipt — the audit trail UCAN is missing today."

## 0:45 — Overspend attempt (click "Try overspend +4")
Rejected with a shake: cumulative 6 > attenuated cap 5. The worker cannot widen what
the agent narrowed — same check the test suite runs on every dimension
(spend, expiry, resource, ability, allowlist, bytes).

## 1:00 — Revoke (click "Revoke root")
REVOKED stamp lands, chain greys out. Pay again → rejected: root revoked by issuer.
"One stamp kills the whole tree below it. No key rotation, no approval hunting."

## 1:15 — Proof + ask
Scroll to scope table: EIP-712 codec ✓, Receipt loop ✓, vectors ✓, WebAuthn and
cross-library validation = grant milestones. 19/19 tests, zero dependencies,
deterministic vectors. Ask: $32k USDC, 4 milestones, ~4 months.
Close on honest limit: "Storage service is simulated today — testnet Filecoin Pay
is milestone 4, and it's labelled simulated everywhere until then."

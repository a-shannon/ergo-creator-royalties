# Architecture & Security Invariants — Ergo Creator Royalties

## 1. `EnforcedRoyaltyEscrow` (`884 B`) — Self-Propagating NFT Royalty Covenant

On account-based blockchains, NFT royalties live in off-chain metadata or optional marketplace hooks, enabling zero-royalty marketplaces to cut creators out completely. On Ergo, eUTXO covenants solve this at consensus level:

- **Permanent Covenant Containment & Two-Sided Bounds:** Every spend branch enforces single-NFT-per-tx execution, non-identity keys (`ownerPk != identityPt`, `buyerPk != identityPt`), bounded `listPrice` (`0` or `(minTransferRoyalty, 1e17]`), bounded `royaltyBps ∈ [0, 10000]`, overflow-guarded `(totalSales, totalRoyaltiesPaid)`, and `OUTPUTS(0).propositionBytes == SELF.propositionBytes && OUTPUTS(0).tokens == SELF.tokens && OUTPUTS(0).value >= SELF.value`. The NFT (`tokens(0)`) can never be moved into a raw P2PK box to bypass future royalties.
- **Permissionless Instant Buy (`mode == 1L`, 0 seller sig):** When `listPrice > minTransferRoyalty`, any buyer or marketplace fills the listing by creating:
  - `OUTPUTS(0)`: continued covenant owned by `buyerPk` with `listPrice = 0L` (prevents instant re-purchase) and incremented `(totalSales, totalRoyaltiesPaid)`.
  - `OUTPUTS(1)`: `creatorPayHash` receiving `max(listPrice * royaltyBps / 10000, minTransferRoyalty)` with `R4 == SELF.id`.
  - `OUTPUTS(2)`: `sellerPayHash` receiving `listPrice - royaltyDue` with `R4 == SELF.id`.
- **Anti-Wash-Transfer Floor (`mode == 2L`):** Direct owner-signed transfers to a new `buyerPk != ownerPk` must still deliver `minTransferRoyalty` to `creatorPayHash` (`R4 == SELF.id`), defeating fake 0-ERG OTC bypasses.

---

## 2. `RecurringSubscriptionVault` (`649 B`) — Bounded-Exposure Pull Billing

Instead of signing dangerous `approve(MAX_UINT256)` allowances that expose an entire user wallet to a hacked merchant, a subscriber locks an explicit multi-period budget in an isolated box:

- **Strict Per-Period Rate Limit & Solo Self-Funded Pull (`mode == 0L`, 0 context vars, 0 subscriber sigs):** Enforces two-sided bounds (`1 <= periodBlocks <= 1,051,200`, `1,000,000 <= chargePerPeriod <= 1e15`, `0 <= maxPullFee < chargePerPeriod`, `0 <= nextChargeHeight <= Int.MaxValue`) and solo `INPUTS.size == 1 && OUTPUTS.size <= 3` (blocking Gate 7 capability-NFT co-spend hijacks). When `HEIGHT >= nextChargeHeight` and `paidPeriods < maxPeriods`, a merchant or keeper can collect **strictly one `chargePerPeriod`** (`R4 == SELF.id`) while advancing `nextChargeHeight += periodBlocks` and `paidPeriods += 1L`.
- **Surplus-Safe Final Month Closure:** If `remaining = SELF.value - chargePerPeriod >= minCarrierErg` OR `SELF.tokens.size > 0`, the vault **MUST** continue in `OUTPUTS(0)` preserving all unbilled surplus ERG and tokens (even once `paidPeriods == maxPeriods`, preventing final-period surplus theft while blocking any further pulls). Only when `remaining < minCarrierErg && SELF.tokens.size == 0` does the vault close cleanly in `OUTPUTS(0)` with zero stranded dust.
- **Unconditional Instant Cancellation (`mode == 1L`):** `subscriberPk != identityPt && proveDlog(subscriberPk)` lets the subscriber reclaim 100% of remaining unbilled ERG & tokens at any block height regardless of period parameters.

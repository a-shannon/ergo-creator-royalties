# Architecture & Security Invariants — Ergo Creator Royalties

## 1. `EnforcedRoyaltyEscrow` (`695 B`) — Self-Propagating NFT Royalty Covenant

On account-based blockchains, NFT royalties live in off-chain metadata or optional marketplace hooks, enabling zero-royalty marketplaces to cut creators out completely. On Ergo, eUTXO covenants solve this at consensus level:

- **Permanent Covenant Containment:** Every spend branch enforces `OUTPUTS(0).propositionBytes == SELF.propositionBytes && OUTPUTS(0).tokens == SELF.tokens && OUTPUTS(0).value >= SELF.value`. The NFT (`tokens(0)`) can never be moved into a raw P2PK box to bypass future royalties.
- **Permissionless Instant Buy (`mode == 1L`, 0 seller sig):** When `listPrice > 0L`, any buyer or marketplace fills the listing by creating:
  - `OUTPUTS(0)`: continued covenant owned by `buyerPk` with `listPrice = 0L` (prevents instant re-purchase) and incremented `(totalSales, totalRoyaltiesPaid)`.
  - `OUTPUTS(1)`: `creatorPayHash` receiving `max(listPrice * royaltyBps / 10000, minTransferRoyalty)` with `R4 == SELF.id`.
  - `OUTPUTS(2)`: `sellerPayHash` receiving `listPrice - royaltyDue` with `R4 == SELF.id`.
- **Anti-Wash-Transfer Floor (`mode == 2L`):** Direct owner-signed transfers to a new `buyerPk != ownerPk` must still deliver `minTransferRoyalty` to `creatorPayHash` (`R4 == SELF.id`), defeating fake 0-ERG OTC bypasses.

---

## 2. `RecurringSubscriptionVault` (`400 B`) — Bounded-Exposure Pull Billing

Instead of signing dangerous `approve(MAX_UINT256)` allowances that expose an entire user wallet to a hacked merchant, a subscriber locks an explicit multi-period budget in an isolated box:

- **Strict Per-Period Rate Limit (`mode == 0L`, 0 context vars, 0 subscriber sigs):** When `HEIGHT >= nextChargeHeight` and `paidPeriods < maxPeriods`, a merchant or keeper can collect **strictly one `chargePerPeriod`** (`OUTPUTS(1)` with `merchantPayHash` and `R4 == SELF.id`) while advancing `nextChargeHeight += periodBlocks` and `paidPeriods += 1L`. Pulling 1 block early or attempting to drain 2 periods in one transaction fails consensus validation.
- **Zero-Dust Final Month Closure:** When the final pre-funded period leaves `SELF.value - chargePerPeriod < minCarrierErg` (or `paidPeriods + 1 == maxPeriods`), the vault pays the final period directly to `OUTPUTS(0)` and closes cleanly with zero stranded dust.
- **Unconditional Instant Cancellation (`mode == 1L`):** `proveDlog(subscriberPk)` lets the subscriber reclaim 100% of remaining unbilled ERG at any block height.

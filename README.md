# Ergo Creator Royalties — Unbypassable NFT Covenant & Safe Pull Subscriptions (Sigma v6)

[![CI](https://github.com/a-shannon/ergo-creator-royalties/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-creator-royalties/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Live Interactive Lab:** [https://a-shannon.github.io/ergo-creator-royalties/](https://a-shannon.github.io/ergo-creator-royalties/)

Two real-world creator-economy primitives built natively on **Ergo Sigma v6 (`treeVersion = 3`)**:
1. **`EnforcedRoyaltyEscrow` (`695 B`)** — A **self-propagating NFT royalty covenant** that permanently binds the NFT (`tokens(0)`) inside the royalty script across every sale and transfer. No zero-royalty marketplace can strip the covenant or skim even 1 nanoERG from the creator's `5%` royalty, and direct P2P transfers enforce a minimum floor royalty (`0.1 ERG`) defeating zero-price wash evasion!
2. **`RecurringSubscriptionVault` (`400 B`)** — Safe **pull-based Web3 SaaS / newsletter / API subscriptions** with **zero unlimited wallet approvals**. Subscribers lock a bounded ERG budget in a dedicated vault box; merchants pull strictly 1 period on schedule with 0 subscriber signatures, while subscribers can cancel at any block to immediately reclaim 100% of unbilled ERG.

Both reference contracts are verified **100% byte-for-byte** against the official Ergo v6 reference node (`ergo-6.0.3.jar`).

---

## Measured Benchmarks (`sigma-state 6.0.3` / `ergo-6.0.3.jar`)

| Contract | Action | ErgoTree Size | Measured Execution Cost (1M Block Limit) |
| :--- | :--- | :---: | :--- |
| **`EnforcedRoyaltyEscrow`** | Owner List / Price Update (`proveDlog(ownerPk)`) | **695 B** | **709** (`0.07%`) |
| **`EnforcedRoyaltyEscrow`** | Permissionless Sale + 5% Creator Royalty | **695 B** | **419** (`0.04%`, **0 B proof / 0 seller sig!**) |
| **`EnforcedRoyaltyEscrow`** | Direct P2P Transfer (`0.1 ERG` floor royalty) | **695 B** | **777** (`0.08%`) |
| **`RecurringSubscriptionVault`** | Scheduled Merchant Pull (1 period, 0 vars / 0 sigs) | **400 B** | **237** (`0.02%`, **0 B proof!**) |
| **`RecurringSubscriptionVault`** | Instant Subscriber Cancel (reclaim 100% unbilled) | **400 B** | **489** (`0.05%`) |
| **`RecurringSubscriptionVault`** | Final Pre-Funded Month Clean Vault Closure | **400 B** | **156** (`0.02%`, **0 B proof!**) |

---

## Quick Start

```bash
sbt "test" "run demo"
sbt "run node-parity http://127.0.0.1:9052"
```

See [DESIGN.md](DESIGN.md) for the self-propagating covenant invariants and pull-subscription isolation guarantees.

---

## Scope & Disclaimer

Open-source MIT reference implementation, executable `sigma-state 6.0.3` test suite, and educational simulator — not externally audited or deployed with live mainnet funds.

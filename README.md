# Ergo Creator Royalties — Unbypassable NFT Covenant & Safe Pull Subscriptions (Sigma v6)

[![CI](https://github.com/a-shannon/ergo-creator-royalties/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-creator-royalties/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Live Interactive Lab:** [https://a-shannon.github.io/ergo-creator-royalties/](https://a-shannon.github.io/ergo-creator-royalties/)

Two real-world creator-economy primitives built natively on **Ergo Sigma v6 (`treeVersion = 3`)** and hardened against all **8 Pre-Release Empirical Security Gates**:
1. **`EnforcedRoyaltyEscrow` (`884 B`)** — A **self-propagating NFT royalty covenant** that permanently binds the NFT (`tokens(0)`) inside the royalty script across every sale and transfer with single-NFT-per-tx execution, non-identity owner/buyer guards, and two-sided price/royalty/counter bounds. No zero-royalty marketplace can strip the covenant or skim even 1 nanoERG from the creator's `5%` royalty, and direct P2P transfers enforce a minimum floor royalty (`0.1 ERG`) defeating zero-price wash evasion!
2. **`RecurringSubscriptionVault` (`649 B`)** — Safe **pull-based Web3 SaaS / newsletter / API subscriptions** with **zero unlimited wallet approvals**. Subscribers lock a bounded ERG budget in a dedicated vault box; merchants pull strictly 1 period on schedule via solo self-funded `INPUTS.size == 1 && OUTPUTS.size <= 3` with 0 subscriber signatures, preserving 100% of unbilled surplus ERG and tokens even after `maxPeriods` is reached, while subscribers can cancel at any block to immediately reclaim 100% of unbilled ERG.

---

## Measured Benchmarks (`sigma-state 6.0.3`, 8-Gate Hardened)

| Contract | Action | ErgoTree / Worst-Case `ErgoBox` | Measured Execution Cost (1M Block Limit) |
| :--- | :--- | :---: | :--- |
| **`EnforcedRoyaltyEscrow`** | Owner List / Price Update (`proveDlog(ownerPk)`) | **884 B** / **1,046 B** (`<= 4,096 B`) | **783** (`0.08%`) |
| **`EnforcedRoyaltyEscrow`** | Permissionless Sale + 5% Creator Royalty | **884 B** / **1,046 B** | **495** (`0.05%`, **0 B proof / 0 seller sig!**) |
| **`EnforcedRoyaltyEscrow`** | Direct P2P Transfer (`0.1 ERG` floor royalty) | **884 B** / **1,046 B** | **847** (`0.08%`) |
| **`RecurringSubscriptionVault`** | Scheduled Solo Merchant Pull (`INPUTS.size == 1`, 0 vars / 0 sigs) | **649 B** / **817 B** (`<= 4,096 B`) | **480** (`0.05%`, **0 B proof!**) |
| **`RecurringSubscriptionVault`** | Instant Subscriber Cancel (reclaim 100% unbilled) | **649 B** / **817 B** | **644** (`0.06%`) |
| **`RecurringSubscriptionVault`** | Final Pre-Funded Month Clean Vault Closure | **649 B** / **817 B** | **381** (`0.04%`, **0 B proof!**) |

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

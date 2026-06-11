# PEPFOLD onchain — Anchor program

Single Anchor program that anchors PEPFOLD's offchain pipeline to
Solana. Defined per `PHASES.md` Track 2.

Phase B (this commit) ships:
- All five PDA schemas defined upfront (`GlobalConfig`, `AgentProfile`,
  `RunState`, `RewardVault`, `CreatorClaim`). Phases C/D extend the
  program in place rather than redeploying.
- Two instructions used in Phase B:
  - `initialize` — one-time write of `GlobalConfig` (sets the
    attestation authority).
  - `record_attestation` — writes a `RunState` PDA committing the
    `sequence_sha256`, `report_sha256`, and `run_id` from
    `analysis_audit` onchain. The worker calls this after every fold.

Phase C/D instructions (`create_agent_profile`, `record_run_usage`,
`distribute_rewards`, `claim_rewards`) are **not** yet implemented.
The relevant account structs are defined so a future deploy doesn't
have to migrate state.

## Layout

```
contracts/
├── Anchor.toml             # workspace + cluster + program IDs
├── Cargo.toml              # cargo workspace
├── package.json            # for `anchor` CLI conventions
├── tsconfig.json
├── programs/
│   └── pepfold-attest/
│       ├── Cargo.toml
│       └── src/
│           └── lib.rs      # all account structs + instructions
└── tests/
    └── pepfold-attest.ts   # Phase B integration test
```

## Build + deploy

```bash
cd contracts
anchor build
anchor deploy --provider.cluster devnet

# After first deploy, run the initializer (sets GlobalConfig). The
# Python script does this idempotently so it's safe to re-run.
python ../scripts/init_attestation.py --cluster devnet
```

Set the env vars listed in `DEPLOYMENT.md §10` on Railway + Vercel
once the program is live. Until then, the worker no-ops the
attestation call (it logs `attestation disabled` and keeps the rest of
the pipeline working).

## Account schemas

All accounts use Anchor PDA seeds for deterministic addressing.

| Account | Seeds | Phase used | Purpose |
|---|---|---|---|
| `GlobalConfig` | `["config"]` | B | singleton — holds attestation_authority pubkey, schema version, run_count |
| `AgentProfile` | `["agent", creator, name]` | C | user-created synthetic agent metadata hash + URI |
| `RunState` | `["run", run_id]` | B | one per fold; commits sequence + report hashes to chain |
| `RewardVault` | `["vault", agent_profile]` | C | per-agent SOL/points balance |
| `CreatorClaim` | `["claim", agent_profile, period]` | C | per-period claim record |

## Hard rules

- This program **does not mint or distribute any SPL token**. `PEPFOLD.md` §7 forbids it. Phase C rewards (when implemented) will start as SOL or non-token points until owner sign-off on a token.
- No NFT minting. Anywhere.
- The program is **upgradeable** for now (Anchor default). Set the upgrade authority to a multisig before mainnet.

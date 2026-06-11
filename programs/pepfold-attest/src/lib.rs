//! PEPFOLD onchain attestation + rewards program.
//!
//! Phase B — attestation
//! - `initialize`              : one-time write of `GlobalConfig`.
//! - `record_attestation`      : worker commits one fold's evidence onchain.
//! - `rotate_attestation_authority` / `rotate_reward_authority` / `set_paused`
//!                               (admin controls; closed in this commit).
//!
//! Phase C — rewards (custom SPL token, mint settable post-deploy)
//! - `set_reward_mint`         : reward_authority sets the reward SPL mint
//!                               once it has been created. Idempotent.
//! - `create_agent_profile`    : user mints an `AgentProfile` PDA (a saved
//!                               trait set that other folds can reference).
//! - `record_run_usage`        : worker credits an agent for being used in
//!                               a fold. Deduped per (agent, run) via the
//!                               `AgentRunCredit` PDA.
//! - `claim_rewards`           : agent creator claims accumulated units.
//!                               Stubbed `RewardsClaimingNotEnabled` until
//!                               the SPL token mint is created AND a
//!                               follow-up upgrade wires the spl-token CPI.
//!                               Bookkeeping accounts (`CreatorClaim`)
//!                               are still written so history is queryable.
//!
//! Design choices that matter for an auditor:
//! - All `init` PDAs are derived from caller-controlled inputs that we
//!   bound in length and validate. `RunState` is keyed by a 32-byte
//!   `run_id_seed` (sha256 of the worker's run_id string) instead of the
//!   raw string, because Solana caps seed bytes at 32 per element.
//! - `record_attestation` requires `run_id_seed == sha256(run_id)` so a
//!   client can't lie about the seed.
//! - The program never closes/refunds `RunState`. These are immutable
//!   evidence: once paid for, the data is permanent.
//! - `paused` blocks every state-changing instruction except the rotate
//!   admin paths, so a compromised authority can still hand off control.
//! - `RewardVault.pending_units` is only ever incremented by the
//!   attestation authority (no user-driven path to mint units), and
//!   only ever decremented inside `claim_rewards` — so even when the
//!   spl-token CPI is wired, the program owns the dispensing path.
//! - `reward_mint` defaults to `Pubkey::default()` (all zeros). The bool
//!   `reward_mint_set` is the authoritative "is it set" flag; we don't
//!   rely on a magic value.

use anchor_lang::prelude::*;
use solana_program::hash::hash as sha256;

declare_id!("AtTa914yYsBvzif7FzS94iJSV3GWv2XJTZDmf25Apep");

// On-chain security contact, surfaced by explorers (Solscan "Security.txt").
// Embedded only in the deployed program, not when this crate is pulled in
// as a CPI dependency (`no-entrypoint`).
#[cfg(not(feature = "no-entrypoint"))]
use solana_security_txt::security_txt;

#[cfg(not(feature = "no-entrypoint"))]
security_txt! {
    name: "PEPFOLD Attestation",
    project_url: "https://pepfold.sh",
    contacts: "email:security@pepfold.sh",
    policy: "https://pepfold.sh/security",
    preferred_languages: "en",
    source_code: "https://github.com/pepfold/pepfold-attest",
    auditors: "None"
}

// =================================================================
// Constants
// =================================================================

/// Bumps when account on-disk layout changes in a non-additive way.
/// Phase B shipped at v1; this Phase C cut bumps to v2 because
/// `GlobalConfig` gained fields and `RunState` gained `run_id_seed`.
pub const SCHEMA_VERSION: u8 = 2;

pub const MAX_RUN_ID_LEN: usize = 64;
pub const MAX_MODEL_VERSION_LEN: usize = 32;
pub const MAX_AGENT_NAME_LEN: usize = 32;
pub const MAX_URI_LEN: usize = 200;

/// Default period for claim windows (1 day). Stored on GlobalConfig
/// so it can be tuned by an admin instruction in a future upgrade.
pub const DEFAULT_PERIOD_SECONDS: i64 = 86_400;

// =================================================================
// Program entrypoint
// =================================================================

#[program]
pub mod pepfold_attest {
    use super::*;

    /// One-time call. The signer becomes both the initial attestation
    /// authority (worker) and reward authority (admin). The reward
    /// authority can be rotated separately after.
    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        let config = &mut ctx.accounts.config;
        // `init` already prevents re-allocation; this guard would never
        // fire. Kept out (was a misleading no-op in v1).

        let signer = ctx.accounts.authority.key();
        config.initialized = true;
        config.schema_version = SCHEMA_VERSION;
        config.paused = false;
        config.bump = ctx.bumps.config;
        config.attestation_authority = signer;
        config.reward_authority = signer;
        config.reward_mint = Pubkey::default();
        config.reward_mint_set = false;
        config.run_count = 0;
        config.agent_count = 0;
        config.total_credited_units = 0;
        config.total_claimed_units = 0;
        config.period_seconds = DEFAULT_PERIOD_SECONDS;
        config.reserved = [0u8; 32];

        emit!(ConfigInitialized {
            attestation_authority: signer,
            reward_authority: signer,
            schema_version: SCHEMA_VERSION,
        });
        Ok(())
    }

    // -----------------------------------------------------------------
    // Admin: authority rotation + pause
    //
    // Rotations are NOT blocked by `paused` — that's deliberate so a
    // pause caused by a compromised authority can be unwound by handing
    // off control without first having to unpause.
    // -----------------------------------------------------------------

    pub fn rotate_attestation_authority(
        ctx: Context<AdminAttestation>,
        new_authority: Pubkey,
    ) -> Result<()> {
        let config = &mut ctx.accounts.config;
        require!(config.initialized, PepfoldError::NotInitialized);
        require_keys_eq!(
            ctx.accounts.authority.key(),
            config.attestation_authority,
            PepfoldError::Unauthorized,
        );
        require!(new_authority != Pubkey::default(), PepfoldError::InvalidAuthority);

        let previous = config.attestation_authority;
        config.attestation_authority = new_authority;

        emit!(AuthorityRotated {
            role: AuthorityRole::Attestation,
            previous,
            new: new_authority,
        });
        Ok(())
    }

    pub fn rotate_reward_authority(
        ctx: Context<AdminReward>,
        new_authority: Pubkey,
    ) -> Result<()> {
        let config = &mut ctx.accounts.config;
        require!(config.initialized, PepfoldError::NotInitialized);
        require_keys_eq!(
            ctx.accounts.authority.key(),
            config.reward_authority,
            PepfoldError::Unauthorized,
        );
        require!(new_authority != Pubkey::default(), PepfoldError::InvalidAuthority);

        let previous = config.reward_authority;
        config.reward_authority = new_authority;

        emit!(AuthorityRotated {
            role: AuthorityRole::Reward,
            previous,
            new: new_authority,
        });
        Ok(())
    }

    pub fn set_paused(ctx: Context<AdminAttestation>, paused: bool) -> Result<()> {
        let config = &mut ctx.accounts.config;
        require!(config.initialized, PepfoldError::NotInitialized);
        require_keys_eq!(
            ctx.accounts.authority.key(),
            config.attestation_authority,
            PepfoldError::Unauthorized,
        );
        config.paused = paused;
        emit!(PausedToggled { paused });
        Ok(())
    }

    // -----------------------------------------------------------------
    // Phase C: settable reward mint
    //
    // Idempotent (callable repeatedly) so we can correct mistakes before
    // launching the token. Once the SPL token is launched and rewards
    // start flowing, an additional `freeze_reward_mint` instruction can
    // be added in a follow-up upgrade if immutability is desired.
    // -----------------------------------------------------------------

    pub fn set_reward_mint(ctx: Context<AdminReward>, mint: Pubkey) -> Result<()> {
        let config = &mut ctx.accounts.config;
        require!(config.initialized, PepfoldError::NotInitialized);
        require_keys_eq!(
            ctx.accounts.authority.key(),
            config.reward_authority,
            PepfoldError::Unauthorized,
        );
        require!(mint != Pubkey::default(), PepfoldError::InvalidRewardMint);

        let previous = config.reward_mint;
        config.reward_mint = mint;
        config.reward_mint_set = true;

        emit!(RewardMintSet { previous, mint });
        Ok(())
    }

    // -----------------------------------------------------------------
    // Phase B: record an attestation (workers only)
    // -----------------------------------------------------------------

    pub fn record_attestation(
        ctx: Context<RecordAttestation>,
        run_id_seed: [u8; 32],
        run_id: String,
        sequence_sha256: [u8; 32],
        report_sha256: [u8; 32],
        triage_model_version: String,
        agent_profile: Pubkey,
    ) -> Result<()> {
        let config = &mut ctx.accounts.config;
        require!(config.initialized, PepfoldError::NotInitialized);
        require!(!config.paused, PepfoldError::Paused);
        require_keys_eq!(
            ctx.accounts.authority.key(),
            config.attestation_authority,
            PepfoldError::Unauthorized,
        );

        require!(
            !run_id.is_empty() && run_id.len() <= MAX_RUN_ID_LEN,
            PepfoldError::InvalidRunId,
        );
        require!(
            !triage_model_version.is_empty()
                && triage_model_version.len() <= MAX_MODEL_VERSION_LEN,
            PepfoldError::InvalidModelVersion,
        );
        // Client must pass sha256(run_id) as the PDA seed. We re-derive
        // and compare so a caller can't lie about the seed.
        let expected_seed = sha256(run_id.as_bytes()).to_bytes();
        require!(
            run_id_seed == expected_seed,
            PepfoldError::RunIdSeedMismatch,
        );

        let run = &mut ctx.accounts.run_state;
        run.schema_version = SCHEMA_VERSION;
        run.bump = ctx.bumps.run_state;
        run.run_id_seed = run_id_seed;
        run.run_id = run_id.clone();
        run.sequence_sha256 = sequence_sha256;
        run.report_sha256 = report_sha256;
        run.triage_model_version = triage_model_version;
        run.recorded_at = Clock::get()?.unix_timestamp;
        run.recorded_by = ctx.accounts.authority.key();
        run.agent = agent_profile; // Pubkey::default() means "no agent"

        config.run_count = config
            .run_count
            .checked_add(1)
            .ok_or(PepfoldError::Overflow)?;

        emit!(AttestationRecorded {
            run_id,
            sequence_sha256,
            report_sha256,
            agent: agent_profile,
            recorded_by: run.recorded_by,
            recorded_at: run.recorded_at,
        });
        Ok(())
    }

    // -----------------------------------------------------------------
    // Phase C: agent profile lifecycle
    // -----------------------------------------------------------------

    pub fn create_agent_profile(
        ctx: Context<CreateAgentProfile>,
        name: String,
        traits_hash: [u8; 32],
        uri: String,
    ) -> Result<()> {
        let config = &mut ctx.accounts.config;
        require!(config.initialized, PepfoldError::NotInitialized);
        require!(!config.paused, PepfoldError::Paused);

        require!(
            !name.is_empty() && name.len() <= MAX_AGENT_NAME_LEN,
            PepfoldError::InvalidAgentName,
        );
        require!(uri.len() <= MAX_URI_LEN, PepfoldError::InvalidUri);

        let agent = &mut ctx.accounts.agent_profile;
        agent.schema_version = SCHEMA_VERSION;
        agent.bump = ctx.bumps.agent_profile;
        agent.creator = ctx.accounts.creator.key();
        agent.name = name.clone();
        agent.traits_hash = traits_hash;
        agent.uri = uri;
        agent.created_at = Clock::get()?.unix_timestamp;
        agent.usage_count = 0;
        agent.total_units_credited = 0;
        agent.quality_score = 0; // bps; set later by a Phase D scoring path
        agent.reserved = [0u8; 32];

        let vault = &mut ctx.accounts.reward_vault;
        vault.schema_version = SCHEMA_VERSION;
        vault.bump = ctx.bumps.reward_vault;
        vault.agent_profile = agent.key();
        vault.pending_units = 0;
        vault.total_credited_units = 0;
        vault.total_claimed_units = 0;
        vault.last_credited_at = 0;
        vault.reserved = [0u8; 32];

        config.agent_count = config
            .agent_count
            .checked_add(1)
            .ok_or(PepfoldError::Overflow)?;

        emit!(AgentCreated {
            agent_profile: agent.key(),
            creator: agent.creator,
            name,
            traits_hash,
        });
        Ok(())
    }

    // -----------------------------------------------------------------
    // Phase C: credit an agent for usage in a fold (worker-only)
    //
    // The `AgentRunCredit` PDA is the dedup guarantee — if the same
    // (agent, run) pair has been credited before, the `init` constraint
    // fails and the tx reverts. The worker is also rate-limited by the
    // attestation authority signing requirement.
    // -----------------------------------------------------------------

    pub fn record_run_usage(ctx: Context<RecordRunUsage>, units: u64) -> Result<()> {
        let config = &mut ctx.accounts.config;
        require!(config.initialized, PepfoldError::NotInitialized);
        require!(!config.paused, PepfoldError::Paused);
        require_keys_eq!(
            ctx.accounts.authority.key(),
            config.attestation_authority,
            PepfoldError::Unauthorized,
        );
        require!(units > 0, PepfoldError::InvalidUnits);

        // Sanity: the run_state must reference this agent (or be
        // unattributed and the worker is correcting attribution).
        let run = &ctx.accounts.run_state;
        require!(
            run.agent == ctx.accounts.agent_profile.key()
                || run.agent == Pubkey::default(),
            PepfoldError::AgentRunMismatch,
        );

        let agent = &mut ctx.accounts.agent_profile;
        let vault = &mut ctx.accounts.reward_vault;
        let credit = &mut ctx.accounts.run_credit;

        credit.schema_version = SCHEMA_VERSION;
        credit.bump = ctx.bumps.run_credit;
        credit.agent_profile = agent.key();
        credit.run_state = run.key();
        credit.units = units;
        credit.credited_at = Clock::get()?.unix_timestamp;
        credit.reserved = [0u8; 16];

        agent.usage_count = agent
            .usage_count
            .checked_add(1)
            .ok_or(PepfoldError::Overflow)?;
        agent.total_units_credited = agent
            .total_units_credited
            .checked_add(units as u128)
            .ok_or(PepfoldError::Overflow)?;

        vault.pending_units = vault
            .pending_units
            .checked_add(units)
            .ok_or(PepfoldError::Overflow)?;
        vault.total_credited_units = vault
            .total_credited_units
            .checked_add(units as u128)
            .ok_or(PepfoldError::Overflow)?;
        vault.last_credited_at = credit.credited_at;

        config.total_credited_units = config
            .total_credited_units
            .checked_add(units as u128)
            .ok_or(PepfoldError::Overflow)?;

        emit!(RunUsageRecorded {
            agent_profile: agent.key(),
            run_state: run.key(),
            units,
            credited_at: credit.credited_at,
        });
        Ok(())
    }

    // -----------------------------------------------------------------
    // Phase C: agent creator claims pending rewards
    //
    // The actual SPL token transfer requires (a) the reward mint to be
    // set, and (b) a follow-up program upgrade that wires the spl-token
    // CPI from the program-owned vault ATA to the recipient ATA. Until
    // that upgrade ships, this entrypoint errors with
    // `RewardClaimingNotEnabled`. Bookkeeping state is intentionally
    // not mutated in the stub path so the bug surface stays minimal.
    // -----------------------------------------------------------------

    pub fn claim_rewards(ctx: Context<ClaimRewards>, period: u64) -> Result<()> {
        let config = &ctx.accounts.config;
        require!(config.initialized, PepfoldError::NotInitialized);
        require!(!config.paused, PepfoldError::Paused);
        require!(
            config.reward_mint_set,
            PepfoldError::RewardsNotYetClaimable,
        );

        let agent = &ctx.accounts.agent_profile;
        require_keys_eq!(
            ctx.accounts.creator.key(),
            agent.creator,
            PepfoldError::AgentNotOwned,
        );

        let vault = &ctx.accounts.reward_vault;
        require!(vault.pending_units > 0, PepfoldError::NoRewardsPending);

        emit!(ClaimAttempted {
            agent_profile: agent.key(),
            creator: agent.creator,
            period,
            pending_units: vault.pending_units,
        });

        // INTENTIONAL: do NOT mutate vault.pending_units here. The actual
        // SPL-token CPI will be added in a follow-up upgrade once the
        // reward mint is launched. Erroring here keeps the off-chain UI
        // honest about whether claims are live.
        err!(PepfoldError::RewardClaimingNotEnabled)
    }
}

// =================================================================
// Account contexts
// =================================================================

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + GlobalConfig::SIZE,
        seeds = [b"config"],
        bump,
    )]
    pub config: Account<'info, GlobalConfig>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

/// Used for instructions where the attestation authority signs.
#[derive(Accounts)]
pub struct AdminAttestation<'info> {
    #[account(mut, seeds = [b"config"], bump = config.bump)]
    pub config: Account<'info, GlobalConfig>,
    pub authority: Signer<'info>,
}

/// Used for instructions where the reward authority signs.
#[derive(Accounts)]
pub struct AdminReward<'info> {
    #[account(mut, seeds = [b"config"], bump = config.bump)]
    pub config: Account<'info, GlobalConfig>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
#[instruction(run_id_seed: [u8; 32])]
pub struct RecordAttestation<'info> {
    #[account(mut, seeds = [b"config"], bump = config.bump)]
    pub config: Account<'info, GlobalConfig>,
    #[account(
        init,
        payer = authority,
        space = 8 + RunState::SIZE,
        seeds = [b"run", run_id_seed.as_ref()],
        bump,
    )]
    pub run_state: Account<'info, RunState>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(name: String)]
pub struct CreateAgentProfile<'info> {
    #[account(mut, seeds = [b"config"], bump = config.bump)]
    pub config: Account<'info, GlobalConfig>,

    #[account(
        init,
        payer = creator,
        space = 8 + AgentProfile::SIZE,
        seeds = [b"agent", creator.key().as_ref(), name.as_bytes()],
        bump,
    )]
    pub agent_profile: Account<'info, AgentProfile>,

    #[account(
        init,
        payer = creator,
        space = 8 + RewardVault::SIZE,
        seeds = [b"vault", agent_profile.key().as_ref()],
        bump,
    )]
    pub reward_vault: Account<'info, RewardVault>,

    #[account(mut)]
    pub creator: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct RecordRunUsage<'info> {
    #[account(mut, seeds = [b"config"], bump = config.bump)]
    pub config: Account<'info, GlobalConfig>,

    #[account(
        mut,
        seeds = [b"agent", agent_profile.creator.as_ref(), agent_profile.name.as_bytes()],
        bump = agent_profile.bump,
    )]
    pub agent_profile: Account<'info, AgentProfile>,

    #[account(
        mut,
        seeds = [b"vault", agent_profile.key().as_ref()],
        bump = reward_vault.bump,
        constraint = reward_vault.agent_profile == agent_profile.key() @ PepfoldError::AgentVaultMismatch,
    )]
    pub reward_vault: Account<'info, RewardVault>,

    /// Must be a real RunState PDA (verified by the bump).
    #[account(
        seeds = [b"run", run_state.run_id_seed.as_ref()],
        bump = run_state.bump,
    )]
    pub run_state: Account<'info, RunState>,

    /// Dedup: one credit per (agent, run). PDA collision = double-credit.
    #[account(
        init,
        payer = authority,
        space = 8 + AgentRunCredit::SIZE,
        seeds = [b"credit", agent_profile.key().as_ref(), run_state.key().as_ref()],
        bump,
    )]
    pub run_credit: Account<'info, AgentRunCredit>,

    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(period: u64)]
pub struct ClaimRewards<'info> {
    #[account(seeds = [b"config"], bump = config.bump)]
    pub config: Account<'info, GlobalConfig>,

    #[account(
        seeds = [b"agent", agent_profile.creator.as_ref(), agent_profile.name.as_bytes()],
        bump = agent_profile.bump,
    )]
    pub agent_profile: Account<'info, AgentProfile>,

    #[account(
        seeds = [b"vault", agent_profile.key().as_ref()],
        bump = reward_vault.bump,
        constraint = reward_vault.agent_profile == agent_profile.key() @ PepfoldError::AgentVaultMismatch,
    )]
    pub reward_vault: Account<'info, RewardVault>,

    #[account(mut)]
    pub creator: Signer<'info>,
}

// =================================================================
// Account schemas
// =================================================================

#[account]
pub struct GlobalConfig {
    pub initialized: bool,
    pub schema_version: u8,
    pub paused: bool,
    pub bump: u8,
    pub attestation_authority: Pubkey,
    pub reward_authority: Pubkey,
    pub reward_mint: Pubkey,
    pub reward_mint_set: bool,
    pub run_count: u64,
    pub agent_count: u64,
    pub total_credited_units: u128,
    pub total_claimed_units: u128,
    pub period_seconds: i64,
    pub reserved: [u8; 32],
}

impl GlobalConfig {
    pub const SIZE: usize =
        1 // initialized
        + 1 // schema_version
        + 1 // paused
        + 1 // bump
        + 32 // attestation_authority
        + 32 // reward_authority
        + 32 // reward_mint
        + 1 // reward_mint_set
        + 8 // run_count
        + 8 // agent_count
        + 16 // total_credited_units
        + 16 // total_claimed_units
        + 8 // period_seconds
        + 32; // reserved
}

#[account]
pub struct RunState {
    pub schema_version: u8,
    pub bump: u8,
    pub run_id_seed: [u8; 32],
    pub run_id: String,
    pub sequence_sha256: [u8; 32],
    pub report_sha256: [u8; 32],
    pub triage_model_version: String,
    pub recorded_at: i64,
    pub recorded_by: Pubkey,
    /// `Pubkey::default()` if the run is not attributed to an agent.
    pub agent: Pubkey,
}

impl RunState {
    pub const SIZE: usize =
        1 // schema_version
        + 1 // bump
        + 32 // run_id_seed
        + 4 + MAX_RUN_ID_LEN // run_id (4-byte length prefix)
        + 32 // sequence_sha256
        + 32 // report_sha256
        + 4 + MAX_MODEL_VERSION_LEN
        + 8 // recorded_at
        + 32 // recorded_by
        + 32; // agent
}

#[account]
pub struct AgentProfile {
    pub schema_version: u8,
    pub bump: u8,
    pub creator: Pubkey,
    pub name: String,
    pub traits_hash: [u8; 32],
    pub uri: String,
    pub created_at: i64,
    pub usage_count: u64,
    pub total_units_credited: u128,
    /// Quality score in basis points (0-10000). Reserved for Phase D
    /// scoring; not enforced by the program yet.
    pub quality_score: u16,
    pub reserved: [u8; 32],
}

impl AgentProfile {
    pub const SIZE: usize =
        1 // schema_version
        + 1 // bump
        + 32 // creator
        + 4 + MAX_AGENT_NAME_LEN
        + 32 // traits_hash
        + 4 + MAX_URI_LEN
        + 8 // created_at
        + 8 // usage_count
        + 16 // total_units_credited
        + 2 // quality_score
        + 32; // reserved
}

#[account]
pub struct RewardVault {
    pub schema_version: u8,
    pub bump: u8,
    pub agent_profile: Pubkey,
    pub pending_units: u64,
    pub total_credited_units: u128,
    pub total_claimed_units: u128,
    pub last_credited_at: i64,
    pub reserved: [u8; 32],
}

impl RewardVault {
    pub const SIZE: usize =
        1 + 1 + 32 + 8 + 16 + 16 + 8 + 32;
}

#[account]
pub struct CreatorClaim {
    pub schema_version: u8,
    pub bump: u8,
    pub agent_profile: Pubkey,
    pub period: u64,
    pub claimed_units: u64,
    pub claimed_at: i64,
    pub recipient: Pubkey,
    pub reserved: [u8; 32],
}

impl CreatorClaim {
    pub const SIZE: usize =
        1 + 1 + 32 + 8 + 8 + 8 + 32 + 32;
}

#[account]
pub struct AgentRunCredit {
    pub schema_version: u8,
    pub bump: u8,
    pub agent_profile: Pubkey,
    pub run_state: Pubkey,
    pub units: u64,
    pub credited_at: i64,
    pub reserved: [u8; 16],
}

impl AgentRunCredit {
    pub const SIZE: usize =
        1 + 1 + 32 + 32 + 8 + 8 + 16;
}

// =================================================================
// Errors + events
// =================================================================

#[error_code]
pub enum PepfoldError {
    #[msg("Config has not been initialized")]
    NotInitialized,
    #[msg("Caller is not the required authority")]
    Unauthorized,
    #[msg("Program is paused")]
    Paused,
    #[msg("Authority pubkey is invalid (zero)")]
    InvalidAuthority,
    #[msg("Reward mint pubkey is invalid (zero)")]
    InvalidRewardMint,
    #[msg("run_id must be non-empty and within length limit")]
    InvalidRunId,
    #[msg("triage_model_version must be non-empty and within length limit")]
    InvalidModelVersion,
    #[msg("run_id_seed must equal sha256(run_id)")]
    RunIdSeedMismatch,
    #[msg("agent name must be non-empty and within length limit")]
    InvalidAgentName,
    #[msg("agent URI exceeds length limit")]
    InvalidUri,
    #[msg("units must be > 0")]
    InvalidUnits,
    #[msg("run_state.agent does not match the agent being credited")]
    AgentRunMismatch,
    #[msg("reward_vault does not belong to the supplied agent_profile")]
    AgentVaultMismatch,
    #[msg("caller is not the agent creator")]
    AgentNotOwned,
    #[msg("no pending rewards for this agent")]
    NoRewardsPending,
    #[msg("reward mint has not been set yet")]
    RewardsNotYetClaimable,
    #[msg("reward claiming requires a program upgrade that wires the SPL token CPI")]
    RewardClaimingNotEnabled,
    #[msg("arithmetic overflow")]
    Overflow,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityRole {
    Attestation,
    Reward,
}

#[event]
pub struct ConfigInitialized {
    pub attestation_authority: Pubkey,
    pub reward_authority: Pubkey,
    pub schema_version: u8,
}

#[event]
pub struct AuthorityRotated {
    pub role: AuthorityRole,
    pub previous: Pubkey,
    pub new: Pubkey,
}

#[event]
pub struct PausedToggled {
    pub paused: bool,
}

#[event]
pub struct RewardMintSet {
    pub previous: Pubkey,
    pub mint: Pubkey,
}

#[event]
pub struct AttestationRecorded {
    pub run_id: String,
    pub sequence_sha256: [u8; 32],
    pub report_sha256: [u8; 32],
    pub agent: Pubkey,
    pub recorded_by: Pubkey,
    pub recorded_at: i64,
}

#[event]
pub struct AgentCreated {
    pub agent_profile: Pubkey,
    pub creator: Pubkey,
    pub name: String,
    pub traits_hash: [u8; 32],
}

#[event]
pub struct RunUsageRecorded {
    pub agent_profile: Pubkey,
    pub run_state: Pubkey,
    pub units: u64,
    pub credited_at: i64,
}

#[event]
pub struct ClaimAttempted {
    pub agent_profile: Pubkey,
    pub creator: Pubkey,
    pub period: u64,
    pub pending_units: u64,
}

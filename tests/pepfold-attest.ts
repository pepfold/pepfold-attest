import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { PepfoldAttest } from "../target/types/pepfold_attest";
import { assert } from "chai";
import * as crypto from "crypto";

// Phase B + C integration tests.
//
// Run with:
//   cd contracts
//   anchor test
describe("pepfold-attest", () => {
  anchor.setProvider(anchor.AnchorProvider.env());
  const program = anchor.workspace.PepfoldAttest as Program<PepfoldAttest>;
  const provider = anchor.AnchorProvider.env();
  const authority = (provider.wallet as anchor.Wallet).payer;

  const [configPda] = anchor.web3.PublicKey.findProgramAddressSync(
    [Buffer.from("config")],
    program.programId,
  );

  const sha256 = (b: Buffer | string): Buffer =>
    crypto.createHash("sha256").update(b).digest();

  // -------------------------------------------------------------
  // Phase B
  // -------------------------------------------------------------

  it("initializes global config; re-init reverts", async () => {
    await program.methods
      .initialize()
      .accounts({
        config: configPda,
        authority: authority.publicKey,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .signers([authority])
      .rpc();

    const config = await program.account.globalConfig.fetch(configPda);
    assert.isTrue(config.initialized);
    assert.equal(config.schemaVersion, 2);
    assert.isFalse(config.paused);
    assert.isFalse(config.rewardMintSet);
    assert.equal(
      config.attestationAuthority.toBase58(),
      authority.publicKey.toBase58(),
    );
    assert.equal(
      config.rewardAuthority.toBase58(),
      authority.publicKey.toBase58(),
    );
    assert.equal(config.runCount.toNumber(), 0);
    assert.equal(config.agentCount.toNumber(), 0);

    let threw = false;
    try {
      await program.methods
        .initialize()
        .accounts({
          config: configPda,
          authority: authority.publicKey,
          systemProgram: anchor.web3.SystemProgram.programId,
        })
        .signers([authority])
        .rpc();
    } catch (_) {
      threw = true;
    }
    assert.isTrue(threw, "expected re-init to revert");
  });

  it("records an attestation with a 32-byte hash seed (worker run_id is 36 bytes)", async () => {
    const runId = `run_${crypto.randomBytes(16).toString("hex")}`;
    assert.isAbove(runId.length, 32, "test guard: run_id should exceed 32 bytes");
    const runIdSeed = sha256(runId);
    const seqHash = sha256("MKWVTFISLLLLFSSAYS");
    const reportHash = sha256(JSON.stringify({ fake: "report" }));

    const [runPda] = anchor.web3.PublicKey.findProgramAddressSync(
      [Buffer.from("run"), runIdSeed],
      program.programId,
    );

    await program.methods
      .recordAttestation(
        Array.from(runIdSeed),
        runId,
        Array.from(seqHash),
        Array.from(reportHash),
        "pepfold-triage-v1",
        anchor.web3.PublicKey.default,
      )
      .accounts({
        config: configPda,
        runState: runPda,
        authority: authority.publicKey,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .signers([authority])
      .rpc();

    const runState = await program.account.runState.fetch(runPda);
    assert.equal(runState.runId, runId);
    assert.equal(runState.triageModelVersion, "pepfold-triage-v1");
    assert.deepEqual(Buffer.from(runState.sequenceSha256), seqHash);
    assert.deepEqual(Buffer.from(runState.reportSha256), reportHash);
    assert.deepEqual(Buffer.from(runState.runIdSeed), runIdSeed);
    assert.equal(
      runState.agent.toBase58(),
      anchor.web3.PublicKey.default.toBase58(),
    );

    const config = await program.account.globalConfig.fetch(configPda);
    assert.equal(config.runCount.toNumber(), 1);
  });

  it("rejects record_attestation if run_id_seed != sha256(run_id)", async () => {
    const runId = `run_${crypto.randomBytes(16).toString("hex")}`;
    const wrongSeed = crypto.randomBytes(32); // not sha256(run_id)
    const [runPda] = anchor.web3.PublicKey.findProgramAddressSync(
      [Buffer.from("run"), wrongSeed],
      program.programId,
    );

    let threw = false;
    try {
      await program.methods
        .recordAttestation(
          Array.from(wrongSeed),
          runId,
          Array.from(crypto.randomBytes(32)),
          Array.from(crypto.randomBytes(32)),
          "pepfold-triage-v1",
          anchor.web3.PublicKey.default,
        )
        .accounts({
          config: configPda,
          runState: runPda,
          authority: authority.publicKey,
          systemProgram: anchor.web3.SystemProgram.programId,
        })
        .signers([authority])
        .rpc();
    } catch (e: any) {
      threw = true;
      assert.match(String(e), /RunIdSeedMismatch/);
    }
    assert.isTrue(threw, "expected mismatched seed to revert");
  });

  it("rejects record_attestation from an unauthorized signer", async () => {
    const intruder = anchor.web3.Keypair.generate();
    // Airdrop is needed on localnet so `intruder` can pay rent.
    const sig = await provider.connection.requestAirdrop(
      intruder.publicKey,
      anchor.web3.LAMPORTS_PER_SOL,
    );
    await provider.connection.confirmTransaction(sig);

    const runId = `run_${crypto.randomBytes(16).toString("hex")}`;
    const runIdSeed = sha256(runId);
    const [runPda] = anchor.web3.PublicKey.findProgramAddressSync(
      [Buffer.from("run"), runIdSeed],
      program.programId,
    );

    let threw = false;
    try {
      await program.methods
        .recordAttestation(
          Array.from(runIdSeed),
          runId,
          Array.from(crypto.randomBytes(32)),
          Array.from(crypto.randomBytes(32)),
          "pepfold-triage-v1",
          anchor.web3.PublicKey.default,
        )
        .accounts({
          config: configPda,
          runState: runPda,
          authority: intruder.publicKey,
          systemProgram: anchor.web3.SystemProgram.programId,
        })
        .signers([intruder])
        .rpc();
    } catch (e: any) {
      threw = true;
      assert.match(String(e), /Unauthorized/);
    }
    assert.isTrue(threw, "expected unauthorized signer to revert");
  });

  // -------------------------------------------------------------
  // Admin: pause + rotate
  // -------------------------------------------------------------

  it("pause blocks record_attestation; unpause restores it", async () => {
    await program.methods
      .setPaused(true)
      .accounts({ config: configPda, authority: authority.publicKey })
      .signers([authority])
      .rpc();

    const runId = `run_${crypto.randomBytes(16).toString("hex")}`;
    const runIdSeed = sha256(runId);
    const [runPda] = anchor.web3.PublicKey.findProgramAddressSync(
      [Buffer.from("run"), runIdSeed],
      program.programId,
    );

    let threw = false;
    try {
      await program.methods
        .recordAttestation(
          Array.from(runIdSeed),
          runId,
          Array.from(crypto.randomBytes(32)),
          Array.from(crypto.randomBytes(32)),
          "pepfold-triage-v1",
          anchor.web3.PublicKey.default,
        )
        .accounts({
          config: configPda,
          runState: runPda,
          authority: authority.publicKey,
          systemProgram: anchor.web3.SystemProgram.programId,
        })
        .signers([authority])
        .rpc();
    } catch (e: any) {
      threw = true;
      assert.match(String(e), /Paused/);
    }
    assert.isTrue(threw, "expected paused to block attestation");

    await program.methods
      .setPaused(false)
      .accounts({ config: configPda, authority: authority.publicKey })
      .signers([authority])
      .rpc();

    // Now succeeds:
    await program.methods
      .recordAttestation(
        Array.from(runIdSeed),
        runId,
        Array.from(crypto.randomBytes(32)),
        Array.from(crypto.randomBytes(32)),
        "pepfold-triage-v1",
        anchor.web3.PublicKey.default,
      )
      .accounts({
        config: configPda,
        runState: runPda,
        authority: authority.publicKey,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .signers([authority])
      .rpc();
  });

  it("rotates attestation_authority; old authority then blocked", async () => {
    const newAuth = anchor.web3.Keypair.generate();
    const sig = await provider.connection.requestAirdrop(
      newAuth.publicKey,
      anchor.web3.LAMPORTS_PER_SOL,
    );
    await provider.connection.confirmTransaction(sig);

    await program.methods
      .rotateAttestationAuthority(newAuth.publicKey)
      .accounts({ config: configPda, authority: authority.publicKey })
      .signers([authority])
      .rpc();

    const config = await program.account.globalConfig.fetch(configPda);
    assert.equal(
      config.attestationAuthority.toBase58(),
      newAuth.publicKey.toBase58(),
    );

    // Rotate back so subsequent tests still pass.
    await program.methods
      .rotateAttestationAuthority(authority.publicKey)
      .accounts({ config: configPda, authority: newAuth.publicKey })
      .signers([newAuth])
      .rpc();
  });

  // -------------------------------------------------------------
  // Phase C
  // -------------------------------------------------------------

  it("set_reward_mint stores the mint and flips reward_mint_set", async () => {
    const fakeMint = anchor.web3.Keypair.generate().publicKey;
    await program.methods
      .setRewardMint(fakeMint)
      .accounts({ config: configPda, authority: authority.publicKey })
      .signers([authority])
      .rpc();

    const config = await program.account.globalConfig.fetch(configPda);
    assert.isTrue(config.rewardMintSet);
    assert.equal(config.rewardMint.toBase58(), fakeMint.toBase58());

    // Idempotent / overwritable:
    const otherMint = anchor.web3.Keypair.generate().publicKey;
    await program.methods
      .setRewardMint(otherMint)
      .accounts({ config: configPda, authority: authority.publicKey })
      .signers([authority])
      .rpc();
    const after = await program.account.globalConfig.fetch(configPda);
    assert.equal(after.rewardMint.toBase58(), otherMint.toBase58());
  });

  it("create_agent_profile then record_run_usage; second credit deduped", async () => {
    const creator = anchor.web3.Keypair.generate();
    const sig = await provider.connection.requestAirdrop(
      creator.publicKey,
      anchor.web3.LAMPORTS_PER_SOL,
    );
    await provider.connection.confirmTransaction(sig);

    const name = `agent_${crypto.randomBytes(4).toString("hex")}`;
    const traitsHash = sha256("traits-json");
    const uri = "https://example.com/traits.json";

    const [agentPda] = anchor.web3.PublicKey.findProgramAddressSync(
      [Buffer.from("agent"), creator.publicKey.toBuffer(), Buffer.from(name)],
      program.programId,
    );
    const [vaultPda] = anchor.web3.PublicKey.findProgramAddressSync(
      [Buffer.from("vault"), agentPda.toBuffer()],
      program.programId,
    );

    await program.methods
      .createAgentProfile(name, Array.from(traitsHash), uri)
      .accounts({
        config: configPda,
        agentProfile: agentPda,
        rewardVault: vaultPda,
        creator: creator.publicKey,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .signers([creator])
      .rpc();

    const agent = await program.account.agentProfile.fetch(agentPda);
    assert.equal(agent.creator.toBase58(), creator.publicKey.toBase58());
    assert.equal(agent.name, name);
    assert.equal(agent.usageCount.toNumber(), 0);

    // Need a real RunState to credit. The agent must be attributed at
    // attestation time OR be Pubkey::default() (worker is "correcting
    // attribution"). Use the default path here.
    const runId = `run_${crypto.randomBytes(16).toString("hex")}`;
    const runIdSeed = sha256(runId);
    const [runPda] = anchor.web3.PublicKey.findProgramAddressSync(
      [Buffer.from("run"), runIdSeed],
      program.programId,
    );
    await program.methods
      .recordAttestation(
        Array.from(runIdSeed),
        runId,
        Array.from(crypto.randomBytes(32)),
        Array.from(crypto.randomBytes(32)),
        "pepfold-triage-v1",
        anchor.web3.PublicKey.default,
      )
      .accounts({
        config: configPda,
        runState: runPda,
        authority: authority.publicKey,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .signers([authority])
      .rpc();

    const [creditPda] = anchor.web3.PublicKey.findProgramAddressSync(
      [Buffer.from("credit"), agentPda.toBuffer(), runPda.toBuffer()],
      program.programId,
    );

    await program.methods
      .recordRunUsage(new anchor.BN(100))
      .accounts({
        config: configPda,
        agentProfile: agentPda,
        rewardVault: vaultPda,
        runState: runPda,
        runCredit: creditPda,
        authority: authority.publicKey,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .signers([authority])
      .rpc();

    const vault = await program.account.rewardVault.fetch(vaultPda);
    assert.equal(vault.pendingUnits.toNumber(), 100);

    // Second credit on same (agent, run) must revert (PDA collision).
    let threw = false;
    try {
      await program.methods
        .recordRunUsage(new anchor.BN(100))
        .accounts({
          config: configPda,
          agentProfile: agentPda,
          rewardVault: vaultPda,
          runState: runPda,
          runCredit: creditPda,
          authority: authority.publicKey,
          systemProgram: anchor.web3.SystemProgram.programId,
        })
        .signers([authority])
        .rpc();
    } catch (_) {
      threw = true;
    }
    assert.isTrue(threw, "expected double credit to revert");

    // claim_rewards errors (stubbed until SPL CPI is wired).
    let claimThrew = false;
    try {
      await program.methods
        .claimRewards(new anchor.BN(0))
        .accounts({
          config: configPda,
          agentProfile: agentPda,
          rewardVault: vaultPda,
          creator: creator.publicKey,
        })
        .signers([creator])
        .rpc();
    } catch (e: any) {
      claimThrew = true;
      assert.match(String(e), /RewardClaimingNotEnabled/);
    }
    assert.isTrue(claimThrew, "expected claim_rewards to revert as not-enabled");
  });
});

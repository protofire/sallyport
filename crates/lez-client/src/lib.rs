//! LEZ v0.4 client for the RFP-021 attest program: reads an instance and submits
//! atomic Update (K <= ONE_TX_MAX_NON_SIGNERS) or UpdateBegin + UpdateVerify. Used by `relayer` (feature `lez`) and `eth_attest_module`.
//! `read_instance` needs only JSON-RPC. `LezClient` (feature `submit`) builds, signs and sends
//! public transactions on `lee` (LEZ public-tx types and signing, no prover); feature `wallet` adds `LezClient::new` (key from the LEZ wallet).
use anyhow::{anyhow, bail, Context, Result};
use attest_program::instance_seed;
pub use attest_program::{InstanceId, InstanceState};
use lee_core::account::{Account, AccountId, Actor};
use lee_core::program::PdaSeed;
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(feature = "submit")]
pub use submit::LezClient;

/// Largest non-signer count K the client sends as one atomic `Update`; above it, UpdateBegin +
/// UpdateVerify. Measured (program-tests/tests/onetx.rs `onetx_cycles_by_non_signers`): every
/// shape (finality, rotation, committee-learning) fits the 9.5M budget (MAX_GAS_EXEC 10M) up to
/// K=170 (max 8.47M), which is also the 2/3 participation limit, so the split is only a fallback.
pub const ONE_TX_MAX_NON_SIGNERS: usize = 170;

/// LEZ `MAX_GAS_EXEC`: per-block execution gas cap (target 5M, `fee/core/src/market.rs:10-15`), and
/// so the most one tx may declare. The sequencer admits a tx only if the block's used gas plus its
/// declared `gas_limit` fits under it (`sequencer/core/src/lib.rs:144`).
pub const MAX_GAS_EXEC: u64 = 10_000_000;

/// Declared `gas_limit` of a one-tx `Update` with `k` non-signers: the measured cycles
/// (`onetx_cycles_by_non_signers`: about 6.54M-6.98M at K<=2 plus about 11.3k per non-signer, every update
/// kind) plus about 5% margin, capped at [`MAX_GAS_EXEC`]. Out of gas reverts and is charged the
/// whole limit; a smaller limit lets other txs (claims) share the block.
pub fn update_gas_limit(k: usize) -> u64 {
    (7_400_000 + 11_500 * k as u64).min(MAX_GAS_EXEC)
}

/// Declared `gas_limit` for a reference-consumer claim: the largest measured claim transaction
/// (eth_receiver Claim with 30 ancestry headers, 577,512 cycles, docs/BENCHMARKS.md) plus ~70% margin.
/// Small enough that a claim shares a block with a typical one-tx `Update` (see `update_gas_limit`).
pub const CLAIM_GAS: u64 = 1_000_000;

/// Bytes a public tx is assumed to occupy for the storage part of its fee (LEZ wallet `ASSUMED_DATA_BYTES`).
const ASSUMED_DATA_BYTES: u128 = 100_000;

/// `max_fee` for a public tx declaring `gas`, from the sequencer's next-block base-fee ceilings
/// (`getFeeState`): LEZ refuses a tx whose reserve `gas·base_fee_exec + bytes·base_fee_stor` exceeds
/// `max_fee` (`fee/core/src/validity.rs`), and the base fee moves up to 12.5% per block, so a fixed
/// price would lock the client out under congestion. Doubled: headroom for several blocks of rise.
/// Only a cap: the fee charged is the actual base fee for the cycles used.
pub fn max_fee_for(gas: u64, base_fee_exec: u64, base_fee_stor: u64) -> u128 {
    (gas as u128 * base_fee_exec as u128 + ASSUMED_DATA_BYTES * base_fee_stor as u128)
        .saturating_mul(2)
}

/// Default ceiling on any `max_fee` the client signs: the reserve of a full-block (`MAX_GAS_EXEC`) tx at
/// base fees of 1024 (128x the floor of 8), doubled. Bounds what a hostile or broken sequencer quote can make
/// the payer authorize; override with `LezClient::with_max_fee_cap` (relayer `[lez] max_fee_cap`).
pub const DEFAULT_MAX_FEE_CAP: u128 = 2 * (MAX_GAS_EXEC as u128 * 1024 + ASSUMED_DATA_BYTES * 1024);

/// `max_fee_for` clamped to `cap`. Above the cap the sequencer refuses the tx (reserve > max_fee): the
/// payer never authorizes more than the cap.
pub fn capped_max_fee(gas: u64, base_fee_exec: u64, base_fee_stor: u64, cap: u128) -> u128 {
    max_fee_for(gas, base_fee_exec, base_fee_stor).min(cap)
}

/// Client policy, not a consensus rule: any update kind with K <= ONE_TX_MAX_NON_SIGNERS.
pub fn prefers_single_tx(u: &lc_core::LightClientUpdate) -> bool {
    lc_core::SYNC_COMMITTEE_SIZE - u.sync_aggregate.participants() <= ONE_TX_MAX_NON_SIGNERS
}

fn pda(program: AccountId, seed: [u8; 32]) -> Actor {
    Actor::new(
        AccountId::for_public_pda(&program, &PdaSeed::new(seed)),
        program,
    )
}

/// One sequencer JSON-RPC call; returns `result`.
fn rpc(url: &str, method: &str, params: Value) -> Result<Value> {
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let r: Value = reqwest::blocking::Client::new()
        .post(url)
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .and_then(|r| r.error_for_status())
        .and_then(|r| r.text())
        .map_err(|e| anyhow!("{method}: {e}"))
        .and_then(|t| {
            serde_json::from_str(&t).with_context(|| format!("{method}: response not JSON"))
        })?;
    if let Some(e) = r.get("error") {
        bail!("{method}: {e}");
    }
    Ok(r["result"].clone())
}

/// `getAccountView`: the account's nonce and its state as seen by `a.program`.
fn account_view(url: &str, a: Actor) -> Result<Option<Account>> {
    serde_json::from_value(rpc(url, "getAccountView", serde_json::json!([a]))?)
        .context("getAccountView: account")
}

/// Raw state of the attest-program PDA `seed` (empty if absent).
fn pda_state(url: &str, attest: AccountId, seed: [u8; 32]) -> Result<Vec<u8>> {
    Ok(account_view(url, pda(attest, seed))?
        .map(|acc| acc.data.actor_state(attest).to_vec())
        .unwrap_or_default())
}

/// Reads the attest-program instance `instance_id` via the sequencer's `getAccountView` JSON-RPC.
pub fn read_instance(
    sequencer_url: &str,
    attest: AccountId,
    instance_id: &InstanceId,
) -> Result<InstanceState> {
    let bytes = pda_state(sequencer_url, attest, instance_seed(instance_id))?;
    if bytes.is_empty() {
        bail!("instance {} not initialised", hex(instance_id));
    }
    borsh::from_slice(&bytes).context("instance state")
}

/// Error marker: `LezClient::submit_update_json` failed before any transaction was sent (RPC
/// error, pre-check rejected, accumulator full), so nothing was paid.
#[derive(Debug)]
pub struct NotSent(pub anyhow::Error);
impl std::fmt::Display for NotSent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#} (nothing sent)", self.0)
    }
}
impl std::error::Error for NotSent {}

/// A sequencer on this machine (loopback URL), as opposed to a remote network such as the public testnet.
pub fn is_local_url(url: &str) -> bool {
    ["127.0.0.1", "localhost", "[::1]"]
        .iter()
        .any(|h| url.contains(&format!("//{h}")))
}

/// Base58 account id, with or without the wallet's `Public/` prefix.
pub fn account_id(s: &str) -> Result<AccountId> {
    s.trim_start_matches("Public/")
        .parse()
        .map_err(|e| anyhow!("account id {s}: {e:?}"))
}

#[cfg(feature = "submit")]
mod submit {
    use super::*;
    use attest_program::{
        bls, header_leaf, header_record, header_seed, hroot_seed, job_seed, witness, Msg,
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use borsh::BorshSerialize;
    use lee::public_transaction::{Message, WitnessSet};
    use lee::signature::{public_account_id, PublicAccountSecret, Signer};
    use lee::{Authority, FeeDeclaration, PublicAccountEvidence, PublicTransaction};
    use lee_core::account::Nonce;
    use lee_core::signing_key::KeyType;
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::time::Duration;

    const POLL: Duration = Duration::from_secs(1);
    /// Remote, 25 min: the public LEZ testnet has ~60 s blocks with 6-13 min gaps.
    const POLL_MAX_REMOTE: u32 = 1500;
    /// A local sequencer includes within seconds.
    const POLL_MAX_LOCAL: u32 = 300;

    /// `common::LeeTransaction` without pulling `common` (LEZ node stack): `Public` is variant 0.
    /// Pinned by `public_tx_matches_lee`.
    #[derive(BorshSerialize)]
    enum LeeTransaction {
        Public(PublicTransaction),
    }

    /// Fee-paying public tx from `payer` (signer = payer, nonce `nonce`, zone `zone`) declaring `gas`,
    /// borsh-encoded as `LeeTransaction`. Signing is LEZ's own (`WitnessSet::sign`): the key at `nonce`
    /// signs and rotates to the key at `nonce + 1`.
    #[allow(clippy::too_many_arguments)]
    fn public_tx(
        secret: &PublicAccountSecret,
        zone: &[u8; 32],
        gas: u64,
        max_fee: u128,
        nonce: Nonce,
        to: Actor,
        actors: Vec<Actor>,
        evidence: Vec<(AccountId, [u8; 32])>,
        msg: &impl BorshSerialize,
    ) -> Result<Vec<u8>> {
        let payer = public_account_id(secret);
        let message = Message::new(
            to,
            borsh::to_vec(msg)?,
            actors.into_iter().map(|a| (a, Authority::None)),
            BTreeMap::from([(payer, nonce)]),
            Some(FeeDeclaration::new(payer, gas, 0, max_fee)),
            evidence
                .into_iter()
                .map(|(program, seed)| PublicAccountEvidence::Pda {
                    program,
                    seed: PdaSeed::new(seed),
                })
                .collect(),
        );
        // shortcut: Schnorr is LEZ v0.4.1's only key type; read the stored key type once another exists.
        let signer = Signer::new(secret, nonce, KeyType::Schnorr, KeyType::Schnorr);
        let witness_set = WitnessSet::sign(&message, zone, &[signer]);
        Ok(borsh::to_vec(&LeeTransaction::Public(
            PublicTransaction::new(message, witness_set),
        ))?)
    }

    /// `getZoneId`: the zone every signature commits to (hex of 32 bytes).
    fn zone_id(url: &str) -> Result<[u8; 32]> {
        let v = rpc(url, "getZoneId", serde_json::json!([]))?;
        let s = v
            .as_str()
            .ok_or_else(|| anyhow!("getZoneId: not a string"))?;
        hex32(s).ok_or_else(|| anyhow!("getZoneId: expected 32-byte hex"))
    }

    /// 32 bytes from hex, optional `0x`, surrounding whitespace ignored.
    fn hex32(s: &str) -> Option<[u8; 32]> {
        let mut b = [0u8; 32];
        hex::decode_to_slice(s.trim().trim_start_matches("0x"), &mut b).ok()?;
        Some(b)
    }

    /// Operator key file: the payer's 32-byte LEZ `PublicAccountSecret` as hex (optional `0x`; the
    /// secret its per-nonce signing keys derive from), owner-only permissions. Never logged.
    fn load_key(path: &Path) -> Result<PublicAccountSecret> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path)
                .with_context(|| format!("operator key {}", path.display()))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                bail!(
                    "operator key {} has mode {:o}; must be 0600 (owner-only)",
                    path.display(),
                    mode & 0o777
                );
            }
        }
        let s = std::fs::read_to_string(path)
            .with_context(|| format!("operator key {}", path.display()))?;
        let b = hex32(&s)
            .ok_or_else(|| anyhow!("operator key {}: expected 32-byte hex", path.display()))?;
        Ok(PublicAccountSecret::new(b))
    }

    use super::prefers_single_tx;

    pub struct LezClient {
        url: String,
        key: PublicAccountSecret,
        payer: AccountId,
        attest: AccountId,
        instance_id: InstanceId,
        max_fee_cap: u128,
    }

    impl LezClient {
        /// Ceiling on the `max_fee` of every tx this client signs (default [`DEFAULT_MAX_FEE_CAP`]).
        pub fn with_max_fee_cap(mut self, cap: u128) -> Self {
            self.max_fee_cap = cap;
            self
        }

        /// Signer from an operator key file (see `load_key`); the payer is the key's public account.
        pub fn from_key_file(
            sequencer_url: &str,
            key_file: &Path,
            attest: &str,
            instance_id: InstanceId,
        ) -> Result<Self> {
            let key = load_key(key_file)?;
            Ok(Self {
                url: sequencer_url.into(),
                payer: public_account_id(&key),
                key,
                attest: account_id(attest)?,
                instance_id,
                max_fee_cap: DEFAULT_MAX_FEE_CAP,
            })
        }

        /// Wallet from `LEE_WALLET_HOME_DIR` (its config names the sequencer); `payer` must be imported there.
        #[cfg(feature = "wallet")]
        pub fn new(payer: &str, attest: &str, instance_id: InstanceId) -> Result<Self> {
            let w = wallet::WalletCore::from_env().map_err(|e| anyhow!("wallet: {e}"))?;
            let payer = account_id(payer)?;
            let key = w
                .storage()
                .key_chain()
                .pub_account_secret(payer)
                .cloned()
                .ok_or_else(|| anyhow!("payer {payer} not in wallet"))?;
            if public_account_id(&key) != payer {
                bail!("wallet secret does not derive payer {payer}");
            }
            Ok(Self {
                url: w.client_url().to_string(),
                key,
                payer,
                attest: account_id(attest)?,
                instance_id,
                max_fee_cap: DEFAULT_MAX_FEE_CAP,
            })
        }

        pub fn payer(&self) -> AccountId {
            self.payer
        }

        pub fn instance(&self) -> Result<InstanceState> {
            read_instance(&self.url, self.attest, &self.instance_id)
        }

        /// Signed fee-paying public tx; waits for inclusion. Ok((hash, block)).
        fn send(
            &self,
            gas: u64,
            to: Actor,
            actors: Vec<Actor>,
            new_pdas: &[[u8; 32]],
            msg: &Msg,
            sent: &Cell<bool>,
        ) -> Result<(String, u64)> {
            let hash = self.submit(gas, to, actors, new_pdas, msg, sent)?;
            let block = self.included(&hash)?;
            Ok((hash, block))
        }

        /// Signs and sends a fee-paying public tx; returns its hash without waiting. Sets `sent` before
        /// `sendTransaction` (an error there may still have reached the sequencer).
        fn submit(
            &self,
            gas: u64,
            to: Actor,
            mut actors: Vec<Actor>,
            new_pdas: &[[u8; 32]],
            msg: &Msg,
            sent: &Cell<bool>,
        ) -> Result<String> {
            actors.push(to);
            let nonce = account_view(&self.url, Actor::native_balance(self.payer))?
                .unwrap_or_default()
                .nonce;
            let ev = new_pdas.iter().map(|s| (self.attest, *s)).collect();
            let q = rpc(&self.url, "getFeeState", serde_json::json!([]))?;
            let fee = |k: &str| {
                q.get(k)
                    .and_then(Value::as_u64)
                    .ok_or_else(|| anyhow!("getFeeState: no {k}"))
            };
            let max_fee = capped_max_fee(
                gas,
                fee("next_base_fee_exec_ceiling")?,
                fee("next_base_fee_stor_ceiling")?,
                self.max_fee_cap,
            );
            let zone = zone_id(&self.url)?;
            let tx = public_tx(&self.key, &zone, gas, max_fee, nonce, to, actors, ev, msg)?;
            sent.set(true);
            let hash = rpc(
                &self.url,
                "sendTransaction",
                serde_json::json!([STANDARD.encode(tx)]),
            )?;
            Ok(hash.as_str().unwrap_or_default().to_string())
        }

        fn poll_max(&self) -> u32 {
            if is_local_url(&self.url) {
                POLL_MAX_LOCAL
            } else {
                POLL_MAX_REMOTE
            }
        }

        /// How long the operator must not resend a job after a submission: longer than the inclusion wait
        /// (two sends: 2 x poll_max), so a late-landing Update is seen on chain before any resend.
        pub fn resubmit_grace_ms(&self) -> u64 {
            (2 * self.poll_max() as u64 * POLL.as_secs() + 300) * 1000
        }

        /// Block of `hash` once included; an error after `poll_max()` polls (the tx may still land).
        fn included(&self, hash: &str) -> Result<u64> {
            for _ in 0..self.poll_max() {
                // `getTransaction` -> null | [tx, block_id]
                if let Ok(r) = rpc(&self.url, "getTransaction", serde_json::json!([hash])) {
                    if let Some(block) = r.get(1).and_then(Value::as_u64) {
                        return Ok(block);
                    }
                }
                std::thread::sleep(POLL);
            }
            bail!(
                "tx {hash} not included after {} s",
                self.poll_max() as u64 * POLL.as_secs()
            )
        }

        /// Job PDA state: non-empty after a successful UpdateBegin, empty after a successful UpdateVerify.
        /// A reverted tx leaves no state change, so this is the revert check (no block decoding needed).
        fn job_open(&self, job_id: u64) -> Result<bool> {
            Ok(!pda_state(&self.url, self.attest, job_seed(&self.instance_id, job_id))?.is_empty())
        }

        /// Why an update would be rejected now (lc-core pre-check against the current on-chain store).
        fn recheck(&self, u: &lc_core::LightClientUpdate) -> String {
            match self.instance() {
                Ok(st) => match lc_core::prepare_update(
                    &st.cfg.chain,
                    &st.store,
                    u,
                    now_slot(st.cfg.genesis_time),
                ) {
                    Ok(_) => "still applicable".into(),
                    Err(e) => format!("{} {e:?}", e as u16),
                },
                Err(e) => e.to_string(),
            }
        }

        /// Beacon-API JSON update → local pre-check → atomic Update for K <= ONE_TX_MAX_NON_SIGNERS
        /// (any kind), otherwise UpdateBegin + UpdateVerify. Requires a program supporting Msg::Update.
        /// Returns one hash (inclusion + expected header confirmed, possibly by a competing
        /// submitter), or `"<begin hash>+<verify hash>"`. A one-tx `Update` that is included but whose
        /// state is unconfirmed while the update is still applicable (most likely out of gas at
        /// `update_gas_limit`) is resent once at `MAX_GAS_EXEC`; otherwise no retry. An error raised
        /// before any tx was sent is a [`NotSent`](crate::NotSent).
        pub fn submit_update_json(&self, raw: &serde_json::Value) -> Result<String> {
            let sent = Cell::new(false);
            self.submit_update(raw, &sent).map_err(|e| {
                if sent.get() {
                    e
                } else {
                    crate::NotSent(e).into()
                }
            })
        }

        fn submit_update(&self, raw: &serde_json::Value, sent: &Cell<bool>) -> Result<String> {
            let u =
                lc_core::json::update_from_value(raw).map_err(|e| anyhow!("update JSON: {e:?}"))?;
            let st = self.instance()?;
            let now = now_slot(st.cfg.genesis_time);
            let p = lc_core::prepare_update(&st.cfg.chain, &st.store, &u, now)
                .map_err(|e| anyhow!("pre-check rejected update: {} {e:?}", e as u16))?;
            let wit = witness::for_pairing(&p.pairing)
                .ok_or_else(|| anyhow!("sync aggregate signature invalid (1102)"))?;
            let hints = bls::uncompress_non_signers(&p.pairing);
            let id = self.instance_id;
            let inst = pda(self.attest, instance_seed(&id));
            let mut actors = vec![];
            let mut seeds = vec![];
            if let Some(f) = &p.verified.finalized_header {
                let seed = header_seed(&id, &f.execution_block_hash);
                actors.push(pda(self.attest, seed));
                seeds.push(seed);
                // Apply appends to the header accumulator and writes a new root PDA when finality advances.
                if f.beacon.slot > st.store.finalized_header.beacon.slot {
                    let root = st
                        .headers
                        .clone()
                        .append(header_leaf(&header_record(id, &st.cfg, f)))
                        .ok_or_else(|| anyhow!("header accumulator full"))?;
                    let seed = hroot_seed(&id, &root);
                    actors.push(pda(self.attest, seed));
                    seeds.push(seed);
                }
            }
            if prefers_single_tx(&u) {
                // Fresh now_slot per send: a resend with the first tx's slot is outside its window.
                let update = || Msg::Update {
                    instance_id: id,
                    update: u.clone(),
                    non_signers: hints.clone(),
                    witness: wit.clone(),
                    now_slot: tx_now_slot(st.cfg.genesis_time),
                };
                let k = lc_core::SYNC_COMMITTEE_SIZE - u.sync_aggregate.participants();
                // Inclusion alone is not execution success; a concurrent relayer may have applied
                // the same update. Confirm the intended state: the immutable header when finality
                // advances (rotation is atomic with it), else the learned next committee.
                let confirmed = || -> Result<bool> {
                    Ok(match &p.verified.finalized_header {
                        Some(f) => {
                            let record = header_record(id, &st.cfg, f);
                            pda_state(
                                &self.url,
                                self.attest,
                                header_seed(&id, &record.execution_block_hash),
                            )? == borsh::to_vec(&record)?
                        }
                        None => {
                            self.instance()?.store.next_sync_committee
                                == p.verified.next_sync_committee
                        }
                    })
                };
                // A tx not seen included in time may still land, and a resend costs a whole Update:
                // read the chain instead and never resend on a timeout (the operator's grace
                // period keeps the job from being resubmitted while it can still land).
                // Ok((hash, None)): not seen included, but the expected state is on chain.
                let send_checked = |gas: u64,
                                    actors: Vec<Actor>|
                 -> Result<(String, Option<u64>)> {
                    let hash = self.submit(gas, inst, actors, &seeds, &update(), sent)?;
                    match self.included(&hash) {
                        Ok(block) => Ok((hash, Some(block))),
                        Err(e) if confirmed()? => {
                            tracing::warn!(tx = %hash, error = %e, "Update not seen included, but its expected state is on chain");
                            Ok((hash, None))
                        }
                        Err(e) => Err(e),
                    }
                };
                let mut gas = update_gas_limit(k);
                let (mut hash, block) = send_checked(gas, actors.clone())?;
                let Some(mut block) = block else {
                    return Ok(hash);
                };
                if !confirmed()? {
                    let why = self.recheck(&u);
                    if why != "still applicable" || gas >= MAX_GAS_EXEC {
                        bail!("Update {hash} included (block {block}) but expected state unconfirmed; re-check now: {why}");
                    }
                    // a revert that leaves the update applicable: out of gas at the measured limit
                    // or past the now_slot window (both charge the whole limit), so resend once
                    // with the whole block
                    tracing::warn!(tx = %hash, block, gas, "Update unconfirmed but still applicable; resending once at MAX_GAS_EXEC");
                    gas = MAX_GAS_EXEC;
                    let (h, b) = send_checked(gas, actors)?;
                    hash = h;
                    let Some(b) = b else {
                        return Ok(hash);
                    };
                    block = b;
                    if !confirmed()? {
                        bail!("Update {hash} included (block {block}, gas {gas}) but expected state unconfirmed; re-check now: {}", self.recheck(&u));
                    }
                }
                // getTransaction returns only [tx, block_id], with no revert flag, so a lost race (our tx
                // reverted 1106, other operator applied it) is indistinguishable here; do not claim ours applied.
                tracing::info!(tx = %hash, block, "Update included; expected state reached (by us or another operator)");
                return Ok(hash);
            }
            let job_id: u64 = rand::random();
            let job = pda(self.attest, job_seed(&id, job_id));
            let begin = Msg::UpdateBegin {
                instance_id: id,
                job_id,
                update: u.clone(),
                non_signers: hints,
                now_slot: tx_now_slot(st.cfg.genesis_time),
            };
            // Split fallback (K > ONE_TX_MAX_NON_SIGNERS, unreachable at the 342 participation floor): not
            // re-measured on the current code, so it keeps the whole block.
            let (bh, bb) = self.send(
                MAX_GAS_EXEC,
                inst,
                vec![job],
                &[job_seed(&id, job_id)],
                &begin,
                sent,
            )?;
            let rev = !self.job_open(job_id)?;
            tracing::info!(tx = %bh, block = bb, reverted = rev, job_id, "UpdateBegin");
            if rev {
                bail!(
                    "UpdateBegin {bh} reverted (block {bb}); re-check now: {}",
                    self.recheck(&u)
                );
            }
            let verify = Msg::UpdateVerify {
                instance_id: id,
                job_id,
                witness: wit,
            };
            actors.push(inst);
            let (vh, vb) = self.send(MAX_GAS_EXEC, job, actors, &seeds, &verify, sent)?;
            let rev = self.job_open(job_id)?;
            tracing::info!(tx = %vh, block = vb, reverted = rev, job_id, "UpdateVerify");
            if rev {
                bail!(
                    "UpdateVerify {vh} reverted (block {vb}); re-check now: {}",
                    self.recheck(&u)
                );
            }
            let s = self.instance()?.store;
            tracing::info!(
                finalized_slot = s.finalized_header.beacon.slot,
                execution_block_hash = %hex(&s.finalized_header.execution_block_hash),
                next_known = s.next_sync_committee.is_some(),
                "applied"
            );
            Ok(format!("{bh}+{vh}"))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn every_update_kind_routes_to_one_tx_up_to_k170() {
            let mut u = lc_core::json::update_from_json(include_str!(
                "../../../fixtures/sepolia/finality_update.json"
            ))
            .unwrap();
            assert!(prefers_single_tx(&u));
            u.sync_aggregate.sync_committee_bits = [0xff; 64];
            u.sync_aggregate.sync_committee_bits[..21].fill(0);
            u.sync_aggregate.sync_committee_bits[21] = 0xfc; // K=170
            assert_eq!(u.sync_aggregate.participants(), 512 - 170);
            assert!(prefers_single_tx(&u));
            u.sync_aggregate.sync_committee_bits[21] = 0xf8; // K=171
            assert!(!prefers_single_tx(&u), "K=171 splits");
            let mut learn = lc_core::json::updates_from_json(include_str!(
                "../../../fixtures/sepolia/updates.json"
            ))
            .unwrap()
            .remove(1);
            assert!(learn.next_sync_committee.is_some());
            assert!(prefers_single_tx(&learn), "committee-learning takes one tx");
            learn.sync_aggregate.sync_committee_bits = u.sync_aggregate.sync_committee_bits;
            assert!(
                !prefers_single_tx(&learn),
                "committee-learning K=171 splits"
            );
        }

        /// Our wire bytes decode as LEZ's own `common::LeeTransaction::Public`, pass its stateless
        /// checks, and the witness authenticates the payer's key at the tx nonce in the given zone
        /// (rotating to the key at nonce + 1).
        #[test]
        fn public_tx_matches_lee() {
            use lee::SignedTransaction as _;
            let secret = PublicAccountSecret::new([7u8; 32]);
            let payer = public_account_id(&secret);
            let zone = [0x5a; 32];
            let attest = AccountId::new([9; 32]);
            let to = pda(attest, [1; 32]);
            let job = pda(attest, [2; 32]);
            let msg = Msg::UpdateVerify {
                instance_id: [3; 32],
                job_id: 5,
                witness: Default::default(),
            };
            for nonce in [Nonce(0), Nonce(4)] {
                let raw = public_tx(
                    &secret,
                    &zone,
                    1_234_567,
                    max_fee_for(1_234_567, 64, 64),
                    nonce,
                    to,
                    vec![job, to],
                    vec![(attest, [2; 32])],
                    &msg,
                )
                .unwrap();
                let common::transaction::LeeTransaction::Public(tx) =
                    borsh::from_slice(&raw).unwrap()
                else {
                    panic!("not LeeTransaction::Public");
                };
                assert_eq!(tx.check_stateless().unwrap(), vec![payer]);
                let m = tx.message();
                let fee = m.fee.unwrap();
                assert_eq!(
                    (fee.payer, fee.gas_limit, fee.tip, fee.max_fee),
                    (payer, 1_234_567, 0, 2 * (1_234_567 + 100_000) * 64)
                );
                assert_eq!(m.nonces, BTreeMap::from([(payer, nonce)]));
                assert_eq!(m.execution.root.to, to);
                assert_eq!(m.execution.root.message, borsh::to_vec(&msg).unwrap());
                assert!(m
                    .public_context
                    .actors
                    .iter()
                    .all(|(_, a)| *a == Authority::None));
                assert_eq!(
                    m.admission_evidence,
                    vec![PublicAccountEvidence::Pda {
                        program: attest,
                        seed: PdaSeed::new([2; 32])
                    }]
                );
                let [entry] = tx.witness_set().entries() else {
                    panic!("one witness entry")
                };
                let mut next_nonce = nonce;
                next_nonce.public_account_nonce_increment();
                let current = lee::signature::key_state(&secret, KeyType::Schnorr, nonce);
                let next = lee::signature::key_state(&secret, KeyType::Schnorr, next_nonce);
                assert_eq!(entry.next, next);
                // nonce 0: the entry carries the initial key (which names the payer) before the signature
                let stored = (nonce != Nonce(0)).then_some(current);
                let (key, auth) =
                    lee::signature::current_key(stored, payer, &entry.auth_data).unwrap();
                assert_eq!(key, current);
                let signed = tx.message_with_keys(&zone, &[next]);
                assert_eq!(
                    lee::signature::authenticate(&key, &signed, auth, &entry.next),
                    Ok(next)
                );
                // another zone's signature does not authenticate
                let other = tx.message_with_keys(&[0; 32], &[next]);
                assert!(lee::signature::authenticate(&key, &other, auth, &entry.next).is_err());
            }
        }

        /// An RPC error before any tx was sent (here: no sequencer) is marked [`NotSent`]: nothing paid.
        #[test]
        fn error_before_sending_is_not_sent() {
            let c = LezClient {
                url: "http://127.0.0.1:1".into(),
                key: PublicAccountSecret::new([7u8; 32]),
                payer: AccountId::new([8; 32]),
                attest: AccountId::new([9; 32]),
                instance_id: [3; 32],
                max_fee_cap: DEFAULT_MAX_FEE_CAP,
            };
            let raw: Value = serde_json::from_str(include_str!(
                "../../../fixtures/sepolia/finality_update.json"
            ))
            .unwrap();
            let e = c.submit_update_json(&raw).unwrap_err();
            assert!(e.is::<crate::NotSent>(), "{e:#}");
        }

        #[cfg(unix)]
        #[test]
        fn key_file_must_be_owner_only() {
            use std::os::unix::fs::PermissionsExt as _;
            let p = std::env::temp_dir().join(format!("lez-client-key-{}", std::process::id()));
            std::fs::write(&p, format!("0x{}\n", "07".repeat(32))).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            let e = load_key(&p).err().unwrap().to_string();
            assert!(e.contains("0600") && !e.contains("0707"), "{e}");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            let k = load_key(&p).unwrap();
            assert_eq!(
                public_account_id(&k),
                public_account_id(&PublicAccountSecret::new([7u8; 32]))
            );
            std::fs::remove_file(&p).unwrap();
        }
    }
}

pub fn now_slot(genesis_time: u64) -> u64 {
    (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - genesis_time)
        / 12
}

/// `now_slot` a tx declares. Its window is block time within NOW_TOLERANCE_MS (2 min) of the slot
/// start; leading by 9 slots moves it to [now - 12..24 s, now + 216..228 s], since LEZ testnet
/// blocks can be 3 min apart (21071 -> 21072 on 2026-12-17). Not more than the tolerance ahead.
pub fn tx_now_slot(genesis_time: u64) -> u64 {
    now_slot(genesis_time) + 9
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod gas_tests {
    use super::*;

    /// LEZ testnet 2026-12-17: block 21071 at 22:05:35, 21072 at 22:08:35, so an Update sent just
    /// after a block landed ~3 min later, past its window (Period(1442) txs f9be0053, 2ad57192).
    #[test]
    fn tx_now_slot_window_covers_a_three_minute_block_gap() {
        let g = 1_655_733_600;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let start = (g + 12 * tx_now_slot(g)) * 1000;
        let tol = attest_program::NOW_TOLERANCE_MS;
        assert!(
            start - tol <= now_ms - 2_000,
            "a block right after sending is outside the window"
        );
        assert!(
            start + tol >= now_ms + 200_000,
            "a block 200 s later is outside the window"
        );
    }

    /// LEZ v0.4.1 admits a tx into a block only if the block's used exec gas plus its declared
    /// `gas_limit` is <= MAX_GAS_EXEC (10M, `sequencer/core/src/lib.rs:139`). A 10M Update limit
    /// means no other tx can share its block. The limit must cover the measured cycles (executor,
    /// `onetx_cycles_by_non_signers`; that test runs every K under exactly this limit) with margin.
    #[test]
    fn update_gas_limit_covers_measured_cycles_and_leaves_block_room() {
        // (K, largest measured Update cycles at that K over finality/rotation/committee-learning)
        for (k, measured) in [(0, 6_539_551u64), (2, 6_981_423), (170, 8_866_373)] {
            let g = update_gas_limit(k);
            assert!(
                g >= measured + measured / 20,
                "K={k}: {g} < measured {measured} + 5%"
            );
            assert!(g < 10_000_000, "K={k}: {g} fills the whole block");
        }
        // the reference-consumer claim (CLAIM_GAS) fits beside a typical update (K <= 2) in one block
        const {
            assert!(
                CLAIM_GAS >= 577_512 + 577_512 / 2,
                "claim gas below measured + 50%"
            )
        };
        assert!(
            update_gas_limit(2) + CLAIM_GAS <= MAX_GAS_EXEC,
            "typical update leaves no room for a claim"
        );
    }

    /// `max_fee` covers LEZ's reserve at the quoted base fees, also far above the old fixed 64.
    #[test]
    fn max_fee_follows_the_sequencer_base_fee() {
        let g = update_gas_limit(2) as u128;
        for (exec, stor) in [(8u64, 8u64), (64, 64), (500, 120)] {
            let reserve = g * exec as u128 + 100_000 * stor as u128;
            assert!(
                max_fee_for(g as u64, exec, stor) >= reserve,
                "{exec}/{stor}"
            );
        }
        assert!(max_fee_for(g as u64, 500, 120) > (g + 100_000) * 64);
    }

    /// A hostile or broken sequencer quoting a huge base fee cannot make the payer authorize more than the cap.
    #[test]
    fn max_fee_is_capped() {
        let g = update_gas_limit(2);
        assert_eq!(
            capped_max_fee(g, 8, 8, DEFAULT_MAX_FEE_CAP),
            max_fee_for(g, 8, 8)
        );
        assert_eq!(
            capped_max_fee(g, u64::MAX, u64::MAX, DEFAULT_MAX_FEE_CAP),
            DEFAULT_MAX_FEE_CAP
        );
        assert_eq!(capped_max_fee(g, u64::MAX, 8, 5), 5);
        assert!(DEFAULT_MAX_FEE_CAP >= max_fee_for(MAX_GAS_EXEC, 1024, 1024));
    }
}

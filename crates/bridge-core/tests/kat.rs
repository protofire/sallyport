//! Known-answer tests. Expected values were computed independently of this crate (Python
//! hashlib for sha256/borsh/PDA, Foundry `cast` 1.5.1 for keccak, `abi-encode`,
//! `format-bytes32-string` and `wallet address`), so they bind Rust to the Solidity encodings.
mod common;
use bridge_core::*;
use common::*;

fn rk0() -> [u8; 32] {
    rk(&sk(&SEED), &config_id(&config()), &TOK, D, 0)
}

#[test]
fn zone_and_topics() {
    assert_eq!(
        hex(local_zone_id()),
        "8e0006a1db1c46d6b1c0dc59cd05568ba2d31ea0ed366e2c268adbe9269e1cf3"
    );
    assert_eq!(
        hex(deposit_topic0()),
        "7b8033c50ae5dba139b35a4f92bf1257c21954d40291216edcfc992920ef84b4"
    );
    assert_eq!(
        hex(TAG_ROOT),
        "623032322f726f6f742f76310000000000000000000000000000000000000000"
    );
    assert_eq!(
        hex(TAG_REL),
        "623032322f72656c2f7631000000000000000000000000000000000000000000"
    );
}

#[test]
fn config_id_kat() {
    assert_eq!(
        hex(config_id(&config())),
        "54539d6c865f2457d68f80691e61e3248cbfe8f3de63cbc968161e6d30841f4c"
    );
}

#[test]
fn seed_derivations_kat() {
    let cfg = config_id(&config());
    let sk = sk(&SEED);
    assert_eq!(
        hex(sk),
        "a36059739f9f5c57570a8a15f4e8022a0a73e8da5c16f1cf441851ca10083db0"
    );
    let nk0 = nk(&sk, &cfg, &TOK, D, 0);
    assert_eq!(
        hex(nk0),
        "7564a3b8f97d1aa7e39b4d478dc9dd86f42a71374853cb6bae22289c40621dc6"
    );
    assert_eq!(
        hex(commit(&nk0)),
        "41f44f17617de03fc8a51f97c7e8698dcc83923089fe2cd8650fedea32b9f1fc"
    );
    assert_eq!(
        hex(pnf(&nk0)),
        "d12b9a3436b4b5c0c4ccee91e28676a2c9f0078af3347ac48016a128066e033a"
    );
    assert_eq!(
        hex(rk0()),
        "67bac60de6e10d5872c198bfab75dc68ac10be17add954b4a1e42c0bb58d445e"
    );
    assert_eq!(
        hex(ek(&sk, &cfg, 0).unwrap()),
        "3ff2749649cc3ba8352f7e1b9c873122679fd28046502514675afc9de5ff8e5d"
    );
    let r0 = recipient(&sk, &cfg, 0).unwrap();
    assert_eq!(hex(r0), "df9a35e472967f6d6d733667d7cce8ee133663d1");
    assert_eq!(
        hex(burn_commitment(&rk0(), &r0)),
        "baf9037c952a357d0efe5f5c5476bb33814479488e05cf2d34933f2fcfdc4ccb"
    );
    assert_eq!(
        hex(burn_nullifier(&rk0())),
        "9f751cd20a58917c7b6e8e12fe3a6687db74e8c5756c0d712082b10db00c5781"
    );
}

#[test]
fn derivations_separate_inputs() {
    let (cfg, sk) = (config_id(&config()), sk(&SEED));
    let n = nk(&sk, &cfg, &TOK, D, 0);
    assert_ne!(n, nk(&sk, &cfg, &TOK, D, 1));
    assert_ne!(n, nk(&sk, &cfg, &TOK, D + 1, 0));
    assert_ne!(n, nk(&sk, &cfg, &[0; 20], D, 0));
    assert_ne!(n, nk(&sk, &[0; 32], &TOK, D, 0));
    assert_ne!(n, rk(&sk, &cfg, &TOK, D, 0)); // domain tags differ
    assert_ne!(ek(&sk, &cfg, 0), ek(&sk, &cfg, 1));
}

#[test]
fn eth_address_rejects_zero_and_overflow() {
    assert_eq!(eth_address(&[0; 32]), None);
    assert_eq!(eth_address(&[0xff; 32]), None); // >= n
}

#[test]
fn pda_kat() {
    let cfg = config_id(&config());
    let b = bridge();
    let nk0 = nk(&sk(&SEED), &cfg, &TOK, D, 0);
    assert_eq!(
        hex(config_pda(&b, &cfg)),
        "9e9bf179a837f45bbce71ca37cc8ea59438c1a21be4e4998faa3a8934fd377cf"
    );
    assert_eq!(
        hex(token_pda(&b, &cfg, &TOK)),
        "cf2566b02630c8d0b8dad0d43c271ee97b73b65b509cccfdf2560ec135e1924e"
    );
    assert_eq!(
        hex(leaf_pda(&b, &cfg, &TOK, D, 5)),
        "1cd070adc31cb63c706d7b6cbfd6828efe76bd2a4f4a840eda4673b09042958b"
    );
    assert_eq!(
        hex(n_pda(&b, &pnf(&nk0))),
        "8b4b9d493b54ef97e4836fbbe6cc4049342ea6a6a5270920f212af25709c905c"
    );
}

#[test]
fn root_digest_kat() {
    let a = RootAttestation {
        chain_id: CHAIN_ID,
        vault: VAULT,
        config_id: config_id(&config()),
        token: TOK,
        denom: D,
        burn_root: BURN_ROOT,
        count: COUNT,
        lez_height: LEZ_HEIGHT,
        lez_block_hash: LEZ_BLOCK_HASH,
    };
    assert_eq!(
        hex(a.digest()),
        "2eaa319fcc09f10a13eedf9a7490a93db10f2759aa3d100cf85318d30a1339a4"
    );
}

#[test]
fn release_journal_kat() {
    let cfg = config_id(&config());
    let j = ReleaseJournal {
        chain_id: CHAIN_ID,
        vault: VAULT,
        config_id: cfg,
        token: TOK,
        denom: D,
        burn_root: BURN_ROOT,
        nb: burn_nullifier(&rk0()),
        recipient: recipient(&sk(&SEED), &cfg, 0).unwrap(),
        relayer: RELAYER,
        fee: FEE,
    };
    assert_eq!(j.encode().len(), 352);
    assert_eq!(hex(j.encode()), "623032322f72656c2f76310000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000aa36a7000000000000000000000000333333333333333333333333333333333333333354539d6c865f2457d68f80691e61e3248cbfe8f3de63cbc968161e6d30841f4c000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000000000000000000000000000000000000000000000000000000005f5e10088888888888888888888888888888888888888888888888888888888888888889f751cd20a58917c7b6e8e12fe3a6687db74e8c5756c0d712082b10db00c5781000000000000000000000000df9a35e472967f6d6d733667d7cce8ee133663d1000000000000000000000000bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb00000000000000000000000000000000000000000000000000000000000f4240");
    assert_eq!(
        hex(j.digest()),
        "aac582bfaf22cc5465423a0cce75abe37a43665fc4eb1ee73401cc82d5b2ad24"
    );
}

#[test]
fn frontier_layout_and_error_codes() {
    // docs/ARCHITECTURE.md §3.2 says 680 bytes; borsh { leaves: u64, nodes: [[u8; 32]; 20] } is 8 + 640 = 648.
    assert_eq!(borsh::to_vec(&Frontier::default()).unwrap().len(), 648);
    assert_eq!(BURN_TREE_DEPTH, 20);
    assert_eq!(
        [
            ERR_MALFORMED,
            ERR_TOKEN_NOT_LISTED,
            ERR_DENOM_NOT_PERMITTED,
            ERR_CAP_EXCEEDED,
            ERR_FROZEN,
            ERR_INSUFFICIENT_BALANCE,
            ERR_UNAUTHORIZED,
            ERR_TREE_FULL,
            ERR_FEE_MISMATCH,
            ERR_ALREADY_CLAIMED
        ],
        [1001, 1301, 1302, 1303, 1304, 1305, 1306, 1307, 1308, 1250]
    );
}

#[test]
fn token_entry_denom_lookup() {
    let e = TokenEntry {
        tok: TOK,
        decimals: 6,
        denoms: vec![DenomEntry {
            d: D,
            fee_mint: 1,
            fee_burn: 2,
        }],
        supply_cap: 4 * D,
        mint_open: true,
        paused_mint: false,
        paused_burn: false,
    };
    assert_eq!(e.denom(D).unwrap().fee_burn, 2);
    assert!(e.denom(D + 1).is_none());
}

#[test]
fn messages_roundtrip() {
    let m = BridgeMsg::WriteLeaf {
        cfg: [1; 32],
        tok: TOK,
        d: D,
        index: 7,
        b: [2; 32],
    };
    let bytes = borsh::to_vec(&m).unwrap();
    assert_eq!(bytes.len(), 1 + 32 + 20 + 16 + 8 + 32);
    assert_eq!(borsh::from_slice::<BridgeMsg>(&bytes).unwrap(), m);
}

/// The bridge program's `fresh` (create-once PDAs accept a squatted `Holdings`) relies on no real
/// PDA state decoding as `Holdings`: config (318 B), nullifier marker (1 B), leaf (32 B) never; a
/// token state only when its length is 4 + 68·u32le(cfg[..4]), not for any denom/tree count here.
#[test]
fn pda_states_do_not_decode_as_holdings() {
    let holds = |b: &[u8]| borsh::from_slice::<Holdings>(b).is_ok();
    let cs = borsh::to_vec(&ConfigState {
        config: config(),
        paused_mint: false,
        paused_burn: true,
    })
    .unwrap();
    assert_eq!(cs.len(), 318);
    assert!(!holds(&cs));
    assert!(!holds(&[1]));
    for b in 0..=255u8 {
        assert!(!holds(&[b; 32]));
    }
    let cfg = config_id(&config());
    for k in 0..8usize {
        for t in 0..=k {
            let st = TokenState {
                cfg,
                entry: TokenEntry {
                    tok: TOK,
                    decimals: 6,
                    denoms: (0..k as u128)
                        .map(|d| DenomEntry {
                            d: d + 1,
                            fee_mint: 0,
                            fee_burn: 0,
                        })
                        .collect(),
                    supply_cap: u128::MAX,
                    mint_open: true,
                    paused_mint: false,
                    paused_burn: false,
                },
                supply: 7,
                fees: 0,
                trees: (0..t as u128)
                    .map(|d| {
                        (
                            d + 1,
                            Frontier {
                                leaves: 3,
                                nodes: [[9; 32]; BURN_TREE_DEPTH],
                            },
                        )
                    })
                    .collect(),
            };
            assert!(
                !holds(&borsh::to_vec(&st).unwrap()),
                "token state k={k} t={t}"
            );
        }
    }
    // and a squat does decode (so `fresh` overwrites it)
    let squat: Holdings = [((cfg, TOK), 0u128)].into();
    assert!(holds(&borsh::to_vec(&squat).unwrap()));
}

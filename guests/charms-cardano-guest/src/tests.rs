use super::*;
use cbor_event::Sz;
use charms_client::{
    attestation::test_support::{keygen_falcon_1024, sign_falcon_1024},
    cardano_tx::{original_tx_body_hash, original_tx_body_hash_from_raw, policy_id},
};
use charms_data::{Data, SCROLL};
use cml_chain::{
    Serialize as _, Value,
    address::{EnterpriseAddress, RewardAddress},
    assets::{Mint, MultiAsset},
    certs::{Certificate, Url},
    crypto::{AnchorDocHash, Ed25519KeyHash, TransactionHash},
    governance::{Anchor, GovAction, GovActionId, ProposalProcedure, Vote, Voter, VotingProcedure},
    plutus::PlutusData,
    transaction::{
        DatumOption, TransactionBody, TransactionInput, TransactionWitnessSet,
        cbor_encodings::TransactionBodyEncoding,
    },
};
use cml_core::ordered_hash_map::OrderedHashMap;
use pallas_crypto::hash::Hasher;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

const SPELL_VK: [u8; 32] = [0x16; 32];

/// The unparameterized Charms main script, standing in for `V16_CARDANO_SCRIPT`.
const V16_SCRIPT_HEX: &str = "5902210101002229800aba2aba1aba0aab9faab9eaab9dab9a9bae0039bae0024888888889660033001300537540152259800800c5300103d87a80008992cc004006266e9520003300a300b0024bd7044cc00c00c0050091805800a010918049805000cdc3a400091111991194c004c02cdd5000cc03c01e44464b30013008300f37540031325980099b87323322330020020012259800800c00e2646644b30013372201400515980099b8f00a0028800c01901544cc014014c06c0110151bae3014001375a602a002602e00280a8c8c8cc004004dd59806980a1baa300d3014375400844b3001001801c4c8cc896600266e4403000a2b30013371e0180051001803202c899802802980e002202c375c602a0026eacc058004c0600050160a5eb7bdb180520004800a264b3001300a301137540031323322330020020012259800800c528456600266ebc00cc050c0600062946266004004603200280990161bab30163017301730173017301730173017301730173013375400a66e952004330143374a90011980a180a98091baa0014bd7025eb822c8080c050c054c054c054c044dd5180518089baa0018b201e301330103754003164038600a6eb0c020c03cdd5000cc03c00d222259800980400244ca600201d375c005004400c6eb8c04cc040dd5002c56600266e1d200200489919914c0040426eb801200c8028c050004c050c054004c040dd5002c5900e201c1807180780118068021801801a29344d9590031";

/// `(secret_key, public_key)` of a deterministic Falcon-1024 key.
fn falcon_key(seed: u64) -> (Vec<u8>, Vec<u8>) {
    let (secret_key, public_key) = keygen_falcon_1024(&mut ChaCha20Rng::seed_from_u64(seed));
    (secret_key.to_vec(), public_key)
}

fn pins() -> Pins {
    Pins {
        spell_vk: SPELL_VK,
        v16_falcon_pubkey: Some(falcon_key(16).1),
        v16_cardano_script: hex::decode(V16_SCRIPT_HEX).unwrap(),
        ..Pins::default()
    }
}

fn token() -> App {
    App {
        tag: TOKEN,
        identity: B32([0x31; 32]),
        vk: B32([0x32; 32]),
    }
}

/// A token app whose identity differs from [`token`]'s only outside its asset name.
fn token_twin() -> App {
    let mut identity = [0x31; 32];
    identity[..4].fill(0x30);
    App {
        identity: B32(identity),
        ..token()
    }
}

fn scroll(seed: u8) -> App {
    App {
        tag: SCROLL,
        identity: B32([seed; 32]),
        vk: B32([seed + 1; 32]),
    }
}

fn key_address(seed: u8) -> Address {
    let hash = Ed25519KeyHash::from_raw_bytes(&[seed; 28]).unwrap();
    EnterpriseAddress::new(0, Credential::new_pub_key(hash)).to_address()
}

fn script_address(hash: ScriptHash) -> Address {
    EnterpriseAddress::new(0, Credential::new_script(hash)).to_address()
}

fn v16_script(app: &App) -> ScriptHash {
    v16_script_for_vk(&pins().v16_cardano_script, &app.vk)
        .unwrap()
        .0
}

fn spend_address(app: &App) -> Address {
    script_address(v16_script(app))
}

fn burn_address() -> Address {
    script_address(ScriptHash::from(PRE_V16_BURN_SCRIPT_HASH))
}

fn v16_units(app: &App, amount: u64) -> MultiAsset {
    let mut assets = MultiAsset::new();
    assets.set(v16_script(app), asset_name(app), amount);
    assets
}

fn pre_v16_units(app: &App, amount: u64) -> MultiAsset {
    let mut assets = MultiAsset::new();
    assets.set(policy_id(app).0, asset_name(app), amount);
    assets
}

fn output(address: Address, assets: MultiAsset) -> TransactionOutput {
    TransactionOutput::new(address, Value::new(2_000_000, assets), None, None)
}

fn mint(entries: &[(PolicyId, &App, i64)]) -> Option<Mint> {
    let mut mint = Mint::new();
    for (policy, app, amount) in entries {
        mint.set(*policy, asset_name(app), *amount);
    }
    Some(mint)
}

/// A transaction paying `outputs`, spending `[seed; 32]#0`.
fn prev_tx(seed: u8, outputs: Vec<TransactionOutput>) -> Transaction {
    let input = TransactionInput::new(TransactionHash::from([seed; 32]), 0);
    let body = TransactionBody::new(vec![input].into(), outputs, 200_000);
    Transaction::new(body, TransactionWitnessSet::new(), true, None)
}

/// A transaction paying `assets` to a key address.
fn holding(seed: u8, assets: MultiAsset) -> Transaction {
    prev_tx(seed, vec![output(key_address(1), assets)])
}

fn input(prev: &Transaction, index: u64) -> TransactionInput {
    TransactionInput::new(TransactionHash::from(original_tx_body_hash(prev)), index)
}

fn amount(units: u64) -> Data {
    Data::from(&units)
}

/// A spell putting the charms `outs[i]` on output `i`.
fn spell_of(outs: &[Vec<(App, Data)>]) -> NormalizedSpell {
    let mut spell = NormalizedSpell::default();
    for (app, _) in outs.iter().flatten() {
        spell.app_public_inputs.insert(app.clone(), Data::empty());
    }
    let apps: Vec<&App> = spell.app_public_inputs.keys().collect();
    let index = |app: &App| apps.iter().position(|a| *a == app).unwrap() as u32;
    let outs = (outs.iter())
        .map(|charms| {
            (charms.iter())
                .map(|(app, data)| (index(app), data.clone()))
                .collect()
        })
        .collect();
    spell.tx.outs = outs;
    spell
}

fn token_spell(amounts: &[u64]) -> NormalizedSpell {
    let outs: Vec<_> = (amounts.iter())
        .map(|units| vec![(token(), amount(*units))])
        .collect();
    spell_of(&outs)
}

/// A transaction before its spell is proven.
#[derive(Clone)]
struct Draft {
    spell: NormalizedSpell,
    prev_txs: Vec<Transaction>,
    inputs: Vec<TransactionInput>,
    outputs: Vec<TransactionOutput>,
    mint: Option<Mint>,
}

impl Draft {
    /// `spell` spending output 0 of each of `prev_txs`.
    fn new(
        spell: NormalizedSpell,
        prev_txs: Vec<Transaction>,
        outputs: Vec<TransactionOutput>,
        mint: Option<Mint>,
    ) -> Self {
        let inputs = prev_txs.iter().map(|prev| input(prev, 0)).collect();
        Self {
            spell,
            prev_txs,
            inputs,
            outputs,
            mint,
        }
    }

    /// The transaction with a trailing datum output carrying `(spell, proof, identity)`.
    fn tx(&self, proof: Proof) -> Transaction {
        let permutation: Vec<u32> = (0..self.inputs.len() as u32).collect();
        let datum = util::write(&(&self.spell, proof, permutation)).unwrap();
        let mut outputs = self.outputs.clone();
        outputs.push(TransactionOutput::new(
            key_address(9),
            Value::from(1_000_000u64),
            Some(DatumOption::new_datum(PlutusData::new_bytes(datum))),
            None,
        ));
        let mut body = TransactionBody::new(self.inputs.clone().into(), outputs, 200_000);
        body.mint = self.mint.clone();
        Transaction::new(body, TransactionWitnessSet::new(), true, None)
    }

    /// The transaction carrying a proof of its committed spell under `spell_vk` and `host_chain`
    /// by the Falcon key of `seed`.
    fn proven_for(&self, spell_vk: &[u8; 32], host_chain: Chain, seed: u64) -> Transaction {
        let committed = CardanoTx::Simple(self.tx(vec![]))
            .spell_for_display()
            .unwrap();
        let public_values = to_serialized_pv(CURRENT_VERSION, spell_vk, host_chain, &committed);
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let proof = sign_falcon_1024(&falcon_key(seed).0, &public_values, &mut rng).unwrap();
        self.tx(proof)
    }

    /// The transaction carrying a proof of its committed spell under `spell_vk` by the Falcon key
    /// of `seed`.
    fn proven_by(&self, spell_vk: &[u8; 32], seed: u64) -> Transaction {
        self.proven_for(spell_vk, Chain::Cardano, seed)
    }

    fn proven(&self) -> Transaction {
        self.proven_by(&SPELL_VK, 16)
    }

    fn stdin_for(&self, tx: &Transaction) -> Vec<u8> {
        let prev_txs_cbor = self.prev_txs.iter().map(|tx| tx.to_cbor_bytes()).collect();
        util::write(&CardanoSignInput {
            tx_cbor: tx.to_cbor_bytes(),
            prev_txs_cbor,
        })
        .unwrap()
    }

    fn process(&self) -> anyhow::Result<Vec<u8>> {
        process(&self.stdin_for(&self.proven()), &pins())
    }
}

#[track_caller]
fn assert_rejected(result: anyhow::Result<Vec<u8>>, expected: &str) {
    let err = format!("{:#}", result.unwrap_err());
    assert!(err.contains(expected), "expected {expected:?}, got {err:?}");
}

/// Spends 1000 v16 units of [`token`] and mints 500 more.
fn minting() -> Draft {
    Draft::new(
        token_spell(&[1500]),
        vec![holding(0xa1, v16_units(&token(), 1000))],
        vec![output(key_address(2), v16_units(&token(), 1500))],
        mint(&[(v16_script(&token()), &token(), 500)]),
    )
}

#[test]
fn a_proven_mint_yields_the_original_body_hash() {
    let draft = minting();
    let tx = draft.proven();
    let body_hash = process(&draft.stdin_for(&tx), &pins()).unwrap();
    assert_eq!(body_hash, original_tx_body_hash(&tx));

    // A proof committed for another host chain must be rejected by the Cardano signer guest.
    let btc_proven = draft.proven_for(&SPELL_VK, Chain::Bitcoin, 16);
    assert_rejected(
        process(&draft.stdin_for(&btc_proven), &pins()),
        "the spell proof does not verify",
    );
}

#[test]
fn the_body_hash_covers_the_body_bytes_as_sent() {
    let draft = minting();
    let mut tx = draft.proven();
    tx.body.encodings = Some(TransactionBodyEncoding {
        fee_encoding: Some(Sz::Eight),
        ..Default::default()
    });
    let raw = tx.to_cbor_bytes();
    let canonical = *Hasher::<256>::hash(&tx.body.to_canonical_cbor_bytes());

    let body_hash = process(&draft.stdin_for(&tx), &pins()).unwrap();
    assert_eq!(body_hash, original_tx_body_hash_from_raw(&raw).unwrap());
    assert_ne!(body_hash, canonical, "the fee is not minimally encoded");
}

#[test]
fn unset_pins_fail_closed() {
    let stdin = minting().stdin_for(&minting().proven());
    let pinned = pins();
    for (unset, expected) in [
        (Pins::default(), "SPELL_VK is not pinned"),
        (
            Pins {
                v16_falcon_pubkey: None,
                ..pinned.clone()
            },
            "V16_FALCON_PUBKEY is not pinned",
        ),
        (
            Pins {
                v16_cardano_script: vec![],
                ..pinned
            },
            "V16_CARDANO_SCRIPT is not pinned",
        ),
    ] {
        assert_rejected(process(&stdin, &unset), expected);
    }
}

#[test]
fn the_compiled_pins_decode() {
    compiled_pins();
}

#[test]
fn only_a_proof_under_the_pinned_keys_is_accepted() {
    let draft = minting();
    let rejected = |tx: &Transaction| process(&draft.stdin_for(tx), &pins());

    assert_rejected(
        rejected(&draft.proven_by(&[0x17; 32], 16)),
        "does not verify",
    );
    assert_rejected(rejected(&draft.proven_by(&SPELL_VK, 17)), "does not verify");
    assert_rejected(rejected(&draft.tx(vec![0; 1280])), "does not verify");

    let mut moved = draft.proven();
    moved.body.outputs[0] = output(key_address(3), v16_units(&token(), 1500));
    assert_rejected(rejected(&moved), "does not verify");

    assert_rejected(
        process(&[0x80], &pins()),
        "could not decode CardanoSignInput",
    );
}

#[test]
fn prev_txs_must_hold_every_spent_output() {
    let draft = minting();

    let mut missing = draft.clone();
    missing.prev_txs.clear();
    assert_rejected(missing.process(), "lacks the transaction of");

    let mut tampered = draft.clone();
    tampered.prev_txs[0].body.outputs[0] = output(key_address(1), v16_units(&token(), 5000));
    assert_rejected(tampered.process(), "lacks the transaction of");

    let mut duplicate = draft.clone();
    duplicate.prev_txs.push(duplicate.prev_txs[0].clone());
    assert_rejected(duplicate.process(), "lists a transaction twice");

    let mut absent = draft.clone();
    absent.inputs = vec![input(&absent.prev_txs[0], 1)];
    assert_rejected(absent.process(), "does not exist");

    let mut twice = draft;
    twice.inputs.push(twice.inputs[0].clone());
    assert_rejected(twice.process(), "is spent twice");
}

#[test]
fn outputs_carry_exactly_the_spell_tokens() {
    let draft = minting();

    let mut stray = draft.clone();
    stray
        .outputs
        .push(output(key_address(3), v16_units(&token(), 1)));
    stray.mint = mint(&[(v16_script(&token()), &token(), 501)]);
    assert_rejected(stray.process(), "output 1 must carry exactly 0 v16 units");

    let mut short = draft.clone();
    short.outputs = vec![output(key_address(2), v16_units(&token(), 1400))];
    short.mint = mint(&[(v16_script(&token()), &token(), 400)]);
    assert_rejected(
        short.process(),
        "output 0 must carry exactly 1500 v16 units",
    );

    let mut nft = draft.clone();
    let nft_app = App {
        tag: NFT,
        ..token()
    };
    nft.spell = spell_of(&[vec![(token(), amount(1500)), (nft_app, amount(1))]]);
    assert_rejected(nft.process(), "cannot carry NFT charms");

    let mut twins = draft;
    twins.spell = spell_of(&[vec![(token(), amount(1500)), (token_twin(), amount(0))]]);
    assert_rejected(twins.process(), "token apps share the v16 asset");
}

/// [`minting`] plus the charms `scrolls` at output 1.
fn creating_scrolls(scrolls: &[App], scrolls_address: Address) -> Draft {
    let mut draft = minting();
    let scrolls = scrolls.iter().map(|app| (app.clone(), Data::empty()));
    draft.spell = spell_of(&[vec![(token(), amount(1500))], scrolls.collect()]);
    draft
        .outputs
        .push(output(scrolls_address, MultiAsset::new()));
    draft
}

fn creating_scroll(scrolls_address: Address) -> Draft {
    creating_scrolls(&[scroll(0x51)], scrolls_address)
}

#[test]
fn a_scrolls_charm_sits_alone_at_its_spend_script() {
    creating_scroll(spend_address(&scroll(0x51)))
        .process()
        .unwrap();

    assert_rejected(
        creating_scroll(key_address(3)).process(),
        "output 1 must pay the v16 spend script",
    );
    assert_rejected(
        creating_scroll(spend_address(&scroll(0x61))).process(),
        "output 1 must pay the v16 spend script",
    );

    let mut bare = minting();
    bare.outputs
        .push(output(spend_address(&token()), MultiAsset::new()));
    assert_rejected(bare.process(), "output 1 pays a v16 spend script without");

    let crowded = creating_scrolls(&[scroll(0x51), scroll(0x61)], spend_address(&scroll(0x51)));
    assert_rejected(crowded.process(), "more than one non-token app");
}

#[test]
fn a_spent_scrolls_output_needs_its_app_in_the_spell() {
    let scrolls_output = prev_tx(
        0xa2,
        vec![output(spend_address(&scroll(0x51)), MultiAsset::new())],
    );
    let respend = Draft::new(
        spell_of(&[vec![(scroll(0x51), Data::empty())]]),
        vec![scrolls_output.clone()],
        vec![output(spend_address(&scroll(0x51)), MultiAsset::new())],
        None,
    );
    respend.process().unwrap();

    let mut omitted = minting();
    omitted.prev_txs.push(scrolls_output);
    omitted.inputs.push(input(&omitted.prev_txs[1], 0));
    assert_rejected(
        omitted.process(),
        "input 1 is locked by a script other than",
    );

    let mut burn_locked = minting();
    burn_locked.prev_txs.push(prev_tx(
        0xa3,
        vec![output(burn_address(), MultiAsset::new())],
    ));
    burn_locked.inputs.push(input(&burn_locked.prev_txs[1], 0));
    assert_rejected(
        burn_locked.process(),
        "input 1 is locked by a script other than",
    );
}

#[test]
fn the_mint_is_exactly_the_spells_net_token_flow() {
    let v16 = v16_script(&token());
    let transfer = |amount: u64, mint| {
        Draft::new(
            token_spell(&[amount]),
            vec![holding(0xa1, v16_units(&token(), 1000))],
            vec![output(key_address(2), v16_units(&token(), amount))],
            mint,
        )
    };

    assert_rejected(
        transfer(1000, None).process(),
        "mints no v16 CNTs, burns none",
    );
    transfer(600, mint(&[(v16, &token(), -400)]))
        .process()
        .unwrap();

    let mut beamed = transfer(1000, mint(&[(v16, &token(), -1000)]));
    beamed.spell.tx.beamed_outs = Some(BTreeMap::from([(0, B32([0x07; 32]))]));
    beamed.outputs = vec![output(key_address(2), MultiAsset::new())];
    beamed.process().unwrap();

    let mut short = minting();
    short.mint = mint(&[(v16, &token(), 499)]);
    assert_rejected(short.process(), "tx.body.mint has 499");

    let mut unlisted_policy = minting();
    let other_policy = ScriptHash::from([0x09; 28]);
    unlisted_policy.mint = mint(&[(v16, &token(), 500), (other_policy, &token(), 1)]);
    assert_rejected(unlisted_policy.process(), "tx.body.mint has 1");

    let mut unlisted_asset = minting();
    unlisted_asset.mint = mint(&[(v16, &token(), 500), (v16, &token_twin(), 1)]);
    assert_rejected(unlisted_asset.process(), "tx.body.mint has 1");
}

#[test]
fn the_pre_v16_policy_is_the_proxy_policy() {
    let pre_v16 = v16_script_for_vk(CHARMS_APP_PROXY_SCRIPT, &token().vk)
        .unwrap()
        .0;
    assert_eq!(pre_v16, policy_id(&token()).0);
}

/// Migrates 1000 pre-v16 units of [`token`] to v16, minting `mint`.
fn migrating(outputs: Vec<TransactionOutput>, mint: Option<Mint>) -> Draft {
    Draft::new(
        token_spell(&[1000]),
        vec![holding(0xa4, pre_v16_units(&token(), 1000))],
        outputs,
        mint,
    )
}

#[test]
fn pre_v16_tokens_migrate_by_burning_or_locking_them() {
    let (v16, pre_v16) = (v16_script(&token()), policy_id(&token()).0);
    let migrated = || output(key_address(2), v16_units(&token(), 1000));

    migrating(
        vec![migrated()],
        mint(&[(v16, &token(), 1000), (pre_v16, &token(), -1000)]),
    )
    .process()
    .unwrap();

    migrating(
        vec![
            migrated(),
            output(burn_address(), pre_v16_units(&token(), 1000)),
        ],
        mint(&[(v16, &token(), 1000)]),
    )
    .process()
    .unwrap();

    let mut both = v16_units(&token(), 1000);
    both.set(pre_v16, asset_name(&token()), 1000);
    assert_rejected(
        migrating(
            vec![output(key_address(2), both)],
            mint(&[(v16, &token(), 1000)]),
        )
        .process(),
        "output 0 carries pre-v16 units of",
    );

    assert_rejected(
        Draft::new(
            token_spell(&[5]),
            vec![holding(0xa5, MultiAsset::new())],
            vec![
                output(key_address(2), v16_units(&token(), 5)),
                output(burn_address(), pre_v16_units(&token(), 5)),
            ],
            mint(&[(v16, &token(), 5), (pre_v16, &token(), 5)]),
        )
        .process(),
        "mints pre-v16 units of",
    );
}

#[test]
fn trailing_stdin_and_datum_bytes_are_rejected() {
    let draft = minting();
    let tx = draft.proven();
    let mut stdin = draft.stdin_for(&tx);
    assert!(process(&stdin, &pins()).is_ok());

    stdin.push(0x00);
    assert_rejected(process(&stdin, &pins()), "trailing bytes");

    let mut tx_with_trailing_datum = tx;
    let datum_out = tx_with_trailing_datum.body.outputs.last_mut().unwrap();
    let mut datum = extract_single_bytes_datum(&[datum_out.clone()]).unwrap();
    datum.push(0x00);
    *datum_out = TransactionOutput::new(
        key_address(9),
        Value::from(1_000_000u64),
        Some(DatumOption::new_datum(PlutusData::new_bytes(datum))),
        None,
    );
    assert_rejected(
        process(&draft.stdin_for(&tx_with_trailing_datum), &pins()),
        "trailing bytes",
    );
}

#[test]
fn disallowed_body_fields_are_rejected_on_spell_and_beam_out_txs() {
    let mut beamed = Draft::new(
        token_spell(&[1000]),
        vec![holding(0xa1, v16_units(&token(), 1000))],
        vec![output(key_address(2), MultiAsset::new())],
        mint(&[(v16_script(&token()), &token(), -1000)]),
    );
    beamed.spell.tx.beamed_outs = Some(BTreeMap::from([(0, B32([0x07; 32]))]));

    for (label, base) in [("spell", minting()), ("beam_out", beamed)] {
        let mut with_withdrawals = base.proven();
        with_withdrawals.body.withdrawals = Some(OrderedHashMap::from_iter([(
            RewardAddress::new(0, Credential::new_script(ScriptHash::from([0xaa; 28]))),
            0,
        )]));
        assert_rejected(
            process(&base.stdin_for(&with_withdrawals), &pins()),
            "withdrawals",
        );

        let mut with_certs = base.proven();
        with_certs.body.certs = Some(
            vec![Certificate::new_stake_registration(Credential::new_script(
                ScriptHash::from([0xbb; 28]),
            ))]
            .into(),
        );
        assert_rejected(process(&base.stdin_for(&with_certs), &pins()), "certs");

        let mut with_voting = base.proven();
        with_voting.body.voting_procedures = Some(OrderedHashMap::from_iter([(
            Voter::new_d_rep_script_hash(ScriptHash::from([0xcc; 28])),
            OrderedHashMap::from_iter([(
                GovActionId::new(TransactionHash::from([0xdd; 32]), 0),
                VotingProcedure::new(Vote::Yes, None),
            )]),
        )]));
        assert_rejected(
            process(&base.stdin_for(&with_voting), &pins()),
            "voting_procedures",
        );

        let mut with_proposals = base.proven();
        with_proposals.body.proposal_procedures = Some(
            vec![ProposalProcedure::new(
                0,
                RewardAddress::new(0, Credential::new_pub_key(Ed25519KeyHash::from([0xee; 28]))),
                GovAction::new_info_action(),
                Anchor::new(
                    Url::new("https://example.com".to_string()).unwrap(),
                    AnchorDocHash::from([0xff; 32]),
                ),
            )]
            .into(),
        );
        assert_rejected(
            process(&base.stdin_for(&with_proposals), &pins()),
            "proposal_procedures",
        );

        // Control: without those fields, both spell and beam-out txs still pass.
        base.process()
            .unwrap_or_else(|e| panic!("{label} control failed: {e:#}"));
    }
}

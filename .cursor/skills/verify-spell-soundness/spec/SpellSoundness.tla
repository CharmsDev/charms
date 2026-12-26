--------------------------- MODULE SpellSoundness ---------------------------
(*
 * Formal model of Charms V16 core ZK spell verification:
 *   - guests/charms-spell-checker/src/lib.rs :: process
 *   - charms-client/src/lib.rs :: is_correct_with_pins, ensure_unique_prev_txids,
 *       prev_spells, well_formed, to_tx,
 *       ensure_no_orphan_versioned_apps, check_input_apps_are_referenced,
 *       check_prev_versioned_apps_consistency, check_app_version_continuity,
 *       collect_version_changed_apps, authorize_version_changes,
 *       check_scroll_outputs_not_beamed, host_chain,
 *       ensure_non_beam_prev_txs_match_host_chain,
 *       beaming_txs_have_finality_proofs_with_pins, host_scrolls, hosting_tx
 *   - charms-app-runner/src/lib.rs :: AppRunner::run_all, verify_app_binary
 *   - charms-data/src/lib.rs :: is_simple_transfer, token_amounts_balanced
 *   - charms-client/src/utxo_tx.rs :: verify_committed_spell
 *   - charms-client/src/bitcoin_tx.rs :: BitcoinTx::virtual_spell,
 *       LitecoinTx::virtual_spell
 *   - charms-client/src/litecoin_tx.rs :: LitecoinCarried::proven_final
 *
 * Sync commit: b07ee781fe64b879682b62743436fa4f773da8ba
 *
 * Each step models one spell transaction submitted to
 * `charms_client::is_correct` (as asserted inside the SP1 zkVM guest
 * `charms_spell_checker::run`) and accepted onto the ledger.
 *
 * Actions are factored by protocol operation (`DirectSpendSpell`,
 * `BeamOutSpell`, `ScrollsSpendSpell`, `BeamClaimSpell`, `DualInputSpendSpell`,
 * `Done`) so counterexamples are short and named cleanly while exploring all
 * interactions across direct spends, cross-chain beaming, Scrolls output
 * binding, multi-input version consistency, and 2-hop transaction chains.
 *)

EXTENDS Naturals, Sequences, FiniteSets

CONSTANT MaxSteps

(* -------------------------------------------------------------------------- *)
(* Domains                                                                    *)
(* -------------------------------------------------------------------------- *)

Chains == {"btc", "ltc"}

(* On-chain spell wire encoding:
 *   - "plain":     no spell
 *   - "witness":   Bitcoin v0..v8 Taproot-witness spell
 *   - "op_return": v9..v16 OP_RETURN spell *)
Encodings == {"plain", "witness", "op_return"}

(* Prover-supplied wrapper(s) for a single TxId in `SpellProverInput.prev_txs`.
 * BitcoinTx and LitecoinTx share identical wire bytes and SHA256d TxIds, so a
 * prover can supply "btc", "ltc", or duplicate entries ("btc_then_ltc"). *)
PrevTxTags == {"btc", "ltc", "btc_then_ltc"}

(* VersionedApp entries for `vk1` in `NormalizedSpell.versioned_apps`:
 *   - "none":   absent (simple / immutable app)
 *   - "v1_h1":  (version = 1, wasm_hash = h1) -- validly signed by vk1
 *   - "v2_h2":  (version = 2, wasm_hash = h2) -- validly signed by vk1
 *   - "v0_h0":  (version = 0, wasm_hash = h0) -- validly signed frozen v0
 *   - "v1_bad": (version = 1, wasm_hash = h_bad) -- unsigned / tampered hash
 *   - "v0_bad": (version = 0, wasm_hash = h_bad) -- unsigned / tampered hash *)
VerModes == {"none", "v1_h1", "v2_h2", "v0_h0", "v1_bad", "v0_bad"}

ValidSignedVerModes == {"v1_h1", "v2_h2", "v0_h0"}

AppXValues == {"empty", "nonempty"}

(* Prover-supplied `app_input` in `SpellProverInput`:
 *   - "none":          app_input = None
 *   - "some_unsigned": app_input = Some(empty or unsigned binary)
 *   - "some_signed":   app_input = Some(valid binary + valid BIP-340 sig if versioned) *)
AppInputModes == {"none", "some_unsigned", "some_signed"}

(* -------------------------------------------------------------------------- *)
(* Helpers mirroring charms-client / charms-app-runner / charms-data          *)
(* -------------------------------------------------------------------------- *)

(* `hosting_tx` (charms-client/src/lib.rs:1031-1034):
 * `prev_txs.iter().find(...)` returns the FIRST entry matching the TxId. *)
FirstTag(tagMode) ==
    CASE tagMode = "btc"          -> "btc"
      [] tagMode = "ltc"          -> "ltc"
      [] tagMode = "btc_then_ltc" -> "btc"

(* `prev_spells` (lib.rs:251-268) and `by_txid` (lib.rs:898):
 * `.collect::<BTreeMap<TxId, _>>()` retains the LAST entry for duplicate TxIds. *)
LastTag(tagMode) ==
    CASE tagMode = "btc"          -> "btc"
      [] tagMode = "ltc"          -> "ltc"
      [] tagMode = "btc_then_ltc" -> "ltc"

VerNum(vm) ==
    CASE vm = "v0_h0"  -> 0
      [] vm = "v0_bad" -> 0
      [] vm = "v1_h1"  -> 1
      [] vm = "v1_bad" -> 1
      [] vm = "v2_h2"  -> 2
      [] OTHER         -> 99

VerHash(vm) ==
    CASE vm = "v0_h0"  -> "h0"
      [] vm = "v1_h1"  -> "h1"
      [] vm = "v2_h2"  -> "h2"
      [] vm = "v1_bad" -> "h_bad"
      [] vm = "v0_bad" -> "h_bad"
      [] OTHER         -> "none"

(* `BitcoinTx::virtual_spell` vs `LitecoinTx::virtual_spell`
 * (charms-client/src/bitcoin_tx.rs:115-134, 174-201):
 * BitcoinTx parses both OP_RETURN and v0..v8 Taproot-witness spells.
 * LitecoinTx parses ONLY OP_RETURN; on a Taproot-witness tx it returns an
 * empty virtual spell (no charms, no versioned_apps, no beamed_outs). *)
VirtualSpell(txRec, tagMode) ==
    LET effectiveTag == LastTag(tagMode)
        extracts ==
            \/ txRec.enc = "op_return"
            \/ (txRec.enc = "witness" /\ effectiveTag = "btc")
    IN IF extracts
       THEN [ amount   |-> txRec.amount,
              verMode  |-> txRec.verMode,
              beamedTo |-> txRec.beamedTo ]
       ELSE [ amount   |-> 0,
              verMode  |-> "none",
              beamedTo |-> 0 ]

(* `BitcoinTx::proven_final` (SHA256d PoW) vs `LitecoinCarried::proven_final`
 * (Scrypt PoW): a finality proof validates only under its true chain variant. *)
ProvenFinal(txRec, tagMode) ==
    txRec.final /\ (LastTag(tagMode) = txRec.chain)

(* `check_prev_versioned_apps_consistency` (charms-client/src/lib.rs:716-742):
 * All prev_spells pinning the same (vk, version) must agree on wasm_hash. *)
PrevVersionsConsistent(vs1, vs2) ==
    (vs1.verMode /= "none" /\ vs2.verMode /= "none" /\ VerNum(vs1.verMode) = VerNum(vs2.verMode))
        => (VerHash(vs1.verMode) = VerHash(vs2.verMode))

(* `check_app_version_continuity` (charms-client/src/lib.rs:770-891) for one
 * spent input whose source virtual spell is `srcVs`. *)
InputVersionContinuity(srcVs, curVer, appListed) ==
    IF srcVs.amount = 0 THEN TRUE
    ELSE IF srcVs.verMode = "none" THEN
        (* Simple (immutable) app cannot retroactively become versioned. *)
        curVer = "none"
    ELSE IF ~appListed THEN
        (* Local tolerance in check_app_version_continuity; rejected earlier
         * by check_input_apps_are_referenced in full is_correct. *)
        TRUE
    ELSE
        /\ curVer /= "none"
        /\ IF VerNum(srcVs.verMode) = 0
           THEN VerNum(curVer) = 0
           ELSE (VerNum(curVer) = 0 \/ VerNum(curVer) >= VerNum(srcVs.verMode))
        /\ (VerNum(curVer) = VerNum(srcVs.verMode) => VerHash(curVer) = VerHash(srcVs.verMode))

(* A spent charm from a verified spell already pins `vk1` to the exact `(version, wasm_hash)`. *)
InputPinned(srcVs, curVer) ==
    /\ srcVs.amount > 0
    /\ curVer /= "none"
    /\ srcVs.verMode = curVer

(* `collect_version_changed_apps_with_plain_cardano` (charms-client/src/lib.rs):
 * flags any spent charm whose pin does not match `curVer`, and any listed
 * versioned app not already pinned by at least one spent charm. *)
InputVersionChanged(srcVs, curVer) ==
    /\ srcVs.amount > 0
    /\ curVer /= "none"
    /\ srcVs.verMode /= curVer

SingleInputVersionChanged(srcVs, curVer, appListed) ==
    \/ InputVersionChanged(srcVs, curVer)
    \/ (appListed /\ curVer /= "none" /\ ~InputPinned(srcVs, curVer))

DualInputVersionChanged(vs1, vs2, curVer, appListed) ==
    \/ InputVersionChanged(vs1, curVer)
    \/ InputVersionChanged(vs2, curVer)
    \/ (appListed /\ curVer /= "none" /\ ~InputPinned(vs1, curVer) /\ ~InputPinned(vs2, curVer))

(* Specification-level ground truth for whether the prover-supplied binary
 * witness (`appInputMode`) is cryptographically valid for `curVer`:
 *   - simple app (`curVer = "none"`): binary hash equals `vk` (`some_signed`)
 *   - versioned app: binary has a valid BIP-340 signature for `curVer`
 *     (`some_signed` AND `curVer \in ValidSignedVerModes`).
 * Kept strictly independent from `CanRunValidBinary` (which models
 * `AppRunner::verify_app_binary`) so a broken signature or hash check in the
 * implementation cannot falsely label an unsigned run as signature-valid. *)
WitnessBinaryValid(curVer, appInputMode) ==
    /\ appInputMode = "some_signed"
    /\ (curVer = "none" \/ curVer \in ValidSignedVerModes)

(* Models `AppRunner::verify_app_binary` (charms-app-runner/src/lib.rs):
 * Accepts only a valid binary (matching `SHA256(wasm) == vk` for simple
 * apps, or BIP-340 signature + `__app_version() == va.version` for versioned).
 * Used ONLY for verifier acceptance and execution; never for `sigValid`. *)
CanRunValidBinary(curVer, appInputMode) ==
    /\ appInputMode = "some_signed"
    /\ (curVer = "none" \/ curVer \in ValidSignedVerModes)

(* `authorize_version_changes` + `match app_input` in `is_correct`
 * (charms-client/src/lib.rs:513-545) + `AppRunner::run_all`
 * (charms-app-runner/src/lib.rs:550-594) + `is_simple_transfer`
 * (charms-data/src/lib.rs:622-641).
 * Returns only verifier acceptance (`ok`) and execution (`ran`); witness
 * validity is derived independently via `WitnessBinaryValid`. *)
AppExecutionOutcome(appListed, appX, inAmount, outAmount, curVer, versionChanged, appInputMode) ==
    LET isSimple == (inAmount = outAmount)
    IN IF ~appListed THEN
           [ ok |-> ~versionChanged, ran |-> FALSE ]
       ELSE IF versionChanged /\ appInputMode = "none" THEN
           [ ok |-> FALSE, ran |-> FALSE ]
       ELSE IF appInputMode = "none" THEN
           (* charms-client/src/lib.rs: checks both is_simple_transfer and x.is_empty(). *)
           [ ok |-> isSimple /\ appX = "empty", ran |-> FALSE ]
       ELSE IF ~versionChanged /\ appX = "empty" /\ isSimple THEN
           (* charms-app-runner/src/lib.rs:571-576: simple-transfer fast path. *)
           [ ok |-> TRUE, ran |-> FALSE ]
       ELSE
           (* charms-app-runner/src/lib.rs:579-591: execute binary & verify sig. *)
           LET accepted == CanRunValidBinary(curVer, appInputMode)
           IN [ ok |-> accepted, ran |-> accepted ]

(* Independent continuity specification for `VersionContinuityPreserved`. *)
IndependentContinuityCheck(srcVs, curVer, appRan, ranSigValid) ==
    IF srcVs.amount = 0 THEN TRUE
    ELSE IF srcVs.verMode = "none" THEN
        curVer = "none"
    ELSE
        /\ curVer /= "none"
        /\ IF VerNum(srcVs.verMode) = 0
           THEN VerNum(curVer) = 0 /\ VerHash(curVer) = VerHash(srcVs.verMode)
           ELSE (VerNum(curVer) = 0 \/ VerNum(curVer) >= VerNum(srcVs.verMode))
        /\ (VerNum(curVer) = VerNum(srcVs.verMode) => VerHash(curVer) = VerHash(srcVs.verMode))
        /\ (VerNum(curVer) /= VerNum(srcVs.verMode) => (appRan /\ ranSigValid))

(* `host_scrolls` (charms-client/src/lib.rs):
 * Selects Scrolls Schnorr pubkey from `host_chain` (resolved from `tx_ins[0]`). *)
HostScrollsOk(hasScroll, scrollKey, hostTagMode) ==
    IF ~hasScroll THEN TRUE
    ELSE scrollKey = FirstTag(hostTagMode)

(* `ensure_unique_prev_txids` (charms-client/src/lib.rs):
 * Rejects duplicate TxIds in `prev_txs`. *)
UniquePrevTxId(tagMode) ==
    tagMode /= "btc_then_ltc"

(* `charms_spell_checker::process` + `verify_committed_spell` (charms-client/src/utxo_tx.rs):
 * v16 public values commit `(spell_vk, host_chain, spell)`, and each chain's
 * verifier checks the proof against its own `Chain`, so an on-chain spell
 * hosted on `realHostChain` only verifies when `committedHost = realHostChain`. *)
HostChainVerified(committedHost, realHostChain) ==
    committedHost = realHostChain

(* `ensure_non_beam_prev_txs_match_host_chain` (charms-client/src/lib.rs):
 * Every direct input and reference prev_tx must have the same chain tag as `host_chain`. *)
DirectPrevTxMatchesHost(committedHost, tagMode) ==
    FirstTag(tagMode) = committedHost

(* `check_scroll_outputs_not_beamed` (charms-client/src/lib.rs):
 * An output index cannot appear in both `tx.scrolls` and `tx.beamed_outs`. *)
ScrollNotBeamedOk(hasScroll, isBeamed) ==
    ~(hasScroll /\ isBeamed)

(* -------------------------------------------------------------------------- *)
(* Genesis ledger transactions (pre-existing confirmed UTXOs, output index 0) *)
(* -------------------------------------------------------------------------- *)

GenesisTxCount == 8

(* Candidate beaming destination UTXOs for `BeamOutSpell`:
 *   - 2: unenchanted Litecoin placeholder
 *   - 3: enchanted legacy Bitcoin v8 Taproot-witness UTXO
 *   - 4: enchanted Bitcoin v16 OP_RETURN UTXO *)
BeamDestTargets == {2, 3, 4}

GenesisTxs ==
    [ id \in 1..GenesisTxCount |->
        CASE id = 1 ->
            (* Plain Bitcoin UTXO (no charms, no spell) *)
            [ chain |-> "btc", enc |-> "plain", final |-> TRUE,
              amount |-> 0, verMode |-> "none", beamedTo |-> 0, pinAuth |-> TRUE ]
          [] id = 2 ->
            (* Plain Litecoin UTXO (Litecoin host & beaming destination placeholder) *)
            [ chain |-> "ltc", enc |-> "plain", final |-> TRUE,
              amount |-> 0, verMode |-> "none", beamedTo |-> 0, pinAuth |-> TRUE ]
          [] id = 3 ->
            (* Legacy Bitcoin v8 Taproot-witness spell carrying 1 simple token *)
            [ chain |-> "btc", enc |-> "witness", final |-> TRUE,
              amount |-> 1, verMode |-> "none", beamedTo |-> 0, pinAuth |-> TRUE ]
          [] id = 4 ->
            (* Bitcoin v16 OP_RETURN spell carrying 1 versioned token at v1_h1 *)
            [ chain |-> "btc", enc |-> "op_return", final |-> TRUE,
              amount |-> 1, verMode |-> "v1_h1", beamedTo |-> 0, pinAuth |-> TRUE ]
          [] id = 5 ->
            (* Bitcoin v16 OP_RETURN spell carrying 1 frozen versioned token at v0_h0 *)
            [ chain |-> "btc", enc |-> "op_return", final |-> TRUE,
              amount |-> 1, verMode |-> "v0_h0", beamedTo |-> 0, pinAuth |-> TRUE ]
          [] id = 6 ->
            (* Unfinalized Bitcoin v16 beamed-out token targeting placeholder tx 2 *)
            [ chain |-> "btc", enc |-> "op_return", final |-> FALSE,
              amount |-> 1, verMode |-> "v1_h1", beamedTo |-> 2, pinAuth |-> TRUE ]
          [] id = 7 ->
            (* Finalized Bitcoin v16 beamed-out token targeting placeholder tx 2 *)
            [ chain |-> "btc", enc |-> "op_return", final |-> TRUE,
              amount |-> 1, verMode |-> "v1_h1", beamedTo |-> 2, pinAuth |-> TRUE ]
          [] id = 8 ->
            (* Finalized Bitcoin v16 beamed-out token targeting enchanted witness tx 3 *)
            [ chain |-> "btc", enc |-> "op_return", final |-> TRUE,
              amount |-> 1, verMode |-> "v1_h1", beamedTo |-> 3, pinAuth |-> TRUE ]
    ]

CleanAudit ==
    [ active |-> FALSE,
      appListed |-> FALSE,
      appX |-> "empty",
      appRan |-> FALSE,
      sigValid |-> FALSE,
      verMode |-> "none",
      pinAuth |-> TRUE,
      spentRealCharm |-> FALSE,
      spentSeenCharm |-> FALSE,
      inAmountSeen |-> 0,
      outAmount |-> 0,
      hostChainReal |-> "btc",
      hasScroll |-> FALSE,
      isBeamedOut |-> FALSE,
      scrollsUsedKey |-> "none",
      prevTxHostTag |-> "btc",
      prevTxSpellTag |-> "btc",
      continuityOk |-> TRUE,
      beamingOk |-> TRUE ]

(* -------------------------------------------------------------------------- *)
(* State variables                                                            *)
(* -------------------------------------------------------------------------- *)

VARIABLES
    txs,         \* Ledger transactions [1..txCount -> compact on-chain record]
    txCount,     \* Number of transactions in `txs`
    spent,       \* Set of TxIds whose output 0 has been spent on-chain
    beamClaimed, \* Set of TxIds whose beamed-out output 0 has been claimed
    audit,       \* Audit record of the most recently accepted spell (checked every state)
    step         \* Number of verified spells executed so far (0..MaxSteps)

vars == <<txs, txCount, spent, beamClaimed, audit, step>>

Init ==
    /\ txs = GenesisTxs
    /\ txCount = GenesisTxCount
    /\ spent = {}
    /\ beamClaimed = {}
    /\ audit = CleanAudit
    /\ step = 0

(* -------------------------------------------------------------------------- *)
(* Actions                                                                    *)
(* -------------------------------------------------------------------------- *)

(* Action 1: Direct single-input v16 spell checked by `charms_client::is_correct`. *)
DirectSpendSpell ==
    /\ step < MaxSteps
    /\ \E inId \in (1..txCount) \ spent,
          inTagMode \in PrevTxTags,
          appListed \in BOOLEAN,
          appX \in AppXValues,
          outAmount \in {0, 1},
          curVer \in VerModes,
          appInputMode \in AppInputModes :
        LET inTx            == txs[inId]
            inVs            == VirtualSpell(inTx, inTagMode)
            uniqueOk        == UniquePrevTxId(inTagMode)
            committedHost   == FirstTag(inTagMode)
            hostOk          == HostChainVerified(committedHost, inTx.chain)
            wfOk            == /\ inVs.beamedTo = 0
                               /\ (outAmount > 0 => appListed)
            noOrphan        == (curVer /= "none" => appListed)
            inRefOk         == (inVs.amount > 0 => appListed)
            contOk          == InputVersionContinuity(inVs, curVer, appListed)
            verChg          == SingleInputVersionChanged(inVs, curVer, appListed)
            exec            == AppExecutionOutcome(appListed, appX, inVs.amount, outAmount,
                                                   curVer, verChg, appInputMode)
            witnessSigValid == WitnessBinaryValid(curVer, appInputMode)
            pinAuth         == \/ curVer = "none"
                               \/ (exec.ran /\ witnessSigValid)
                               \/ (inVs.amount > 0 /\ inVs.verMode = curVer /\ inTx.pinAuth)
            specCont        == IndependentContinuityCheck(inVs, curVer, exec.ran, witnessSigValid)
            specBeam        == (inTx.beamedTo = 0)
            newId           == txCount + 1
            newTx           == [ chain |-> inTx.chain,
                                 enc |-> "op_return",
                                 final |-> TRUE,
                                 amount |-> outAmount,
                                 verMode |-> curVer,
                                 beamedTo |-> 0,
                                 pinAuth |-> pinAuth ]
            newAudit        == [ active |-> TRUE,
                                 appListed |-> appListed,
                                 appX |-> appX,
                                 appRan |-> exec.ran,
                                 sigValid |-> witnessSigValid,
                                 verMode |-> curVer,
                                 pinAuth |-> pinAuth,
                                 spentRealCharm |-> (inTx.amount > 0),
                                 spentSeenCharm |-> (inVs.amount > 0),
                                 inAmountSeen |-> inVs.amount,
                                 outAmount |-> outAmount,
                                 hostChainReal |-> inTx.chain,
                                 hasScroll |-> FALSE,
                                 isBeamedOut |-> FALSE,
                                 scrollsUsedKey |-> "none",
                                 prevTxHostTag |-> FirstTag(inTagMode),
                                 prevTxSpellTag |-> LastTag(inTagMode),
                                 continuityOk |-> specCont,
                                 beamingOk |-> specBeam ]
        IN
        /\ uniqueOk
        /\ hostOk
        /\ wfOk
        /\ noOrphan
        /\ inRefOk
        /\ contOk
        /\ exec.ok
        /\ txs' = [ id \in 1..newId |-> IF id = newId THEN newTx ELSE txs[id] ]
        /\ txCount' = newId
        /\ spent' = spent \cup {inId}
        /\ beamClaimed' = beamClaimed
        /\ audit' = newAudit
        /\ step' = step + 1

(* Action 2: Direct single-input v16 spell that marks output 0 in `beamed_outs`
 * targeting an unspent UTXO in `BeamDestTargets` (unenchanted placeholder 2,
 * enchanted witness UTXO 3, or enchanted OP_RETURN UTXO 4). *)
BeamOutSpell ==
    /\ step < MaxSteps
    /\ \E destTarget \in BeamDestTargets \ spent :
       \E inId \in ((1..txCount) \ spent) \ {destTarget},
          hasScroll \in BOOLEAN,
          curVer \in VerModes,
          appInputMode \in AppInputModes :
        LET inTx            == txs[inId]
            inVs            == VirtualSpell(inTx, inTx.chain)
            wfOk            == (inVs.beamedTo = 0)
            scrollBeamOk    == ScrollNotBeamedOk(hasScroll, TRUE)
            contOk          == InputVersionContinuity(inVs, curVer, TRUE)
            verChg          == SingleInputVersionChanged(inVs, curVer, TRUE)
            exec            == AppExecutionOutcome(TRUE, "empty", inVs.amount, 1,
                                                   curVer, verChg, appInputMode)
            witnessSigValid == WitnessBinaryValid(curVer, appInputMode)
            pinAuth         == \/ curVer = "none"
                               \/ (exec.ran /\ witnessSigValid)
                               \/ (inVs.amount > 0 /\ inVs.verMode = curVer /\ inTx.pinAuth)
            specCont        == IndependentContinuityCheck(inVs, curVer, exec.ran, witnessSigValid)
            specBeam        == (inTx.beamedTo = 0)
            newId           == txCount + 1
            newTx           == [ chain |-> inTx.chain,
                                 enc |-> "op_return",
                                 final |-> TRUE,
                                 amount |-> 1,
                                 verMode |-> curVer,
                                 beamedTo |-> destTarget,
                                 pinAuth |-> pinAuth ]
            newAudit        == [ active |-> TRUE,
                                 appListed |-> TRUE,
                                 appX |-> "empty",
                                 appRan |-> exec.ran,
                                 sigValid |-> witnessSigValid,
                                 verMode |-> curVer,
                                 pinAuth |-> pinAuth,
                                 spentRealCharm |-> (inTx.amount > 0),
                                 spentSeenCharm |-> (inVs.amount > 0),
                                 inAmountSeen |-> inVs.amount,
                                 outAmount |-> 1,
                                 hostChainReal |-> inTx.chain,
                                 hasScroll |-> hasScroll,
                                 isBeamedOut |-> TRUE,
                                 scrollsUsedKey |-> IF hasScroll THEN inTx.chain ELSE "none",
                                 prevTxHostTag |-> inTx.chain,
                                 prevTxSpellTag |-> inTx.chain,
                                 continuityOk |-> specCont,
                                 beamingOk |-> specBeam ]
        IN
        /\ wfOk
        /\ scrollBeamOk
        /\ contOk
        /\ exec.ok
        /\ txs' = [ id \in 1..newId |-> IF id = newId THEN newTx ELSE txs[id] ]
        /\ txCount' = newId
        /\ spent' = spent \cup {inId}
        /\ beamClaimed' = beamClaimed
        /\ audit' = newAudit
        /\ step' = step + 1

(* Action 3: Direct single-input v16 spell with `tx.scrolls` non-empty,
 * checking `host_scrolls` key selection against `prev_txs` tags. *)
ScrollsSpendSpell ==
    /\ step < MaxSteps
    /\ \E inId \in {1, 2, 3} \ spent,
          inTagMode \in PrevTxTags,
          scrollKey \in Chains :
        LET inTx            == txs[inId]
            inVs            == VirtualSpell(inTx, inTagMode)
            uniqueOk        == UniquePrevTxId(inTagMode)
            committedHost   == FirstTag(inTagMode)
            hostOk          == HostChainVerified(committedHost, inTx.chain)
            appList         == (inVs.amount > 0)
            outAmt          == inVs.amount
            wfOk            == (inVs.beamedTo = 0)
            scrollOk        == HostScrollsOk(TRUE, scrollKey, inTagMode)
            verChg          == SingleInputVersionChanged(inVs, inVs.verMode, appList)
            exec            == AppExecutionOutcome(appList, "empty", inVs.amount, outAmt,
                                                   inVs.verMode, verChg, "none")
            witnessSigValid == WitnessBinaryValid(inVs.verMode, "none")
            newId           == txCount + 1
            newTx           == [ chain |-> inTx.chain,
                                 enc |-> "op_return",
                                 final |-> TRUE,
                                 amount |-> outAmt,
                                 verMode |-> inVs.verMode,
                                 beamedTo |-> 0,
                                 pinAuth |-> inTx.pinAuth ]
            newAudit        == [ active |-> TRUE,
                                 appListed |-> appList,
                                 appX |-> "empty",
                                 appRan |-> exec.ran,
                                 sigValid |-> witnessSigValid,
                                 verMode |-> inVs.verMode,
                                 pinAuth |-> inTx.pinAuth,
                                 spentRealCharm |-> (inTx.amount > 0),
                                 spentSeenCharm |-> (inVs.amount > 0),
                                 inAmountSeen |-> inVs.amount,
                                 outAmount |-> outAmt,
                                 hostChainReal |-> inTx.chain,
                                 hasScroll |-> TRUE,
                                 isBeamedOut |-> FALSE,
                                 scrollsUsedKey |-> scrollKey,
                                 prevTxHostTag |-> FirstTag(inTagMode),
                                 prevTxSpellTag |-> LastTag(inTagMode),
                                 continuityOk |-> TRUE,
                                 beamingOk |-> (inTx.beamedTo = 0) ]
        IN
        /\ uniqueOk
        /\ hostOk
        /\ wfOk
        /\ scrollOk
        /\ exec.ok
        /\ txs' = [ id \in 1..newId |-> IF id = newId THEN newTx ELSE txs[id] ]
        /\ txCount' = newId
        /\ spent' = spent \cup {inId}
        /\ beamClaimed' = beamClaimed
        /\ audit' = newAudit
        /\ step' = step + 1

(* Action 4: Cross-chain beaming claim spell checked by `charms_client::is_correct`.
 * Spends destination UTXO `destId` and claims beamed charms from `beamSrcId`. *)
BeamClaimSpell ==
    /\ step < MaxSteps
    /\ \E destId \in (1..txCount) \ spent,
          beamSrcId \in (1..txCount) \ beamClaimed,
          destTagMode \in PrevTxTags,
          srcTagMode \in PrevTxTags,
          appListed \in BOOLEAN,
          outAmount \in {0, 1},
          curVer \in VerModes,
          appInputMode \in AppInputModes :
        /\ destId /= beamSrcId
        /\ txs[beamSrcId].beamedTo /= 0
        /\ LET destTx          == txs[destId]
               srcTx           == txs[beamSrcId]
               destVs          == VirtualSpell(destTx, destTagMode)
               srcVs           == VirtualSpell(srcTx, srcTagMode)
               uniqueOk        == UniquePrevTxId(destTagMode) /\ UniquePrevTxId(srcTagMode)
               committedHost   == FirstTag(destTagMode)
               hostOk          == HostChainVerified(committedHost, destTx.chain)
               finalOk         == ProvenFinal(srcTx, srcTagMode)
               wfOk            == /\ destVs.beamedTo = 0
                                  /\ destVs.amount = 0
                                  /\ srcVs.beamedTo = destId
                                  /\ (outAmount > 0 => appListed)
               noOrphan        == (curVer /= "none" => appListed)
               inRefOk         == (srcVs.amount > 0 => appListed)
               prevCons        == PrevVersionsConsistent(destVs, srcVs)
               contOk          == InputVersionContinuity(srcVs, curVer, appListed)
               verChg          == SingleInputVersionChanged(srcVs, curVer, appListed)
               exec            == AppExecutionOutcome(appListed, "empty", srcVs.amount, outAmount,
                                                      curVer, verChg, appInputMode)
               witnessSigValid == WitnessBinaryValid(curVer, appInputMode)
               pinAuth         == \/ curVer = "none"
                                  \/ (exec.ran /\ witnessSigValid)
                                  \/ (srcVs.amount > 0 /\ srcVs.verMode = curVer /\ srcTx.pinAuth)
               specCont        == IndependentContinuityCheck(srcVs, curVer, exec.ran, witnessSigValid)
               specBeam        == /\ srcTx.final
                                  /\ LastTag(srcTagMode) = srcTx.chain
                                  /\ srcTx.beamedTo = destId
                                  /\ destTx.beamedTo = 0
                                  /\ destTx.amount = 0
                                  /\ ~(beamSrcId \in beamClaimed)
               newId           == txCount + 1
               newTx           == [ chain |-> destTx.chain,
                                    enc |-> "op_return",
                                    final |-> TRUE,
                                    amount |-> outAmount,
                                    verMode |-> curVer,
                                    beamedTo |-> 0,
                                    pinAuth |-> pinAuth ]
               newAudit        == [ active |-> TRUE,
                                    appListed |-> appListed,
                                    appX |-> "empty",
                                    appRan |-> exec.ran,
                                    sigValid |-> witnessSigValid,
                                    verMode |-> curVer,
                                    pinAuth |-> pinAuth,
                                    spentRealCharm |-> (srcTx.amount > 0 \/ destTx.amount > 0),
                                    spentSeenCharm |-> (srcVs.amount > 0),
                                    inAmountSeen |-> srcVs.amount,
                                    outAmount |-> outAmount,
                                    hostChainReal |-> destTx.chain,
                                    hasScroll |-> FALSE,
                                    isBeamedOut |-> FALSE,
                                    scrollsUsedKey |-> "none",
                                    prevTxHostTag |-> FirstTag(destTagMode),
                                    prevTxSpellTag |-> LastTag(destTagMode),
                                    continuityOk |-> specCont,
                                    beamingOk |-> specBeam ]
           IN
           /\ uniqueOk
           /\ hostOk
           /\ finalOk
           /\ wfOk
           /\ noOrphan
           /\ inRefOk
           /\ prevCons
           /\ contOk
           /\ exec.ok
           /\ txs' = [ id \in 1..newId |-> IF id = newId THEN newTx ELSE txs[id] ]
           /\ txCount' = newId
           /\ spent' = spent \cup {destId}
           /\ beamClaimed' = beamClaimed \cup {beamSrcId}
           /\ audit' = newAudit
           /\ step' = step + 1

(* Action 5: Dual-input v16 spell spending two distinct unspent UTXOs on the
 * same chain. Exercises multi-input `check_prev_versioned_apps_consistency`,
 * mixed-version `check_app_version_continuity`, and `collect_version_changed_apps`
 * when one input stays at the same version while the other changes version. *)
DualInputSpendSpell ==
    /\ step < MaxSteps
    /\ \E in1 \in (1..txCount) \ spent,
          in2 \in (1..txCount) \ spent,
          in2TagMode \in PrevTxTags,
          appListed \in BOOLEAN,
          outAmount \in {0, 1, 2},
          curVer \in VerModes,
          appInputMode \in AppInputModes :
        /\ in1 < in2
        /\ txs[in1].chain = txs[in2].chain
        /\ LET tx1             == txs[in1]
               tx2             == txs[in2]
               uniqueOk        == UniquePrevTxId(in2TagMode)
               committedHost   == tx1.chain
               matchHostOk     == DirectPrevTxMatchesHost(committedHost, in2TagMode)
               vs1             == VirtualSpell(tx1, tx1.chain)
               vs2             == VirtualSpell(tx2, in2TagMode)
               inTotal         == vs1.amount + vs2.amount
               wfOk            == /\ vs1.beamedTo = 0
                                  /\ vs2.beamedTo = 0
                                  /\ (outAmount > 0 => appListed)
               noOrphan        == (curVer /= "none" => appListed)
               inRefOk         == ((vs1.amount > 0 \/ vs2.amount > 0) => appListed)
               prevCons        == PrevVersionsConsistent(vs1, vs2)
               contOk          == /\ InputVersionContinuity(vs1, curVer, appListed)
                                  /\ InputVersionContinuity(vs2, curVer, appListed)
               verChg          == DualInputVersionChanged(vs1, vs2, curVer, appListed)
               exec            == AppExecutionOutcome(appListed, "empty", inTotal, outAmount,
                                                      curVer, verChg, appInputMode)
               witnessSigValid == WitnessBinaryValid(curVer, appInputMode)
               pinAuth         == \/ curVer = "none"
                                  \/ (exec.ran /\ witnessSigValid)
                                  \/ (vs1.amount > 0 /\ vs1.verMode = curVer /\ tx1.pinAuth)
                                  \/ (vs2.amount > 0 /\ vs2.verMode = curVer /\ tx2.pinAuth)
               specCont        == /\ IndependentContinuityCheck(vs1, curVer, exec.ran, witnessSigValid)
                                  /\ IndependentContinuityCheck(vs2, curVer, exec.ran, witnessSigValid)
               specBeam        == (tx1.beamedTo = 0 /\ tx2.beamedTo = 0)
               newId           == txCount + 1
               newTx           == [ chain |-> tx1.chain,
                                    enc |-> "op_return",
                                    final |-> TRUE,
                                    amount |-> outAmount,
                                    verMode |-> curVer,
                                    beamedTo |-> 0,
                                    pinAuth |-> pinAuth ]
               newAudit        == [ active |-> TRUE,
                                    appListed |-> appListed,
                                    appX |-> "empty",
                                    appRan |-> exec.ran,
                                    sigValid |-> witnessSigValid,
                                    verMode |-> curVer,
                                    pinAuth |-> pinAuth,
                                    spentRealCharm |-> (tx1.amount > 0 \/ tx2.amount > 0),
                                    spentSeenCharm |-> (vs1.amount > 0 \/ vs2.amount > 0),
                                    inAmountSeen |-> inTotal,
                                    outAmount |-> outAmount,
                                    hostChainReal |-> tx1.chain,
                                    hasScroll |-> FALSE,
                                    isBeamedOut |-> FALSE,
                                    scrollsUsedKey |-> "none",
                                    prevTxHostTag |-> tx1.chain,
                                    prevTxSpellTag |-> LastTag(in2TagMode),
                                    continuityOk |-> specCont,
                                    beamingOk |-> specBeam ]
           IN
           /\ uniqueOk
           /\ matchHostOk
           /\ wfOk
           /\ noOrphan
           /\ inRefOk
           /\ prevCons
           /\ contOk
           /\ exec.ok
           /\ txs' = [ id \in 1..newId |-> IF id = newId THEN newTx ELSE txs[id] ]
           /\ txCount' = newId
           /\ spent' = spent \cup {in1, in2}
           /\ beamClaimed' = beamClaimed
           /\ audit' = newAudit
           /\ step' = step + 1

(* Valid terminal stuttering state so TLC's deadlock checker passes. *)
Done ==
    /\ step = MaxSteps
    /\ UNCHANGED vars

Next ==
    \/ DirectSpendSpell
    \/ BeamOutSpell
    \/ ScrollsSpendSpell
    \/ BeamClaimSpell
    \/ DualInputSpendSpell
    \/ Done

Spec == Init /\ [][Next]_vars

(* -------------------------------------------------------------------------- *)
(* Safety Invariants                                                          *)
(* -------------------------------------------------------------------------- *)

TypeOK ==
    /\ step \in 0..MaxSteps
    /\ txCount = GenesisTxCount + step
    /\ DOMAIN txs = 1..txCount
    /\ spent \subseteq 1..txCount
    /\ beamClaimed \subseteq 1..txCount

(* 1. Every accepted spell with non-empty `app_public_inputs[app]` must have
 *    executed that app's Wasm contract (never skipped via simple transfer). *)
NoUncheckedPublicInput ==
    (audit.active /\ audit.appListed /\ audit.appX = "nonempty")
        => audit.appRan

(* 2. Every `(vk, version, wasm_hash)` entry committed in `spell.versioned_apps`
 *    must be authenticated: either signature-verified & executed in this spell,
 *    or inherited unchanged from a spent charm whose source spell authenticated it. *)
NoUnauthenticatedVersionPin ==
    (audit.active /\ audit.verMode /= "none")
        => audit.pinAuth

(* 3. Spending a real enchanted UTXO must never erase its charms via `prev_txs`
 *    chain retagging or duplicate-TxId shadowing. *)
NoWitnessCharmStripping ==
    (audit.active /\ audit.spentRealCharm)
        => (audit.spentSeenCharm /\ audit.appListed)

(* 4. Scrolls output signatures must be verified under the hosting UTXO's true
 *    on-chain Scrolls key (Bitcoin key on Bitcoin, Litecoin key on Litecoin). *)
ScrollsKeyMatchesHostChain ==
    (audit.active /\ audit.hasScroll)
        => (audit.scrollsUsedKey = audit.hostChainReal)

(* 5. `hosting_tx` (first match in `prev_txs`) and `prev_spells`/`by_txid`
 *    (last match in `prev_txs`) must agree on the host transaction's chain tag. *)
PrevTxResolutionConsistent ==
    audit.active
        => (audit.prevTxHostTag = audit.prevTxSpellTag)

(* 6. Every observed spent charm must be listed in `app_public_inputs`, any
 *    non-simple-transfer balance change must run the contract, and every run
 *    must pass binary/signature verification. *)
SpentCharmAuthorized ==
    audit.active =>
        /\ (audit.spentSeenCharm => audit.appListed)
        /\ (audit.inAmountSeen /= audit.outAmount => audit.appRan)
        /\ (audit.appRan => audit.sigValid)

(* 7. Across every direct spend, beaming claim, and dual-input spend, version
 *    continuity holds (simple stays simple, versioned stays versioned, v0 stays
 *    frozen, v > 0 never downgrades to non-zero lower version, same version keeps
 *    same wasm_hash, and any version change runs a validly signed binary). *)
VersionContinuityPreserved ==
    audit.active => audit.continuityOk

(* 8. Beamed-out outputs cannot be spent directly on the source chain, can only
 *    be claimed from a proven-final source tx matching its true chain onto an
 *    unenchanted placeholder UTXO, and can be claimed at most once. *)
BeamingSoundness ==
    audit.active => audit.beamingOk

(* 9. An output cannot be both a Scrolls-controlled output and beamed out. *)
NoBeamedScrollOutput ==
    audit.active => ~(audit.hasScroll /\ audit.isBeamedOut)

=============================================================================

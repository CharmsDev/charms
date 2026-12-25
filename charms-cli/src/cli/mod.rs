//! Command-line types and dispatch for the `charms` program.

/// `charms app` commands.
pub mod app;
/// `charms blob` commands (`charms_blobs` off-chain spell DA).
pub mod blob;
/// `charms finality` commands (PoW finality canisters).
pub mod finality;
/// `charms spell` commands.
pub mod spell;
/// `charms teevm` commands.
pub mod teevm;
/// `charms tx` commands.
pub mod tx;
/// `charms util` commands.
pub mod util;

#[cfg(feature = "component")]
use crate::cli::spell::Prove;
use crate::cli::spell::{Check, SpellCli};
#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
use anyhow::Context as _;
use anyhow::bail;
use charms::{
    blobs::{BLOBS_CANISTER_ENV, BLOBS_HTTP_URL_ENV, BLOBS_MAX_CYCLES_ENV, BlobsConfig},
    finality::{
        FINALITY_BITCOIN_CANISTER_ENV, FINALITY_CERTIFY_CYCLES_ENV, FINALITY_DOGECOIN_CANISTER_ENV,
        FINALITY_LITECOIN_CANISTER_ENV, PowFinalityConfig,
    },
    ic::{IC_CYCLES_WALLET_ENV, IC_URL_ENV, IcClientConfig},
};
use charms_app_runner::AppRunner;
use charms_client::tx::Chain;
use charms_data::App;
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{Shell, generate};
use serde::Serialize;
use std::{io, path::PathBuf};

/// Why a host build cannot call ICP canisters.
const NEEDS_ICP: &str = "ICP canister calls run from the wasip3 charms CLI component; \
                         run that component under Wasmtime 51 or jco";

#[derive(Parser)]
#[command(
    name = "charms",
    author,
    version,
    about,
    long_about = "Charms CLI: create, prove, and manage programmable assets (charms) on Bitcoin, Litecoin, Cardano, and Ethereum. A v16 spell proof is a Falcon-1024 signature from teeVM."
)]
/// Parsed `charms` command line.
pub struct Cli {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: Commands,
}

/// How to reach teeVM.
#[derive(Args, Clone, Debug, Default)]
pub struct TeeVmParams {
    /// ICP identity PEM file (secp256k1 or Ed25519) that calls teeVM. teeVM refuses the
    /// anonymous principal.
    #[arg(long, env = "CHARMS_ICP_IDENTITY")]
    identity: Option<PathBuf>,

    /// teeVM canister ID. Production builds refuse this flag. A `test-overrides` build opens
    /// `Session::open` for the given canister. Defaults to the pinned canister
    /// (`tacke-5iaaa-aaaay-aae4q-cai` in production).
    #[arg(long)]
    teevm_canister: Option<String>,
}

/// How to reach the teeVM remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`).
#[derive(Args, Clone, Debug, Default)]
pub struct SignerParams {
    /// ICP identity PEM file (secp256k1 or Ed25519) that calls the remote signer. The signer
    /// refuses the anonymous principal.
    #[arg(long, env = "CHARMS_ICP_IDENTITY")]
    pub identity: Option<PathBuf>,

    /// Remote signer canister ID. Production builds refuse this flag. A `test-overrides` build
    /// opens `SignerSession::open` for the given canister. Defaults to the pinned mainnet signer
    /// (`7rqb7-fqaaa-aaaay-aafsa-cai`).
    #[arg(long)]
    pub signer_canister: Option<String>,

    /// IC HTTP API boundary URL for `test-overrides` builds (requires `--signer-canister`;
    /// defaults to `https://ic0.app`).
    #[arg(long, env = "CHARMS_IC_URL")]
    pub ic_url: Option<String>,
}

impl SignerParams {
    /// Returns the ICP identity PEM path, failing when omitted.
    pub fn identity_path(&self) -> anyhow::Result<&std::path::Path> {
        self.identity.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "--identity or CHARMS_ICP_IDENTITY is required: the remote signer refuses the \
                 anonymous principal"
            )
        })
    }

    #[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
    pub(crate) fn open_session(&self) -> anyhow::Result<teevm_wasi_p3::SignerSession> {
        let target = crate::teevm_session::resolve_session_target(
            self.signer_canister.as_deref(),
            "--signer-canister",
            self.ic_url.as_deref(),
            |name| std::env::var(name).ok(),
            cfg!(feature = "test-overrides"),
        )?;
        let identity = crate::teevm_session::identity_from_pem_file(self.identity_path()?)?;
        match target {
            crate::teevm_session::SessionTarget::Mainnet => {
                crate::teevm_session::signer_session(identity)
            }
            crate::teevm_session::SessionTarget::Override {
                canister_id,
                ic_url,
            } => {
                #[cfg(feature = "test-overrides")]
                {
                    let config = crate::teevm_session::test_signer_config(
                        identity,
                        canister_id,
                        Some(&ic_url),
                    )?;
                    crate::teevm_session::signer_session_open(config)
                }
                #[cfg(not(feature = "test-overrides"))]
                {
                    let _ = (canister_id, ic_url);
                    unreachable!("resolve_session_target rejects overrides in production builds")
                }
            }
        }
    }
}

#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
impl TeeVmParams {
    pub(crate) fn open_session(
        &self,
        ic_url: Option<&str>,
    ) -> anyhow::Result<teevm_wasi_p3::Session> {
        let target = crate::teevm_session::resolve_session_target(
            self.teevm_canister.as_deref(),
            "--teevm-canister",
            ic_url,
            |name| std::env::var(name).ok(),
            cfg!(feature = "test-overrides"),
        )?;
        let identity = crate::teevm_session::identity_from_pem_file(self.identity_path()?)?;
        match target {
            crate::teevm_session::SessionTarget::Mainnet => {
                crate::teevm_session::session(identity)
            }
            crate::teevm_session::SessionTarget::Override {
                canister_id,
                ic_url,
            } => {
                #[cfg(feature = "test-overrides")]
                {
                    let config =
                        crate::teevm_session::test_config(identity, canister_id, Some(&ic_url))?;
                    crate::teevm_session::session_open(config)
                }
                #[cfg(not(feature = "test-overrides"))]
                {
                    let _ = (canister_id, ic_url);
                    unreachable!("resolve_session_target rejects overrides in production builds")
                }
            }
        }
    }
}

/// Shared IC HTTP boundary URL and optional cycles wallet configuration.
#[derive(Args, Clone, Debug, Default)]
pub struct IcEndpointParams {
    /// IC HTTP API boundary URL (defaults to `https://icp-api.io`).
    #[arg(long, env = "CHARMS_IC_URL")]
    pub ic_url: Option<String>,

    /// Optional ICP cycles wallet canister ID used to attach cycles via `wallet_call128`.
    #[arg(long, env = "CHARMS_IC_CYCLES_WALLET")]
    pub cycles_wallet: Option<String>,
}

impl IcEndpointParams {
    /// Builds [`IcClientConfig`] from process environment with CLI flags taking precedence
    /// before parsing.
    pub fn to_ic_config(&self) -> anyhow::Result<IcClientConfig> {
        self.to_ic_config_with(|name| std::env::var(name).ok())
    }

    /// Builds [`IcClientConfig`] from `env` with CLI flags taking precedence before parsing.
    pub fn to_ic_config_with(
        &self,
        env: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<IcClientConfig> {
        IcClientConfig::from_env_with(|name| match name {
            IC_URL_ENV if self.ic_url.is_some() => self.ic_url.clone(),
            IC_CYCLES_WALLET_ENV if self.cycles_wallet.is_some() => self.cycles_wallet.clone(),
            _ => env(name),
        })
    }
}

/// Optional ICP identity PEM file (defaults to anonymous when omitted).
#[derive(Args, Clone, Debug, Default)]
pub struct OptionalIdentityParams {
    /// ICP identity PEM file (secp256k1 or Ed25519). Defaults to anonymous when omitted.
    #[arg(long, env = "CHARMS_ICP_IDENTITY")]
    pub identity: Option<PathBuf>,
}

/// How to reach `charms_blobs` for off-chain spell data availability.
#[derive(Args, Clone, Debug, Default)]
pub struct BlobsParams {
    /// `charms_blobs` canister ID.
    #[arg(long, env = "CHARMS_BLOBS_CANISTER")]
    pub blobs_canister: Option<String>,

    /// `charms_blobs` HTTP gateway base URL for `GET /<hash>?format=raw` reads.
    #[arg(long, env = "CHARMS_BLOBS_HTTP_URL")]
    pub blobs_http_url: Option<String>,

    /// Maximum cycles allowed on a single `charms_blobs::put` call when using a cycles wallet.
    #[arg(long, env = "CHARMS_BLOBS_MAX_CYCLES")]
    pub blobs_max_cycles: Option<u128>,
}

impl BlobsParams {
    /// Builds [`BlobsConfig`] from process environment with CLI flags taking precedence before
    /// parsing.
    pub fn to_config(&self, ic: &IcEndpointParams) -> anyhow::Result<BlobsConfig> {
        self.to_config_with(ic, |name| std::env::var(name).ok())
    }

    /// Builds [`BlobsConfig`] from `env` with CLI flags taking precedence before parsing.
    pub fn to_config_with(
        &self,
        ic: &IcEndpointParams,
        env: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<BlobsConfig> {
        BlobsConfig::from_env_with(|name| match name {
            IC_URL_ENV if ic.ic_url.is_some() => ic.ic_url.clone(),
            IC_CYCLES_WALLET_ENV if ic.cycles_wallet.is_some() => ic.cycles_wallet.clone(),
            BLOBS_CANISTER_ENV if self.blobs_canister.is_some() => self.blobs_canister.clone(),
            BLOBS_HTTP_URL_ENV if self.blobs_http_url.is_some() => self.blobs_http_url.clone(),
            BLOBS_MAX_CYCLES_ENV if self.blobs_max_cycles.is_some() => {
                self.blobs_max_cycles.map(|cap| cap.to_string())
            }
            _ => env(name),
        })
    }
}

/// PoW finality canister overrides and cycle settings.
#[derive(Args, Clone, Debug, Default)]
pub struct FinalityCanisterParams {
    /// Override the PoW finality canister ID for the selected UTXO chain.
    #[arg(long)]
    pub finality_canister: Option<String>,

    /// `finality_bitcoin` canister ID.
    #[arg(long, env = "CHARMS_FINALITY_BITCOIN_CANISTER")]
    pub finality_bitcoin_canister: Option<String>,

    /// `finality_litecoin` canister ID.
    #[arg(long, env = "CHARMS_FINALITY_LITECOIN_CANISTER")]
    pub finality_litecoin_canister: Option<String>,

    /// Third UTXO chain PoW finality canister ID.
    #[arg(long, env = "CHARMS_FINALITY_DOGECOIN_CANISTER")]
    pub finality_dogecoin_canister: Option<String>,

    /// Cycles attached to `certify_final` when `--cycles-wallet` is set.
    #[arg(long, env = "CHARMS_FINALITY_CERTIFY_CYCLES")]
    pub finality_certify_cycles: Option<u128>,
}

impl FinalityCanisterParams {
    /// Builds [`PowFinalityConfig`] from process environment with CLI flags taking precedence
    /// before parsing.
    pub fn to_config(
        &self,
        ic: &IcEndpointParams,
        default_chain: Option<Chain>,
    ) -> anyhow::Result<PowFinalityConfig> {
        self.to_config_with(ic, default_chain, |name| std::env::var(name).ok())
    }

    /// Builds [`PowFinalityConfig`] from `env` with CLI flags taking precedence before parsing.
    pub fn to_config_with(
        &self,
        ic: &IcEndpointParams,
        default_chain: Option<Chain>,
        env: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<PowFinalityConfig> {
        let override_chain = if self.finality_canister.is_some() {
            let chain = default_chain
                .ok_or_else(|| anyhow::anyhow!("--finality-canister requires a PoW UTXO chain"))?;
            match chain {
                Chain::Bitcoin | Chain::Litecoin | Chain::Dogecoin => Some(chain),
                Chain::Cardano | Chain::Ethereum => {
                    bail!(
                        "chain {} does not use a PoW finality canister",
                        chain.as_ref()
                    )
                }
            }
        } else {
            None
        };
        PowFinalityConfig::from_env_with(|name| match name {
            IC_URL_ENV if ic.ic_url.is_some() => ic.ic_url.clone(),
            IC_CYCLES_WALLET_ENV if ic.cycles_wallet.is_some() => ic.cycles_wallet.clone(),
            FINALITY_BITCOIN_CANISTER_ENV if override_chain == Some(Chain::Bitcoin) => {
                self.finality_canister.clone()
            }
            FINALITY_LITECOIN_CANISTER_ENV if override_chain == Some(Chain::Litecoin) => {
                self.finality_canister.clone()
            }
            FINALITY_DOGECOIN_CANISTER_ENV if override_chain == Some(Chain::Dogecoin) => {
                self.finality_canister.clone()
            }
            FINALITY_BITCOIN_CANISTER_ENV if self.finality_bitcoin_canister.is_some() => {
                self.finality_bitcoin_canister.clone()
            }
            FINALITY_LITECOIN_CANISTER_ENV if self.finality_litecoin_canister.is_some() => {
                self.finality_litecoin_canister.clone()
            }
            FINALITY_DOGECOIN_CANISTER_ENV if self.finality_dogecoin_canister.is_some() => {
                self.finality_dogecoin_canister.clone()
            }
            FINALITY_CERTIFY_CYCLES_ENV if self.finality_certify_cycles.is_some() => {
                self.finality_certify_cycles.map(|c| c.to_string())
            }
            _ => env(name),
        })
    }
}

/// Top-level `charms` subcommands.
#[derive(Subcommand)]
pub enum Commands {
    /// Create, verify, and prove spells (transaction metadata that defines charm operations).
    Spell {
        /// `spell` subcommand.
        #[command(subcommand)]
        command: SpellCommands,
    },

    /// Inspect blockchain transactions for embedded spells.
    Tx {
        /// `tx` subcommand.
        #[command(subcommand)]
        command: TxCommands,
    },

    /// Store and fetch off-chain spell blobs against `charms_blobs`.
    Blob {
        /// `blob` subcommand.
        #[command(subcommand)]
        command: BlobCommands,
    },

    /// Query PoW finality canisters, submit headers, and fetch Falcon-1024 finality certificates.
    Finality {
        /// `finality` subcommand.
        #[command(subcommand)]
        command: FinalityCommands,
    },

    /// Create, build, and inspect Charms apps (WebAssembly programs).
    App {
        /// `app` subcommand.
        #[command(subcommand)]
        command: AppCommands,
    },

    /// Create teeVM developer keys and sign teeVM module deploys.
    Teevm {
        /// `teevm` subcommand.
        #[command(subcommand)]
        command: TeevmCommands,
    },

    /// Generate shell completion scripts.
    #[command(after_long_help = "\
  Bash (add to ~/.bashrc):
    source <(charms completions bash)

  Zsh (add to ~/.zshrc):
    source <(charms completions zsh)

  Fish (run once):
    charms completions fish > ~/.config/fish/completions/charms.fish

  PowerShell (add to $PROFILE):
    charms completions powershell | Out-String | Invoke-Expression

  Elvish (add to ~/.elvish/rc.elv):
    eval (charms completions elvish | slurp)

After setup, restart your shell or source the config file.
Then type `charms <TAB>` to see available commands and options.")]
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: Shell,
    },

    /// Utility commands
    Util {
        /// `util` subcommand.
        #[command(subcommand)]
        command: UtilCommands,
    },
}

/// Encoding of a `--payload` prove request.
#[derive(Clone, Debug, ValueEnum)]
pub enum Output {
    /// CBOR bytes.
    #[value(name = "cbor")]
    Cbor,
    /// JSON text.
    #[value(name = "json")]
    Json,
}

/// How `spell prove --chain ethereum` prints its result.
///
/// `--output` is the `--payload` encoding. This flag is the Ethereum transaction
/// encoding and does not replace it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum EthereumTxFormat {
    /// JSON array of one CHET record hex string.
    #[value(name = "record")]
    Record,
    /// One `0x`-prefixed unsigned EIP-1559 transaction.
    #[value(name = "unsigned-tx")]
    UnsignedTx,
}

/// Flags of `charms spell prove`.
#[derive(Args)]
pub struct SpellProveParams {
    /// Path to the spell file (YAML or JSON).
    #[arg(long, default_value = "/dev/stdin")]
    spell: PathBuf,

    /// Print the prove request and do not prove.
    #[arg(long, default_value = "false", hide_env = true)]
    payload: bool,

    /// Output format for payload (JSON or CBOR).
    #[arg(
        long,
        short = 'o',
        default_value = "json",
        value_enum,
        requires = "payload"
    )]
    output: Output,

    /// Path to the private inputs file (YAML or JSON).
    #[arg(long)]
    private_inputs: Option<PathBuf>,

    /// Beamed-from mapping as a YAML/JSON string (e.g. '{0: "txid:vout"}').
    #[arg(long)]
    beamed_from: Option<String>,

    /// Hex-encoded pre-requisite transactions.
    /// Must include the transactions that create the UTXOs spent by the spell.
    /// If the spell has reference UTXOs, transactions creating them must also be included.
    #[arg(long)]
    prev_txs: Vec<String>,

    /// Paths to app Wasm binaries (.wasm files).
    #[arg(long)]
    app_bins: Vec<PathBuf>,

    /// Path to a YAML/JSON file mapping a versioned app's `vk` (hex) to its
    /// `{public_key, signature}` (hex). Required for versioned apps; omitted for simple
    /// (immutable) apps.
    #[arg(long)]
    app_signatures: Option<PathBuf>,

    /// Address to send the change to.
    /// Required for Bitcoin, Litecoin, and Cardano. Not used for an Ethereum placeholder.
    #[arg(long)]
    change_address: Option<String>,

    /// Fee rate in sats/vB. Used for Bitcoin and Litecoin.
    #[arg(long, default_value = "2.0")]
    fee_rate: f64,

    /// Target chain.
    #[arg(long, default_value = "bitcoin")]
    chain: Chain,

    /// Ethereum account that submits the placeholder. This is `msg.sender` in the anchor,
    /// not the output owner. Required for `--chain ethereum`.
    #[arg(long)]
    caller: Option<String>,

    /// 32-byte salt for an empty-input Ethereum spell. Required for `--chain ethereum`.
    /// This is not the beam nonce.
    #[arg(long)]
    salt: Option<String>,

    /// EVM chain id mixed into the placeholder UTXO id. Required for `--chain ethereum`.
    #[arg(long)]
    chain_id: Option<u64>,

    /// Charms proxy address mixed into the placeholder UTXO id. Required for `--chain ethereum`.
    #[arg(long)]
    charms: Option<String>,

    /// Ethereum prove output. `record` (default) is the CHET envelope.
    /// `unsigned-tx` is one 0x-prefixed unsigned type-2 transaction.
    /// `--output` selects the `--payload` encoding and is a different flag.
    #[arg(long, value_enum, default_value = "record")]
    tx_format: EthereumTxFormat,

    /// Account nonce. Required when `--tx-format` is `unsigned-tx`. Ethereum only.
    #[arg(
        long,
        required_if_eq("tx_format", "unsigned-tx"),
        conflicts_with = "payload"
    )]
    nonce: Option<u64>,

    /// Gas limit. Required when `--tx-format` is `unsigned-tx`. Ethereum only.
    #[arg(
        long,
        required_if_eq("tx_format", "unsigned-tx"),
        conflicts_with = "payload"
    )]
    gas_limit: Option<u64>,

    /// Max fee per gas, in wei. Required when `--tx-format` is `unsigned-tx`. Ethereum only.
    #[arg(
        long,
        required_if_eq("tx_format", "unsigned-tx"),
        conflicts_with = "payload"
    )]
    max_fee_per_gas: Option<u128>,

    /// Max priority fee per gas, in wei. Required when `--tx-format` is `unsigned-tx`.
    /// Ethereum only.
    #[arg(
        long,
        required_if_eq("tx_format", "unsigned-tx"),
        conflicts_with = "payload"
    )]
    max_priority_fee_per_gas: Option<u128>,

    /// Collateral UTXO, as txid:vout, for a Cardano transaction that mints, burns or spends
    /// from a v16 script. A plain transfer needs none.
    #[arg(long, alias = "collateral")]
    collateral_utxo: Option<String>,

    /// YAML/JSON file mapping UTXO `txid` to `{block_hash, merkle_branch, tx_index, headers?}`
    /// for fetching Falcon-1024 finality certificates onto `prev_txs` before proving.
    #[arg(long, conflicts_with = "payload")]
    finality_proofs: Option<PathBuf>,

    /// Upload newly proven UTXO transactions' off-chain spell CBOR to `charms_blobs`.
    #[arg(long, default_value_t = false, conflicts_with = "payload")]
    publish_blobs: bool,

    /// teeVM identity and canister.
    #[command(flatten)]
    teevm: TeeVmParams,

    /// `charms_blobs` canister and HTTP gateway overrides.
    #[command(flatten)]
    blobs: BlobsParams,

    /// PoW finality canister overrides.
    #[command(flatten)]
    finality: FinalityCanisterParams,

    /// Shared IC endpoint and cycles-wallet overrides.
    #[command(flatten)]
    ic: IcEndpointParams,
}

/// Flags of `charms spell check`.
#[derive(Args)]
pub struct SpellCheckParams {
    /// Path to the spell file (YAML or JSON).
    #[arg(long, default_value = "/dev/stdin")]
    spell: PathBuf,

    /// Path to the private inputs file (YAML or JSON).
    #[arg(long)]
    private_inputs: Option<PathBuf>,

    /// Beamed-from mapping as a YAML/JSON string (e.g. '{0: "txid:vout"}').
    #[arg(long)]
    beamed_from: Option<String>,

    /// Paths to app Wasm binaries (.wasm files).
    #[arg(long)]
    app_bins: Vec<PathBuf>,

    /// Path to a YAML/JSON file mapping a versioned app's `vk` (hex) to its
    /// `{public_key, signature}` (hex). Required for versioned apps; omitted for simple
    /// (immutable) apps.
    #[arg(long)]
    app_signatures: Option<PathBuf>,

    /// Hex-encoded pre-requisite transactions.
    /// Must include the transactions that create the UTXOs spent by the spell.
    /// If the spell has reference UTXOs, transactions creating them must also be included.
    #[arg(long)]
    prev_txs: Option<Vec<String>>,

    /// Target chain.
    #[arg(long, default_value = "bitcoin")]
    chain: Chain,

    /// YAML/JSON file mapping UTXO `txid` to `{block_hash, merkle_branch, tx_index, headers?}`
    /// for fetching Falcon-1024 finality certificates onto `prev_txs` before checking.
    #[arg(long)]
    finality_proofs: Option<PathBuf>,

    /// `charms_blobs` canister and HTTP gateway overrides.
    #[command(flatten)]
    blobs: BlobsParams,

    /// PoW finality canister overrides.
    #[command(flatten)]
    finality: FinalityCanisterParams,

    /// Shared IC endpoint and cycles-wallet overrides.
    #[command(flatten)]
    ic: IcEndpointParams,

    /// Optional ICP identity PEM file (used when calling a cycles wallet).
    #[command(flatten)]
    identity: OptionalIdentityParams,
}

const SPELL_DATA_HELP: &str = "\
DATA STRUCTURES:

  Spell file (--spell):
    version: 16                     # protocol version
    tx:
      ins:                          # input UTXOs (txid:vout)
        - deadbeef...:0
      outs:                         # output charms (app_index: value)
        - 0: ~                      # output 0: app 0 has no data
        - 1: 4000000                # output 1: app 1 = 4000000
          2: 10000000               #            app 2 = 10000000
      beamed_outs:                  # (optional) beamed output index -> dest hash
        1: 009fb489...
      coins:                        # native coin outputs
        - amount: 4000000           #   amount in lovelace (Cardano) or sats (Bitcoin)
          dest: 716fc738...         #   hex-encoded destination (use `charms util dest`)
          content:                  #   (optional, Cardano) native tokens
            multiasset:
              <policy_id_hex>:
                <asset_name_hex>: <quantity>
    app_public_inputs:              # map of app -> public input data
      t/<identity_hex>/<vk_hex>:    #   token app (t), NFT (n), or contract (c)
      c/0000...0000/<vk_hex>:       #   value can be null or app-specific data

  Private inputs file (--private-inputs):
    t/<identity_hex>/<vk_hex>: <app-specific data>
    c/0000...0000/<vk_hex>: <app-specific data>

  Previous transactions (--prev-txs):
    Each value is one of:
      - raw hex (auto-detected as Bitcoin or Cardano). Other UTXO chains
        use that same encoding, so raw hex stays Bitcoin.
        Select another UTXO chain with a tag.
      - YAML-tagged: '!bitcoin <hex>', '!litecoin <hex>', or '!cardano <hex>'
      - YAML-tagged with off-chain spell bytes and/or a v16 finality certificate:
          '!bitcoin {tx: <hex>, spell: <hex>, finality: {block_height: <n>, signature: <hex>}}'
          '!litecoin {tx: <hex>, spell: <hex>, finality: {block_height: <n>, signature: <hex>}}'
          '!cardano {tx: <hex>, finality: {block_height: <n>, signature: <hex>}}'
      - JSON: '{\"bitcoin\": \"<hex>\"}', '{\"litecoin\": \"<hex>\"}', or '{\"cardano\": \"<hex>\"}'
        An Ethereum record may include \"finality\" ({block_height, signature}).
        Without it the record is not final.

  Beamed-from mapping (--beamed-from):
    YAML/JSON mapping: input_index -> [source_utxo, nonce]
    Example: '{0: [712fcb00...f66c:1, 4538918914141394474]}'
";

/// `charms spell` subcommands.
#[derive(Subcommand)]
pub enum SpellCommands {
    /// Check spell correctness by running app contracts locally (no proof generation).
    #[command(after_long_help = SPELL_DATA_HELP)]
    Check(#[command(flatten)] SpellCheckParams),
    /// Prove a spell and print the chain result.
    ///
    /// Bitcoin prints a JSON array of hex-encoded transactions.
    /// Cardano prints a Ledger CDDL JSON envelope.
    /// Ethereum defaults to `--tx-format record`: a JSON array of one hex string.
    /// The hex is the Charms record. `tx build` encodes that hex into the signable call.
    /// `--tx-format unsigned-tx` prints one 0x-prefixed unsigned type-2 transaction instead.
    /// That form needs `--nonce`, `--gas-limit`, `--max-fee-per-gas`, and
    /// `--max-priority-fee-per-gas`. The transaction value is 0.
    /// `--output` is the `--payload` encoding and does not select this format.
    /// An empty Ethereum UTXO is built locally and does not take `--prev-txs`.
    #[command(after_long_help = SPELL_DATA_HELP)]
    Prove(#[command(flatten)] SpellProveParams),
    /// Print the current protocol version and spell verification key (VK) as JSON to stdout.
    Vk,
}

/// Flags of `charms tx show-spell`.
#[derive(Args)]
pub struct ShowSpellParams {
    /// Target chain.
    #[arg(long, default_value = "bitcoin")]
    chain: Chain,

    /// Transaction hex.
    ///
    /// Bitcoin and Cardano take the raw transaction.
    /// Ethereum takes the CHET record from `spell prove`, or a raw transaction
    /// from `cast tx <hash> --raw` (signed or unsigned type 2, type 1, or legacy).
    /// A `0x` prefix and surrounding whitespace are accepted.
    #[arg(long)]
    tx: String,

    /// Output in JSON format (default is YAML).
    #[arg(long)]
    json: bool,

    /// `charms_blobs` canister and HTTP gateway overrides (for commitment-backed UTXO txs).
    #[command(flatten)]
    blobs: BlobsParams,

    /// Shared IC endpoint overrides.
    #[command(flatten)]
    ic: IcEndpointParams,
}

/// Flags of `charms blob put`.
#[derive(Args)]
pub struct BlobPutParams {
    /// Path to a raw binary file to upload (use `-` for stdin).
    #[arg(long, conflicts_with_all = ["hex", "tx"])]
    pub file: Option<PathBuf>,

    /// Hex-encoded blob bytes to upload.
    #[arg(long, conflicts_with_all = ["file", "tx"])]
    pub hex: Option<String>,

    /// Commitment-backed `UtxoTx::Extended` (JSON or YAML) whose `spell` bytes will be uploaded.
    #[arg(long, conflicts_with_all = ["file", "hex"])]
    pub tx: Option<String>,

    /// Chain used when parsing `--tx`.
    #[arg(long, default_value = "bitcoin")]
    pub chain: Chain,

    /// `charms_blobs` canister and cycle overrides.
    #[command(flatten)]
    pub blobs: BlobsParams,

    /// Shared IC endpoint and cycles-wallet overrides.
    #[command(flatten)]
    pub ic: IcEndpointParams,

    /// Optional ICP identity PEM file (used when calling a cycles wallet).
    #[command(flatten)]
    pub identity: OptionalIdentityParams,
}

/// Flags of `charms blob get`.
#[derive(Args)]
pub struct BlobGetParams {
    /// 32-byte BLAKE3 blob digest as 64 hex characters (optional `0x` prefix).
    #[arg(long)]
    pub hash: String,

    /// Write raw blob bytes to a file instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Write raw binary bytes to stdout instead of lowercase hex.
    #[arg(long, default_value_t = false, conflicts_with = "out")]
    pub raw: bool,

    /// `charms_blobs` canister and HTTP gateway overrides.
    #[command(flatten)]
    pub blobs: BlobsParams,

    /// Shared IC endpoint overrides.
    #[command(flatten)]
    pub ic: IcEndpointParams,
}

/// Flags of `charms blob has`.
#[derive(Args)]
pub struct BlobHasParams {
    /// 32-byte BLAKE3 blob digest as 64 hex characters (optional `0x` prefix).
    #[arg(long)]
    pub hash: String,

    /// `charms_blobs` canister overrides.
    #[command(flatten)]
    pub blobs: BlobsParams,

    /// Shared IC endpoint overrides.
    #[command(flatten)]
    pub ic: IcEndpointParams,
}

/// `charms blob` subcommands.
#[derive(Subcommand)]
pub enum BlobCommands {
    /// Upload an off-chain spell blob to `charms_blobs` and print its 32-byte BLAKE3 digest.
    Put(#[command(flatten)] BlobPutParams),
    /// Fetch a blob by its 32-byte BLAKE3 digest and verify its hash.
    Get(#[command(flatten)] BlobGetParams),
    /// Check whether a 32-byte BLAKE3 digest is stored in `charms_blobs` (uncertified IC query).
    Has(#[command(flatten)] BlobHasParams),
}

/// Flags of `charms finality tip`.
#[derive(Args)]
pub struct FinalityTipParams {
    /// Target PoW UTXO chain.
    #[arg(long, default_value = "bitcoin")]
    pub chain: Chain,

    /// PoW finality canister overrides.
    #[command(flatten)]
    pub finality: FinalityCanisterParams,

    /// Shared IC endpoint overrides.
    #[command(flatten)]
    pub ic: IcEndpointParams,
}

/// Flags of `charms finality vkey`.
#[derive(Args)]
pub struct FinalityVkeyParams {
    /// Target PoW UTXO chain.
    #[arg(long, default_value = "bitcoin")]
    pub chain: Chain,

    /// PoW finality canister overrides.
    #[command(flatten)]
    pub finality: FinalityCanisterParams,

    /// Shared IC endpoint overrides.
    #[command(flatten)]
    pub ic: IcEndpointParams,
}

/// Flags of `charms finality submit-headers`.
#[derive(Args)]
pub struct FinalitySubmitHeadersParams {
    /// Target PoW UTXO chain.
    #[arg(long, default_value = "bitcoin")]
    pub chain: Chain,

    /// File containing hex-encoded wire headers (YAML/JSON list or one hex string per line).
    #[arg(long)]
    pub headers_file: Option<PathBuf>,

    /// Inline hex-encoded wire header(s), repeatable.
    #[arg(long)]
    pub header: Vec<String>,

    /// PoW finality canister overrides.
    #[command(flatten)]
    pub finality: FinalityCanisterParams,

    /// Shared IC endpoint overrides.
    #[command(flatten)]
    pub ic: IcEndpointParams,

    /// Optional ICP identity PEM file.
    #[command(flatten)]
    pub identity: OptionalIdentityParams,
}

/// Flags of `charms finality certify`.
#[derive(Args)]
pub struct FinalityCertifyParams {
    /// Target PoW UTXO chain.
    #[arg(long, default_value = "bitcoin")]
    pub chain: Chain,

    /// UTXO transaction (consensus hex, JSON, or YAML; Simple or Extended).
    #[arg(long)]
    pub tx: String,

    /// Path to a YAML/JSON proof bundle (`{block_hash, merkle_branch, tx_index, headers?}`).
    #[arg(long)]
    pub proof: Option<PathBuf>,

    /// Canonical block hash containing the transaction (32 bytes hex, internal byte order).
    #[arg(long)]
    pub block_hash: Option<String>,

    /// Sibling 32-byte Merkle branch hashes from leaf to root (internal byte order, repeatable).
    #[arg(long)]
    pub merkle_branch: Vec<String>,

    /// Zero-based transaction index within the block.
    #[arg(long)]
    pub tx_index: Option<u32>,

    /// Optional file of hex-encoded wire headers to submit before calling `certify_final`.
    #[arg(long)]
    pub headers_file: Option<PathBuf>,

    /// Optional inline hex-encoded wire header(s) to submit before calling `certify_final`.
    #[arg(long)]
    pub header: Vec<String>,

    /// Print only `{block_height, signature}` JSON instead of the updated `UtxoTx::Extended` JSON.
    #[arg(long, default_value_t = false)]
    pub cert_only: bool,

    /// PoW finality canister overrides.
    #[command(flatten)]
    pub finality: FinalityCanisterParams,

    /// Shared IC endpoint and cycles-wallet overrides.
    #[command(flatten)]
    pub ic: IcEndpointParams,

    /// Optional ICP identity PEM file (used when calling a cycles wallet).
    #[command(flatten)]
    pub identity: OptionalIdentityParams,
}

/// `charms finality` subcommands.
#[derive(Subcommand)]
pub enum FinalityCommands {
    /// Query the canonical header-tree tip of a PoW finality canister (uncertified IC query).
    Tip(#[command(flatten)] FinalityTipParams),
    /// Query the Falcon-1024 verifying key of a PoW finality canister (uncertified IC query;
    /// compare the output against the pinned finality key before trusting it).
    Vkey(#[command(flatten)] FinalityVkeyParams),
    /// Permissionlessly submit wire block headers to a PoW finality canister.
    SubmitHeaders(#[command(flatten)] FinalitySubmitHeadersParams),
    /// Fetch a Falcon-1024 finality certificate and attach it to a UTXO transaction.
    Certify(#[command(flatten)] FinalityCertifyParams),
}

/// Flags of `charms tx build`.
#[derive(Args)]
pub struct TxBuildParams {
    /// Target chain.
    #[arg(long, default_value = "bitcoin")]
    chain: Chain,

    /// Hex-encoded Charms record from `spell prove --chain ethereum`.
    /// One element of that JSON array. This hex is not a signable transaction.
    #[arg(long)]
    tx: String,
}

/// `charms tx` subcommands.
#[derive(Subcommand)]
pub enum TxCommands {
    /// Extract and display the spell from a transaction.
    ///
    /// Prints YAML by default, or JSON with `--json`.
    ///
    /// Bitcoin and Cardano print the spell when the proof is valid.
    /// Ethereum accepts the CHET record from `spell prove` (the proof is checked)
    /// or a raw transaction. A `transact` call prints the spell from the calldata.
    /// Any other transaction prints `No spell found in the transaction`, the same
    /// line as Bitcoin. An ERC-20 `transfer` or `transferFrom` has no spell in the
    /// transaction, including a transfer of charm tokens.
    ShowSpell(#[command(flatten)] ShowSpellParams),

    /// Encode a Charms record as the signable contract call.
    ///
    /// Ethereum reads the record hex from `spell prove` and prints
    /// `{from, to, data, value}`. `data` is `transact` calldata. The wallet
    /// adds the account nonce, the gas fields, and the signature.
    Build(#[command(flatten)] TxBuildParams),
}

/// `charms app` subcommands.
#[derive(Subcommand)]
pub enum AppCommands {
    /// Create a new app from the vendored template.
    New {
        /// Name of the app. A directory with this name will be created.
        name: String,
    },

    /// Build the app to WebAssembly (wasm32-wasip1).
    ///
    /// Prints the path to the built .wasm binary to stdout. If `.charms/app-key.json`
    /// exists (from `app keygen`), also signs the binary and writes `<wasm-path>.sig.yaml`.
    Build,

    /// Show verification key (VK) for an app.
    ///
    /// For a simple (immutable) app the VK is SHA-256 of the Wasm binary.
    /// For a versioned app, pass `--pubkey` to compute SHA-256 of the signing public key.
    /// When neither `<PATH>` nor `--pubkey` is given, uses the `vk` from `.charms/app-key.json`
    /// if that file exists (from `app keygen`); otherwise hashes the built Wasm.
    /// Prints the hex-encoded VK to stdout.
    Vk {
        /// Path to app Wasm binary (ignored when `--pubkey` is set; otherwise hashes the
        /// release Wasm if omitted and `.charms/app-key.json` does not exist).
        path: Option<PathBuf>,

        /// Path to a BIP-340 x-only public key (secp256k1) in hex, or app keypair JSON.
        /// When set, prints the VK of the corresponding versioned app
        /// (SHA-256 of the public key).
        #[arg(long)]
        pubkey: Option<PathBuf>,
    },

    /// Generate a new BIP-340 Schnorr signing keypair (secp256k1) for a versioned app.
    ///
    /// Prints a JSON object with hex-encoded `public_key`, `secret_key`, and computed `vk`
    /// (SHA-256 of public key) to stdout. The `charms` shell wrapper writes that JSON to
    /// `--out` (default: `.charms/app-key.json`) with mode `0600`.
    ///
    /// **Security:** the `secret_key` field is sensitive. Do not commit it to source
    /// control or paste it into chats/logs.
    Keygen {
        /// Path the wrapper writes the keypair JSON to (default: `.charms/app-key.json`).
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Sign a Wasm binary's SHA-256 hash with an app signing key.
    ///
    /// The signature is a BIP-340 Schnorr signature (over secp256k1) of the binary's
    /// SHA-256 hash. By default writes `<wasm-path>.sig.yaml` (same as `app build`
    /// auto-signing).
    Sign {
        /// Path to the keypair JSON produced by `app keygen` (default: `.charms/app-key.json`).
        #[arg(long, default_value = ".charms/app-key.json")]
        key: PathBuf,

        /// Path to the Wasm binary to sign (uses the release build output if omitted).
        #[arg(long)]
        bin: Option<PathBuf>,

        /// Path to write the signature to (default: `<wasm-path>.sig.yaml`).
        /// `.yaml`/`.yml` extensions write a VK-keyed YAML map; other extensions write JSON.
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Verify a Wasm binary signature produced by `app sign`.
    ///
    /// Checks the BIP-340 Schnorr signature over the binary's SHA-256 hash.
    /// By default reads `<wasm-path>.sig.yaml` (same as `app sign` / `app build` auto-signing).
    Verify {
        /// Path to the Wasm binary to verify (uses the release build output if omitted).
        #[arg(long)]
        bin: Option<PathBuf>,

        /// Path to the signature file (default: `<wasm-path>.sig.yaml`).
        #[arg(long)]
        sig: Option<PathBuf>,
    },
}

/// Flags of `charms util dest`.
#[derive(Args)]
pub struct DestParams {
    /// Bitcoin or Cardano address to convert.
    #[arg(long)]
    addr: Option<String>,

    /// Charms apps (format: tag/identity_hex/vk_hex). With one app, prints the v16 Scrolls
    /// spend address of that app on Cardano.
    #[arg(long)]
    apps: Vec<App>,

    /// Target chain (auto-detected from address if omitted).
    #[arg(long)]
    chain: Option<Chain>,
}

/// Flags of `charms teevm sign`.
#[derive(Args, Clone, Debug)]
pub struct TeevmSignParams {
    /// Decompressed Wasm module to deploy.
    #[arg(long)]
    pub wasm: PathBuf,

    /// Developer key JSON from `teevm keygen` (offline signing).
    #[arg(long, group = "signing_source")]
    pub key: Option<PathBuf>,

    /// Remote signer canister key derivation identifier as UTF-8 text (at most 128 bytes).
    #[arg(long, group = "signing_source")]
    pub remote_signer: Option<String>,

    /// Remote signer canister key derivation identifier as hex bytes (at most 128 bytes).
    #[arg(long, group = "signing_source")]
    pub remote_signer_hex: Option<String>,

    /// Module version. Must be at least 1 and not lower than the deployed version.
    #[arg(long, requires = "signing_source")]
    pub version: Option<u32>,

    /// The deployed Wasm module this deploy replaces.
    #[arg(long, requires = "signing_source", conflicts_with = "previous_hash")]
    pub previous_wasm: Option<PathBuf>,

    /// BLAKE3 hash (hex) of the deployed Wasm module this deploy replaces.
    #[arg(long, requires = "signing_source")]
    pub previous_hash: Option<String>,

    /// Path to write the Candid request to (default: `<wasm>` with extension `deploy.bin`).
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Optional path to write the lowercase hex Falcon-1024 public key (for `teevm vk --pubkey`).
    #[arg(long, requires = "signing_source")]
    pub pubkey_out: Option<PathBuf>,

    /// Write a request over the 2 MiB ICP ingress limit, for a canister that relays it to
    /// teeVM by inter-canister call.
    #[arg(long)]
    pub allow_oversized: bool,

    /// Remote signer identity and canister settings (used only with `--remote-signer` or
    /// `--remote-signer-hex`).
    #[command(flatten)]
    pub signer: SignerParams,
}

impl TeevmSignParams {
    /// Returns the remote signer identifier when `--remote-signer` or `--remote-signer-hex` is set.
    pub fn remote_signer_identifier(&self) -> Option<teevm::SignerIdentifier> {
        if let Some(text) = &self.remote_signer {
            Some(teevm::SignerIdentifier::Text(text.clone()))
        } else {
            self.remote_signer_hex
                .as_ref()
                .map(|hex| teevm::SignerIdentifier::Hex(hex.clone()))
        }
    }

    /// Returns true when this `teevm sign` invocation calls the remote signer canister.
    pub fn uses_remote_signer(&self) -> bool {
        self.remote_signer.is_some() || self.remote_signer_hex.is_some()
    }
}

/// Flags of `charms teevm signer public-key`.
#[derive(Args, Clone, Debug)]
pub struct TeevmSignerPublicKeyParams {
    /// Key derivation identifier as UTF-8 text (at most 128 bytes).
    #[arg(
        long,
        group = "signer_identifier",
        required_unless_present = "identifier_hex"
    )]
    pub identifier: Option<String>,

    /// Key derivation identifier as hex bytes (at most 128 bytes).
    #[arg(
        long,
        group = "signer_identifier",
        required_unless_present = "identifier"
    )]
    pub identifier_hex: Option<String>,

    /// Optional path to write the lowercase hex Falcon-1024 public key.
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Remote signer identity and canister settings.
    #[command(flatten)]
    pub signer: SignerParams,
}

impl TeevmSignerPublicKeyParams {
    /// Returns the selected [`teevm::SignerIdentifier`].
    pub fn signer_identifier(&self) -> anyhow::Result<teevm::SignerIdentifier> {
        signer_identifier_from_pair(self.identifier.as_deref(), self.identifier_hex.as_deref())
    }
}

/// Flags of `charms teevm signer sign`.
#[derive(Args, Clone, Debug)]
pub struct TeevmSignerSignParams {
    /// Key derivation identifier as UTF-8 text (at most 128 bytes).
    #[arg(
        long,
        group = "signer_identifier",
        required_unless_present = "identifier_hex"
    )]
    pub identifier: Option<String>,

    /// Key derivation identifier as hex bytes (at most 128 bytes).
    #[arg(
        long,
        group = "signer_identifier",
        required_unless_present = "identifier"
    )]
    pub identifier_hex: Option<String>,

    /// 32-byte digest to sign, as 64 hex characters (optional `0x` prefix).
    #[arg(long)]
    pub digest: String,

    /// Remote signer identity and canister settings.
    #[command(flatten)]
    pub signer: SignerParams,
}

impl TeevmSignerSignParams {
    /// Returns the selected [`teevm::SignerIdentifier`].
    pub fn signer_identifier(&self) -> anyhow::Result<teevm::SignerIdentifier> {
        signer_identifier_from_pair(self.identifier.as_deref(), self.identifier_hex.as_deref())
    }
}

fn signer_identifier_from_pair(
    text: Option<&str>,
    hex: Option<&str>,
) -> anyhow::Result<teevm::SignerIdentifier> {
    match (text, hex) {
        (Some(t), None) => Ok(teevm::SignerIdentifier::Text(t.to_string())),
        (None, Some(h)) => Ok(teevm::SignerIdentifier::Hex(h.to_string())),
        _ => bail!("pass exactly one of --identifier or --identifier-hex"),
    }
}

/// `charms teevm signer` subcommands.
#[derive(Subcommand, Clone, Debug)]
pub enum TeevmSignerCommands {
    /// Fetch the 1793-byte Falcon-1024 public key for `(caller, identifier)` from the remote
    /// signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`). Paid call ($0.25).
    PublicKey(#[command(flatten)] TeevmSignerPublicKeyParams),

    /// Sign a 32-byte digest under `(caller, identifier)` with Falcon-1024 via the remote signer
    /// canister (`7rqb7-fqaaa-aaaay-aafsa-cai`) and print JSON `{public_key, signature, vk}`.
    /// Paid call ($0.25).
    Sign(#[command(flatten)] TeevmSignerSignParams),
}

/// Flags of `charms teevm balance`.
#[derive(Args, Clone, Debug)]
pub struct TeevmBalanceParams {
    /// teeVM identity and canister.
    #[command(flatten)]
    pub teevm: TeeVmParams,

    /// IC HTTP API boundary URL for `test-overrides` builds (requires `--teevm-canister`;
    /// defaults to `https://ic0.app`).
    #[arg(long, env = "CHARMS_IC_URL")]
    pub ic_url: Option<String>,
}

/// `charms teevm` subcommands.
#[derive(Subcommand)]
pub enum TeevmCommands {
    /// Generate a Falcon-1024 developer key for an updatable teeVM module.
    ///
    /// Prints JSON with hex `public_key`, `secret_key` and the module `vk` to stdout. Whoever
    /// holds the key can replace the module. The `charms` shell wrapper writes that JSON to
    /// `--out` with mode `0600` and refuses to overwrite an existing file.
    Keygen {
        /// Path the wrapper writes the key to.
        #[arg(long)]
        out: PathBuf,
    },

    /// Print a module VK as hex.
    ///
    /// `--pubkey` gives the VK of every module deployed under a developer key:
    /// BLAKE3(scheme_id || public_key). `--wasm` gives the VK of an immutable module:
    /// BLAKE3(wasm).
    Vk {
        /// Developer key JSON from `teevm keygen`, or a hex Falcon-1024 public key.
        #[arg(
            long,
            alias = "updatable",
            conflicts_with = "wasm",
            required_unless_present = "wasm"
        )]
        pubkey: Option<PathBuf>,

        /// Decompressed Wasm module.
        #[arg(long, alias = "immutable")]
        wasm: Option<PathBuf>,
    },

    /// Write the Candid `DeployRequest` for teeVM `deploy` and print the module VK.
    ///
    /// Without `--key`, `--remote-signer`, or `--remote-signer-hex`, the module is immutable.
    /// With `--key`, signs offline. With `--remote-signer` or `--remote-signer-hex`, signs in
    /// one paid call through the remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`) and
    /// verifies the returned key and signature locally. A replacement names the module it
    /// replaces with `--previous-wasm` or `--previous-hash`. The request carries the module
    /// gzipped when that is smaller, and must fit the 2 MiB ICP ingress limit.
    #[command(alias = "sign-deploy")]
    Sign(#[command(flatten)] TeevmSignParams),

    /// Query or sign with the teeVM remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`).
    Signer {
        /// `signer` subcommand.
        #[command(subcommand)]
        command: TeevmSignerCommands,
    },

    /// Print the caller's teeVM ledger credit balance in microcents.
    Balance(#[command(flatten)] TeevmBalanceParams),
}

/// `charms util` subcommands.
#[derive(Subcommand)]
pub enum UtilCommands {
    /// Print hex-encoded `dest` value for use in spell YAML.
    ///
    /// Accepts either --addr (Bitcoin, Litecoin, Cardano or Ethereum address) or --apps
    /// (Cardano only).
    /// Prints the hex-encoded destination bytes to stdout.
    Dest(#[command(flatten)] DestParams),
}

fn parse() -> Cli {
    crate::logger::setup_logger();
    Cli::parse()
}

/// Parses argv and runs the selected command.
pub async fn run() -> anyhow::Result<()> {
    match parse().command {
        Commands::Spell {
            command: SpellCommands::Prove(params),
        } => {
            #[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
            {
                spell_cli().prove(params).await
            }
            #[cfg(not(all(feature = "component", target_os = "wasi", target_env = "p3")))]
            {
                match spell_cli().prove_offline(params)? {
                    Some(_) => bail!(NEEDS_ICP),
                    None => Ok(()),
                }
            }
        }
        Commands::Spell {
            command: SpellCommands::Check(params),
        } => {
            #[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
            {
                run_spell_check_component(params).await
            }
            #[cfg(not(all(feature = "component", target_os = "wasi", target_env = "p3")))]
            {
                if SpellCli::check_needs_ic(&params)? {
                    bail!(NEEDS_ICP);
                }
                spell_cli().check(params)
            }
        }
        Commands::Tx {
            command: TxCommands::ShowSpell(params),
        } => {
            #[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
            {
                run_tx_show_spell_component(params).await
            }
            #[cfg(not(all(feature = "component", target_os = "wasi", target_env = "p3")))]
            {
                tx::tx_show_spell(params)
            }
        }
        Commands::Blob { command } => {
            #[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
            {
                run_blob_component(command).await
            }
            #[cfg(not(all(feature = "component", target_os = "wasi", target_env = "p3")))]
            {
                let _ = command;
                bail!(NEEDS_ICP)
            }
        }
        Commands::Finality { command } => {
            #[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
            {
                run_finality_component(command).await
            }
            #[cfg(not(all(feature = "component", target_os = "wasi", target_env = "p3")))]
            {
                let _ = command;
                bail!(NEEDS_ICP)
            }
        }
        Commands::Teevm { command } if teevm_needs_ic(&command) => {
            #[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
            {
                run_teevm_component(command).await
            }
            #[cfg(not(all(feature = "component", target_os = "wasi", target_env = "p3")))]
            {
                let _ = command;
                bail!(NEEDS_ICP)
            }
        }
        command => run_offline(command),
    }
}

fn teevm_needs_ic(command: &TeevmCommands) -> bool {
    match command {
        TeevmCommands::Keygen { .. } | TeevmCommands::Vk { .. } => false,
        TeevmCommands::Sign(params) => params.uses_remote_signer(),
        TeevmCommands::Signer { .. } | TeevmCommands::Balance(_) => true,
    }
}

#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
async fn run_teevm_component(command: TeevmCommands) -> anyhow::Result<()> {
    match command {
        TeevmCommands::Sign(params) => {
            let identifier = params
                .remote_signer_identifier()
                .context("--remote-signer or --remote-signer-hex is required for remote signing")?;
            let version = params
                .version
                .context("--version is required with --remote-signer or --remote-signer-hex")?;
            let out = params
                .out
                .clone()
                .unwrap_or_else(|| teevm::default_out(&params.wasm));
            let session = params.signer.open_session()?;
            let identity_path = params.signer.identity_path()?;
            let result = teevm::sign_deploy_remote(
                &session,
                &params.wasm,
                &identifier,
                version,
                params.previous_wasm.as_deref(),
                params.previous_hash.as_deref(),
                &out,
                params.pubkey_out.as_deref(),
                params.allow_oversized,
                &[("--identity", identity_path)],
            )
            .await?;
            eprintln!("wrote {}", out.display());
            if let Some(pubkey_out) = params.pubkey_out.as_deref() {
                eprintln!("wrote {}", pubkey_out.display());
            }
            println!("{}", hex::encode(result.vk));
            Ok(())
        }
        TeevmCommands::Signer { command } => match command {
            TeevmSignerCommands::PublicKey(params) => {
                let identifier = params.signer_identifier()?;
                let session = params.signer.open_session()?;
                let identity_path = params.signer.identity_path()?;
                let (public_key, vk) = teevm::signer_public_key(
                    &session,
                    &identifier,
                    params.out.as_deref(),
                    &[("--identity", identity_path)],
                )
                .await?;
                if let Some(out) = params.out.as_deref() {
                    eprintln!("wrote {} (vk {})", out.display(), hex::encode(vk));
                } else {
                    eprintln!("vk {}", hex::encode(vk));
                    println!("{}", hex::encode(&public_key));
                }
                Ok(())
            }
            TeevmSignerCommands::Sign(params) => {
                let identifier = params.signer_identifier()?;
                let session = params.signer.open_session()?;
                let output = teevm::signer_sign(&session, &identifier, &params.digest).await?;
                println!("{}", serde_json::to_string_pretty(&output)?);
                Ok(())
            }
        },
        TeevmCommands::Balance(params) => {
            let session = params.teevm.open_session(params.ic_url.as_deref())?;
            let balance = session
                .ledger_balance()
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("{balance}");
            Ok(())
        }
        TeevmCommands::Keygen { .. } | TeevmCommands::Vk { .. } => {
            unreachable!("offline teevm commands are dispatched before run_teevm_component")
        }
    }
}

#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
async fn run_spell_check_component(params: SpellCheckParams) -> anyhow::Result<()> {
    if !SpellCli::check_needs_ic(&params)? {
        return spell_cli().check(params);
    }
    let deployment = charms::spell::deployment_pins()?;
    let blobs_cfg = params.blobs.to_config(&params.ic)?;
    let default_pow_chain = matches!(
        params.chain,
        Chain::Bitcoin | Chain::Litecoin | Chain::Dogecoin
    )
    .then_some(params.chain);
    let finality_cfg = params.finality.to_config(&params.ic, default_pow_chain)?;
    let identity =
        crate::teevm_session::optional_identity_from_pem_file(params.identity.identity.as_deref())?;
    let transport = crate::teevm_session::wasi_ic_transport(&blobs_cfg.ic, identity)?;
    let blobs_client = charms::blobs::BlobsClient::new(&transport, blobs_cfg);
    let finality_client = charms::finality::PowFinalityClient::new(&transport, finality_cfg);
    spell_cli()
        .check_with_services(
            params,
            &deployment,
            Some(&blobs_client),
            Some(&finality_client),
        )
        .await
}

#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
async fn run_tx_show_spell_component(params: ShowSpellParams) -> anyhow::Result<()> {
    let blobs_cfg = params.blobs.to_config(&params.ic)?;
    if !blobs_cfg.is_read_configured() {
        return tx::tx_show_spell(params);
    }
    let transport = crate::teevm_session::wasi_ic_transport(
        &blobs_cfg.ic,
        teevm_wasi_p3::Identity::anonymous(),
    )?;
    let blobs_client = charms::blobs::BlobsClient::new(&transport, blobs_cfg);
    tx::tx_show_spell_with_blobs(params, Some(&blobs_client)).await
}

#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
async fn run_blob_component(command: BlobCommands) -> anyhow::Result<()> {
    match command {
        BlobCommands::Put(params) => {
            let cfg = params.blobs.to_config(&params.ic)?;
            let identity = crate::teevm_session::optional_identity_from_pem_file(
                params.identity.identity.as_deref(),
            )?;
            let transport = crate::teevm_session::wasi_ic_transport(&cfg.ic, identity)?;
            let client = charms::blobs::BlobsClient::new(&transport, cfg);
            let hash_hex = blob::put_with_client(&client, &params).await?;
            println!("{hash_hex}");
            Ok(())
        }
        BlobCommands::Get(params) => {
            let cfg = params.blobs.to_config(&params.ic)?;
            let transport = crate::teevm_session::wasi_ic_transport(
                &cfg.ic,
                teevm_wasi_p3::Identity::anonymous(),
            )?;
            let client = charms::blobs::BlobsClient::new(&transport, cfg);
            let bytes = blob::get_with_client(&client, &params).await?;
            blob::write_fetched_blob(&bytes, params.out.as_deref(), params.raw)
        }
        BlobCommands::Has(params) => {
            let cfg = params.blobs.to_config(&params.ic)?;
            let transport = crate::teevm_session::wasi_ic_transport(
                &cfg.ic,
                teevm_wasi_p3::Identity::anonymous(),
            )?;
            let client = charms::blobs::BlobsClient::new(&transport, cfg);
            let exists = blob::has_with_client(&client, &params).await?;
            println!("{exists}");
            Ok(())
        }
    }
}

#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
async fn run_finality_component(command: FinalityCommands) -> anyhow::Result<()> {
    match command {
        FinalityCommands::Tip(params) => {
            let cfg = params.finality.to_config(&params.ic, Some(params.chain))?;
            let transport = crate::teevm_session::wasi_ic_transport(
                &cfg.ic,
                teevm_wasi_p3::Identity::anonymous(),
            )?;
            let client = charms::finality::PowFinalityClient::new(&transport, cfg);
            let tip = finality::tip_with_client(&client, &params).await?;
            println!("{}", serde_json::to_string_pretty(&tip)?);
            Ok(())
        }
        FinalityCommands::Vkey(params) => {
            let cfg = params.finality.to_config(&params.ic, Some(params.chain))?;
            let transport = crate::teevm_session::wasi_ic_transport(
                &cfg.ic,
                teevm_wasi_p3::Identity::anonymous(),
            )?;
            let client = charms::finality::PowFinalityClient::new(&transport, cfg);
            let vkey_hex = finality::vkey_with_client(&client, &params).await?;
            println!("{vkey_hex}");
            Ok(())
        }
        FinalityCommands::SubmitHeaders(params) => {
            let cfg = params.finality.to_config(&params.ic, Some(params.chain))?;
            let identity = crate::teevm_session::optional_identity_from_pem_file(
                params.identity.identity.as_deref(),
            )?;
            let transport = crate::teevm_session::wasi_ic_transport(&cfg.ic, identity)?;
            let client = charms::finality::PowFinalityClient::new(&transport, cfg);
            let summary = finality::submit_headers_with_client(&client, &params).await?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        FinalityCommands::Certify(params) => {
            let deployment = charms::spell::deployment_pins()?;
            let pins = charms_client::VerificationPins::from_deployment_pins(&deployment);
            let cfg = params.finality.to_config(&params.ic, Some(params.chain))?;
            let identity = crate::teevm_session::optional_identity_from_pem_file(
                params.identity.identity.as_deref(),
            )?;
            let transport = crate::teevm_session::wasi_ic_transport(&cfg.ic, identity)?;
            let client = charms::finality::PowFinalityClient::new(&transport, cfg);
            let output = finality::certify_with_client(&client, &params, Some(&pins)).await?;
            println!("{output}");
            Ok(())
        }
    }
}

/// Commands that do not call ICP.
fn run_offline(command: Commands) -> anyhow::Result<()> {
    match command {
        Commands::Spell {
            command: SpellCommands::Prove(_),
        }
        | Commands::Blob { .. }
        | Commands::Finality { .. } => bail!(NEEDS_ICP),
        Commands::Spell { command } => {
            let spell_cli = spell_cli();
            match command {
                SpellCommands::Check(params) => spell_cli.check(params),
                SpellCommands::Vk => spell_cli.print_vk(),
                SpellCommands::Prove(_) => unreachable!("handled above"),
            }
        }
        Commands::Tx { command } => match command {
            TxCommands::ShowSpell(params) => tx::tx_show_spell(params),
            TxCommands::Build(params) => tx::tx_build(params),
        },
        Commands::App { command } => match command {
            AppCommands::New { name } => app::new(&name),
            AppCommands::Vk { path, pubkey } => app::vk(path, pubkey),
            AppCommands::Build => app::build(),
            AppCommands::Keygen { out: _ } => app::keygen(),
            AppCommands::Sign { key, bin, out } => app::sign(key, bin, out),
            AppCommands::Verify { bin, sig } => app::verify(bin, sig),
        },
        Commands::Teevm { command } => match command {
            TeevmCommands::Keygen { out: _ } => teevm::keygen(),
            TeevmCommands::Vk { pubkey, wasm } => {
                println!(
                    "{}",
                    hex::encode(teevm::vk(pubkey.as_deref(), wasm.as_deref())?)
                );
                Ok(())
            }
            TeevmCommands::Sign(params) => {
                if params.uses_remote_signer() {
                    bail!(NEEDS_ICP);
                }
                if params.signer.signer_canister.is_some() {
                    bail!("--signer-canister requires --remote-signer or --remote-signer-hex");
                }
                let out = params
                    .out
                    .unwrap_or_else(|| teevm::default_out(&params.wasm));
                let vk = teevm::sign_deploy(
                    &params.wasm,
                    params.key.as_deref(),
                    params.version,
                    params.previous_wasm.as_deref(),
                    params.previous_hash.as_deref(),
                    &out,
                    params.pubkey_out.as_deref(),
                    params.allow_oversized,
                )?;
                eprintln!("wrote {}", out.display());
                if let Some(pubkey_out) = params.pubkey_out.as_deref() {
                    eprintln!("wrote {}", pubkey_out.display());
                }
                println!("{}", hex::encode(vk));
                Ok(())
            }
            TeevmCommands::Signer { .. } | TeevmCommands::Balance(_) => bail!(NEEDS_ICP),
        },
        Commands::Completions { shell } => generate_completions(shell),
        Commands::Util { command } => match command {
            UtilCommands::Dest(params) => util::dest(params),
        },
    }
}

fn spell_cli() -> SpellCli {
    SpellCli {
        app_runner: AppRunner::new(true),
    }
}

fn generate_completions(shell: Shell) -> anyhow::Result<()> {
    let cmd = &mut Cli::command();
    generate(shell, cmd, cmd.get_name().to_string(), &mut io::stdout());
    Ok(())
}

fn print_output<T: Serialize>(output: &T, json: bool) -> anyhow::Result<()> {
    match json {
        true => serde_json::to_writer_pretty(io::stdout(), &output)?,
        false => serde_yaml::to_writer(io::stdout(), &output)?,
    };
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::cli::spell::ethereum_placeholder_json;
    use charms_client::ethereum_tx::from_envelope_hex;
    use charms_client::tx::EnchantedTx;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const TX_ID: &str = "8cb5ef4b8fd977bd570fbe98db1eaed4f1bb223086ab3e8d0b1b6e892abe2b5d";
    const CALLER: &str = "1111111111111111111111111111111111111111";
    const SALT: &str = "0000000000000000000000000000000000000000000000000000000000000007";
    const CHARMS: &str = "3333333333333333333333333333333333333333";

    fn spell_file(name: &str, body: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "charms-placeholder-{}-{n}-{name}.yaml",
            std::process::id()
        ));
        fs::write(&path, body).unwrap();
        path
    }

    fn placeholder_spell() -> &'static str {
        r#"
version: 16
tx:
  outs:
    - {}
  coins:
    - amount: 0
      dest: "0102030405060708090a0b0c0d0e0f1011121314"
app_public_inputs: {}
"#
    }

    #[test]
    fn ethereum_prove_prints_one_record_hex() {
        let path = spell_file("beam", placeholder_spell());
        let cli = Cli::try_parse_from([
            "charms",
            "spell",
            "prove",
            "--chain",
            "ethereum",
            "--spell",
            path.to_str().unwrap(),
            "--caller",
            "0x1111111111111111111111111111111111111111",
            "--salt",
            "0x0000000000000000000000000000000000000000000000000000000000000007",
            "--chain-id",
            "1",
            "--charms",
            "0x3333333333333333333333333333333333333333",
        ])
        .unwrap();
        let Commands::Spell {
            command: SpellCommands::Prove(params),
        } = cli.command
        else {
            panic!("spell prove");
        };
        let printed = ethereum_placeholder_json(&params).unwrap();
        let hexes: Vec<String> = serde_json::from_str(&printed).unwrap();
        assert_eq!(hexes.len(), 1);
        assert_eq!(printed, format!("[\"{}\"]", hexes[0]));
        assert!(hexes[0].starts_with("43484554"));
        let record = from_envelope_hex(&hexes[0]).unwrap().unwrap();
        assert_eq!(record.chain_id, 1);
        assert_eq!(hex::encode(record.charms), CHARMS);
        assert_eq!(hex::encode(record.caller.unwrap()), CALLER);
        assert_eq!(hex::encode(record.salt.unwrap()), SALT);
        assert!(record.proof.is_empty());
        assert_eq!(record.tx_id().to_string(), TX_ID);
        tx::tx_show_spell(ShowSpellParams {
            chain: Chain::Ethereum,
            tx: hexes[0].clone(),
            json: true,
            blobs: BlobsParams::default(),
            ic: IcEndpointParams::default(),
        })
        .unwrap();
        let _ = fs::remove_file(path);
    }

    #[test]
    fn ethereum_tx_build_encodes_the_printed_tx() {
        let path = spell_file("build", placeholder_spell());
        let cli = Cli::try_parse_from([
            "charms",
            "spell",
            "prove",
            "--chain",
            "ethereum",
            "--spell",
            path.to_str().unwrap(),
            "--caller",
            "0x1111111111111111111111111111111111111111",
            "--salt",
            "0x0000000000000000000000000000000000000000000000000000000000000007",
            "--chain-id",
            "1",
            "--charms",
            "0x3333333333333333333333333333333333333333",
        ])
        .unwrap();
        let Commands::Spell {
            command: SpellCommands::Prove(params),
        } = cli.command
        else {
            panic!("spell prove");
        };
        let printed = ethereum_placeholder_json(&params).unwrap();
        let hexes: Vec<String> = serde_json::from_str(&printed).unwrap();
        let built_json = tx::ethereum_transact_json(&hexes[0]).unwrap();
        let built: serde_json::Value = serde_json::from_str(&built_json).unwrap();
        assert_eq!(
            built.as_object().unwrap().keys().collect::<Vec<_>>(),
            vec!["data", "from", "to", "value"]
        );
        assert!(built_json.starts_with("{\"from\":"));
        assert_eq!(built["from"], "0x1111111111111111111111111111111111111111");
        assert_eq!(built["to"], "0x3333333333333333333333333333333333333333");
        assert_eq!(built["value"], "0");
        let data = built["data"].as_str().unwrap();
        assert_eq!(data.len(), 1738);
        assert!(data.starts_with("0x27485a93"));
        assert_eq!(
            hex::encode(Sha256::digest(data.as_bytes())),
            "59553ae6f8643ca5d2382a821b28b613f7e5a671e8c19daf41950eb72043945d",
            "sha256 of the empty-UTXO transact calldata"
        );
        let err = tx::ethereum_transact_json(&printed).unwrap_err();
        assert_eq!(err.to_string(), "expected the Ethereum record hex");

        let parsed = Cli::try_parse_from([
            "charms",
            "tx",
            "build",
            "--chain",
            "ethereum",
            "--tx",
            hexes[0].as_str(),
        ])
        .unwrap();
        let Commands::Tx {
            command: TxCommands::Build(build),
        } = parsed.command
        else {
            panic!("tx build");
        };
        assert_eq!(build.chain, Chain::Ethereum);
        let err = tx::tx_build(TxBuildParams {
            chain: Chain::Bitcoin,
            tx: hexes[0].clone(),
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "tx build is implemented for ethereum");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn ethereum_tx_build_does_not_print_a_call_for_a_broken_record() {
        let path = spell_file("reject", placeholder_spell());
        let cli = Cli::try_parse_from([
            "charms",
            "spell",
            "prove",
            "--chain",
            "ethereum",
            "--spell",
            path.to_str().unwrap(),
            "--caller",
            "0x1111111111111111111111111111111111111111",
            "--salt",
            "0x0000000000000000000000000000000000000000000000000000000000000007",
            "--chain-id",
            "1",
            "--charms",
            "0x3333333333333333333333333333333333333333",
        ])
        .unwrap();
        let Commands::Spell {
            command: SpellCommands::Prove(params),
        } = cli.command
        else {
            panic!("spell prove");
        };
        let printed = ethereum_placeholder_json(&params).unwrap();
        let hexes: Vec<String> = serde_json::from_str(&printed).unwrap();
        let record = from_envelope_hex(&hexes[0]).unwrap().unwrap();
        let mut missing_salt = record.clone();
        missing_salt.salt = None;
        let mut changed_caller = record.clone();
        changed_caller.caller = Some([0x22; 20]);
        let mut changed_salt = record;
        let mut salt = changed_salt.salt.unwrap();
        salt[31] = salt[31].wrapping_add(1);
        changed_salt.salt = Some(salt);
        let cases = [
            (missing_salt.hex(), "ethereum placeholder is missing a salt"),
            (
                changed_caller.hex(),
                "ethereum placeholder anchor does not match the caller and salt",
            ),
            (
                changed_salt.hex(),
                "ethereum placeholder anchor does not match the caller and salt",
            ),
        ];
        for (tx_hex, message) in cases {
            let err = tx::ethereum_transact_json(&tx_hex).unwrap_err();
            assert_eq!(err.to_string(), message);
            let err = tx::tx_build(TxBuildParams {
                chain: Chain::Ethereum,
                tx: tx_hex,
            })
            .unwrap_err();
            assert_eq!(err.to_string(), message);
        }
        let _ = fs::remove_file(path);
    }

    #[test]
    fn ethereum_prove_for_an_empty_utxo_takes_no_prev_txs() {
        let path = spell_file("prev", placeholder_spell());
        let cli = Cli::try_parse_from([
            "charms",
            "spell",
            "prove",
            "--chain",
            "ethereum",
            "--spell",
            path.to_str().unwrap(),
            "--caller",
            "1111111111111111111111111111111111111111",
            "--salt",
            "0000000000000000000000000000000000000000000000000000000000000007",
            "--chain-id",
            "1",
            "--charms",
            "3333333333333333333333333333333333333333",
            "--prev-txs",
            "00",
        ])
        .unwrap();
        let Commands::Spell {
            command: SpellCommands::Prove(params),
        } = cli.command
        else {
            panic!("spell prove");
        };
        let err = ethereum_placeholder_json(&params).unwrap_err();
        assert_eq!(
            err.to_string(),
            "--prev-txs is not used for an Ethereum placeholder"
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn ethereum_prove_rejects_a_short_salt() {
        let path = spell_file("salt", placeholder_spell());
        let cli = Cli::try_parse_from([
            "charms",
            "spell",
            "prove",
            "--chain",
            "ethereum",
            "--spell",
            path.to_str().unwrap(),
            "--caller",
            "1111111111111111111111111111111111111111",
            "--salt",
            "07",
            "--chain-id",
            "1",
            "--charms",
            "3333333333333333333333333333333333333333",
        ])
        .unwrap();
        let Commands::Spell {
            command: SpellCommands::Prove(params),
        } = cli.command
        else {
            panic!("spell prove");
        };
        let err = ethereum_placeholder_json(&params).unwrap_err();
        assert_eq!(err.to_string(), "expected 32 bytes, got 1");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn bitcoin_and_cardano_prove_reject_ethereum_options() {
        let cases = [
            ("--caller", "11", "--caller requires --chain ethereum"),
            ("--salt", "00", "--salt requires --chain ethereum"),
            ("--chain-id", "1", "--chain-id requires --chain ethereum"),
            ("--charms", "33", "--charms requires --chain ethereum"),
            ("--nonce", "1", "--nonce requires --chain ethereum"),
            (
                "--gas-limit",
                "21000",
                "--gas-limit requires --chain ethereum",
            ),
            (
                "--max-fee-per-gas",
                "1",
                "--max-fee-per-gas requires --chain ethereum",
            ),
            (
                "--max-priority-fee-per-gas",
                "1",
                "--max-priority-fee-per-gas requires --chain ethereum",
            ),
        ];
        for chain in ["bitcoin", "cardano"] {
            let cli = Cli::try_parse_from([
                "charms",
                "spell",
                "prove",
                "--chain",
                chain,
                "--spell",
                "unused.yaml",
                "--tx-format",
                "unsigned-tx",
                "--nonce",
                "1",
                "--gas-limit",
                "21000",
                "--max-fee-per-gas",
                "1",
                "--max-priority-fee-per-gas",
                "1",
            ])
            .unwrap();
            let Commands::Spell {
                command: SpellCommands::Prove(params),
            } = cli.command
            else {
                panic!("spell prove");
            };
            let err = super::spell_cli().prove_offline(params).unwrap_err();
            assert_eq!(
                err.to_string(),
                "--tx-format unsigned-tx requires --chain ethereum",
                "{chain} --tx-format"
            );
            for (flag, value, message) in cases {
                let cli = Cli::try_parse_from([
                    "charms",
                    "spell",
                    "prove",
                    "--chain",
                    chain,
                    "--spell",
                    "unused.yaml",
                    flag,
                    value,
                ])
                .unwrap();
                let Commands::Spell {
                    command: SpellCommands::Prove(params),
                } = cli.command
                else {
                    panic!("spell prove");
                };
                let err = super::spell_cli().prove_offline(params).unwrap_err();
                assert_eq!(err.to_string(), message, "{chain} {flag}");
            }
        }
    }

    #[test]
    fn bitcoin_prove_still_requires_a_change_address() {
        let cli =
            Cli::try_parse_from(["charms", "spell", "prove", "--spell", "unused.yaml"]).unwrap();
        let Commands::Spell {
            command: SpellCommands::Prove(params),
        } = cli.command
        else {
            panic!("spell prove");
        };
        let err = super::spell_cli().prove_offline(params).unwrap_err();
        assert_eq!(
            err.to_string(),
            "--change-address is required for this chain"
        );
    }

    fn ethereum_prove_params(extra: &[&str]) -> SpellProveParams {
        let path = spell_file("flags", placeholder_spell());
        let mut args = vec![
            "charms",
            "spell",
            "prove",
            "--chain",
            "ethereum",
            "--spell",
            path.to_str().unwrap(),
            "--caller",
            "0x1111111111111111111111111111111111111111",
            "--salt",
            "0x0000000000000000000000000000000000000000000000000000000000000007",
            "--chain-id",
            "1",
            "--charms",
            "0x3333333333333333333333333333333333333333",
        ];
        args.extend(extra);
        let cli = Cli::try_parse_from(args).unwrap();
        let Commands::Spell {
            command: SpellCommands::Prove(params),
        } = cli.command
        else {
            panic!("spell prove");
        };
        params
    }

    #[test]
    fn ethereum_prove_can_print_an_unsigned_transaction() {
        let params = ethereum_prove_params(&[
            "--tx-format",
            "unsigned-tx",
            "--nonce",
            "7",
            "--gas-limit",
            "500000",
            "--max-fee-per-gas",
            "2000000000",
            "--max-priority-fee-per-gas",
            "1000000",
        ]);
        let printed = ethereum_placeholder_json(&params).unwrap();
        assert!(printed.starts_with("0x02"), "{printed}");
        let raw = hex::decode(printed.trim_start_matches("0x")).unwrap();
        let shown = charms::ethereum_raw::spell_from_raw_transaction(&raw)
            .unwrap()
            .unwrap();
        let record_params = ethereum_prove_params(&[]);
        let record_json = ethereum_placeholder_json(&record_params).unwrap();
        let hexes: Vec<String> = serde_json::from_str(&record_json).unwrap();
        let record = from_envelope_hex(&hexes[0]).unwrap().unwrap();
        assert_eq!(shown, record.decode().unwrap());
        tx::tx_show_spell(ShowSpellParams {
            chain: Chain::Ethereum,
            tx: printed,
            json: true,
            blobs: BlobsParams::default(),
            ic: IcEndpointParams::default(),
        })
        .unwrap();
        tx::tx_show_spell(ShowSpellParams {
            chain: Chain::Ethereum,
            tx: format!("0x{}\n", hexes[0]),
            json: false,
            blobs: BlobsParams::default(),
            ic: IcEndpointParams::default(),
        })
        .unwrap();
        let _ = fs::remove_file(&params.spell);
        let _ = fs::remove_file(&record_params.spell);
    }

    #[test]
    fn ethereum_unsigned_tx_requires_the_fee_fields() {
        let path = spell_file("fees", placeholder_spell());
        let missing = Cli::try_parse_from([
            "charms",
            "spell",
            "prove",
            "--chain",
            "ethereum",
            "--spell",
            path.to_str().unwrap(),
            "--caller",
            "0x1111111111111111111111111111111111111111",
            "--salt",
            "0x0000000000000000000000000000000000000000000000000000000000000007",
            "--chain-id",
            "1",
            "--charms",
            "0x3333333333333333333333333333333333333333",
            "--tx-format",
            "unsigned-tx",
            "--gas-limit",
            "21000",
            "--max-fee-per-gas",
            "1",
            "--max-priority-fee-per-gas",
            "1",
        ]);
        let err = match missing {
            Ok(_) => panic!("unsigned-tx without --nonce parsed"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("required") && err.contains("--nonce"), "{err}");
        let stray_nonce = ethereum_prove_params(&["--nonce", "1"]);
        let err = ethereum_placeholder_json(&stray_nonce).unwrap_err();
        assert_eq!(err.to_string(), "--nonce requires --tx-format unsigned-tx");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&stray_nonce.spell);
    }

    #[test]
    fn ethereum_show_spell_accepts_raw_mainnet_transactions() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures/ethereum");
        for hash in [
            "0x82439d38cb7a87912ab4da6016fa9b2b8598020ff9121ebf388056cc8ae6a7af",
            "0xf9bf737f435fea4a2c8d3337b7dfc94040ac986800bf8a1c9ddbdf754ee86ce5",
            "0x44a897c638cee33e62441af150a8c978f3303576b701dff3ada0974c017a1154",
            "0xddbd6e2afd317aff3a761c273c0d7b0b7c33af23538dab5d5cc97e4e41f0999d",
        ] {
            let raw = fs::read_to_string(dir.join(format!("{hash}.raw.txt"))).unwrap();
            tx::tx_show_spell(ShowSpellParams {
                chain: Chain::Ethereum,
                tx: raw,
                json: false,
                blobs: BlobsParams::default(),
                ic: IcEndpointParams::default(),
            })
            .unwrap();
        }
        let err = tx::tx_show_spell(ShowSpellParams {
            chain: Chain::Ethereum,
            tx: "0x05".into(),
            json: false,
            blobs: BlobsParams::default(),
            ic: IcEndpointParams::default(),
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "not an ethereum transaction");
    }

    #[test]
    fn spell_prove_reaches_teevm_as_the_given_identity_and_canister() {
        let cli = Cli::try_parse_from([
            "charms",
            "spell",
            "prove",
            "--identity",
            "/keys/charms.pem",
            "--teevm-canister",
            "tacke-5iaaa-aaaay-aae4q-cai",
        ])
        .unwrap();
        let Commands::Spell {
            command: SpellCommands::Prove(params),
        } = cli.command
        else {
            panic!("spell prove");
        };
        assert_eq!(
            params.teevm.identity,
            Some(PathBuf::from("/keys/charms.pem"))
        );
        assert_eq!(
            params.teevm.teevm_canister.as_deref(),
            Some("tacke-5iaaa-aaaay-aae4q-cai")
        );
    }

    #[test]
    fn proving_without_an_identity_is_refused() {
        let err = TeeVmParams::default().identity_path().err().unwrap();
        assert_eq!(
            err.to_string(),
            "--identity or CHARMS_ICP_IDENTITY is required: teeVM refuses the anonymous principal"
        );
    }

    #[test]
    fn teevm_vk_takes_exactly_one_of_pubkey_and_wasm() {
        for (flag, path) in [("--pubkey", "key.json"), ("--wasm", "module.wasm")] {
            let cli = Cli::try_parse_from(["charms", "teevm", "vk", flag, path]).unwrap();
            assert!(matches!(
                cli.command,
                Commands::Teevm {
                    command: TeevmCommands::Vk { .. }
                }
            ));
        }
        assert!(Cli::try_parse_from(["charms", "teevm", "vk"]).is_err());
        assert!(
            Cli::try_parse_from(["charms", "teevm", "vk", "--pubkey", "k", "--wasm", "m.wasm"])
                .is_err()
        );
    }

    #[test]
    fn teevm_sign_deploy_needs_a_key_to_version_or_replace() {
        for sub in ["sign", "sign-deploy"] {
            let unsigned = ["charms", "teevm", sub, "--wasm", "m.wasm"];
            Cli::try_parse_from(unsigned).unwrap();
            for extra in [
                ["--version", "2"],
                ["--previous-wasm", "old.wasm"],
                ["--previous-hash", "00"],
                ["--pubkey-out", "k.pub"],
            ] {
                assert!(Cli::try_parse_from([unsigned.as_slice(), &extra].concat()).is_err());
            }
        }
        let cli = Cli::try_parse_from([
            "charms",
            "teevm",
            "sign",
            "--wasm",
            "m.wasm",
            "--key",
            "key.json",
            "--version",
            "2",
            "--previous-wasm",
            "old.wasm",
            "--pubkey-out",
            "key.pub",
        ])
        .unwrap();
        let Commands::Teevm {
            command: TeevmCommands::Sign(params),
        } = cli.command
        else {
            panic!("teevm sign");
        };
        assert_eq!(params.version, Some(2));
        assert_eq!(params.previous_wasm, Some(PathBuf::from("old.wasm")));
        assert_eq!(params.out, None);
        assert_eq!(params.pubkey_out, Some(PathBuf::from("key.pub")));
        assert!(!params.allow_oversized);
        assert!(!params.uses_remote_signer());

        let relayed = Cli::try_parse_from([
            "charms",
            "teevm",
            "sign",
            "--wasm",
            "m.wasm",
            "--allow-oversized",
        ]);
        let Commands::Teevm {
            command: TeevmCommands::Sign(params),
        } = relayed.unwrap().command
        else {
            panic!("teevm sign");
        };
        assert!(params.allow_oversized);
    }

    #[test]
    fn teevm_remote_signer_cli_flags_parse_and_enforce_exclusivity() {
        let remote = Cli::try_parse_from([
            "charms",
            "teevm",
            "sign",
            "--wasm",
            "cardano-v1.wasm",
            "--remote-signer",
            "charms/v16/cardano",
            "--version",
            "1",
            "--out",
            "cardano-v1.deploy.bin",
            "--pubkey-out",
            "cardano.pub",
            "--identity",
            "/keys/deploy.pem",
            "--signer-canister",
            "7rqb7-fqaaa-aaaay-aafsa-cai",
        ])
        .unwrap();
        let Commands::Teevm {
            command: TeevmCommands::Sign(params),
        } = remote.command
        else {
            panic!("teevm sign");
        };
        assert!(params.uses_remote_signer());
        assert_eq!(
            params.remote_signer_identifier(),
            Some(teevm::SignerIdentifier::Text("charms/v16/cardano".into()))
        );
        assert_eq!(params.version, Some(1));
        assert_eq!(params.pubkey_out, Some(PathBuf::from("cardano.pub")));
        assert_eq!(
            params.signer.identity,
            Some(PathBuf::from("/keys/deploy.pem"))
        );
        assert_eq!(
            params.signer.signer_canister.as_deref(),
            Some("7rqb7-fqaaa-aaaay-aafsa-cai")
        );

        let remote_hex = Cli::try_parse_from([
            "charms",
            "teevm",
            "sign-deploy",
            "--wasm",
            "m.wasm",
            "--remote-signer-hex",
            "deadbeef",
            "--version",
            "2",
            "--previous-hash",
            &"11".repeat(32),
        ])
        .unwrap();
        let Commands::Teevm {
            command: TeevmCommands::Sign(params),
        } = remote_hex.command
        else {
            panic!("teevm sign-deploy");
        };
        assert!(params.uses_remote_signer());
        assert_eq!(
            params.remote_signer_identifier(),
            Some(teevm::SignerIdentifier::Hex("deadbeef".into()))
        );

        for conflict in [
            vec![
                "charms",
                "teevm",
                "sign",
                "--wasm",
                "m.wasm",
                "--key",
                "k.json",
                "--remote-signer",
                "id",
                "--version",
                "1",
            ],
            vec![
                "charms",
                "teevm",
                "sign",
                "--wasm",
                "m.wasm",
                "--remote-signer",
                "id",
                "--remote-signer-hex",
                "aa",
                "--version",
                "1",
            ],
            vec![
                "charms",
                "teevm",
                "sign",
                "--wasm",
                "m.wasm",
                "--key",
                "k.json",
                "--remote-signer-hex",
                "aa",
                "--version",
                "1",
            ],
        ] {
            assert!(Cli::try_parse_from(conflict).is_err());
        }

        let pk = Cli::try_parse_from([
            "charms",
            "teevm",
            "signer",
            "public-key",
            "--identifier",
            "charms/v16/cardano",
            "--out",
            "cardano.pub",
            "--identity",
            "/keys/deploy.pem",
        ])
        .unwrap();
        let Commands::Teevm {
            command:
                TeevmCommands::Signer {
                    command: TeevmSignerCommands::PublicKey(params),
                },
        } = pk.command
        else {
            panic!("teevm signer public-key");
        };
        assert_eq!(
            params.signer_identifier().unwrap(),
            teevm::SignerIdentifier::Text("charms/v16/cardano".into())
        );
        assert_eq!(params.out, Some(PathBuf::from("cardano.pub")));

        assert!(Cli::try_parse_from(["charms", "teevm", "signer", "public-key"]).is_err());
        assert!(
            Cli::try_parse_from([
                "charms",
                "teevm",
                "signer",
                "public-key",
                "--identifier",
                "a",
                "--identifier-hex",
                "61",
            ])
            .is_err()
        );

        let sign = Cli::try_parse_from([
            "charms",
            "teevm",
            "signer",
            "sign",
            "--identifier-hex",
            "6162",
            "--digest",
            &"cd".repeat(32),
        ])
        .unwrap();
        let Commands::Teevm {
            command:
                TeevmCommands::Signer {
                    command: TeevmSignerCommands::Sign(params),
                },
        } = sign.command
        else {
            panic!("teevm signer sign");
        };
        assert_eq!(
            params.signer_identifier().unwrap(),
            teevm::SignerIdentifier::Hex("6162".into())
        );
        assert_eq!(params.digest, "cd".repeat(32));

        let balance = Cli::try_parse_from([
            "charms",
            "teevm",
            "balance",
            "--identity",
            "/keys/deploy.pem",
        ])
        .unwrap();
        assert!(matches!(
            balance.command,
            Commands::Teevm {
                command: TeevmCommands::Balance(_)
            }
        ));

        let err = SignerParams::default().identity_path().unwrap_err();
        assert_eq!(
            err.to_string(),
            "--identity or CHARMS_ICP_IDENTITY is required: the remote signer refuses the \
             anonymous principal"
        );
    }

    #[test]
    fn blob_and_finality_cli_flags_parse_and_build_configs() {
        let cli = Cli::try_parse_from([
            "charms",
            "blob",
            "put",
            "--hex",
            "deadbeef",
            "--blobs-canister",
            "aaaaa-aa",
            "--ic-url",
            "https://icp-api.io",
            "--cycles-wallet",
            "aaaaa-aa",
            "--blobs-max-cycles",
            "100000000",
        ])
        .unwrap();
        let Commands::Blob {
            command: BlobCommands::Put(params),
        } = cli.command
        else {
            panic!("blob put");
        };
        let cfg = params.blobs.to_config(&params.ic).unwrap();
        assert!(cfg.is_write_configured());
        assert_eq!(cfg.max_cycles, Some(100_000_000));
        assert_eq!(cfg.ic.ic_url, "https://icp-api.io");

        for chain in ["bitcoin", "litecoin", "dogecoin"] {
            let cli = Cli::try_parse_from([
                "charms",
                "finality",
                "certify",
                "--chain",
                chain,
                "--tx",
                "00",
                "--block-hash",
                &"11".repeat(32),
                "--tx-index",
                "1",
                "--merkle-branch",
                &"22".repeat(32),
                "--finality-canister",
                "aaaaa-aa",
                "--cert-only",
            ])
            .unwrap();
            let Commands::Finality {
                command: FinalityCommands::Certify(params),
            } = cli.command
            else {
                panic!("finality certify");
            };
            let cfg = params
                .finality
                .to_config(&params.ic, Some(params.chain))
                .unwrap();
            assert!(cfg.canister_for(params.chain).is_ok());
            assert!(params.cert_only);
        }

        // spell prove accepts --publish-blobs, --finality-proofs, and canister overrides,
        // and rejects --publish-blobs combined with --payload.
        assert!(
            Cli::try_parse_from(["charms", "spell", "prove", "--payload", "--publish-blobs",])
                .is_err()
        );
        let prove_cli = Cli::try_parse_from([
            "charms",
            "spell",
            "prove",
            "--chain",
            "dogecoin",
            "--publish-blobs",
            "--blobs-canister",
            "aaaaa-aa",
            "--finality-proofs",
            "/tmp/proofs.yaml",
            "--finality-dogecoin-canister",
            "aaaaa-aa",
        ])
        .unwrap();
        let Commands::Spell {
            command: SpellCommands::Prove(params),
        } = prove_cli.command
        else {
            panic!("spell prove");
        };
        assert!(params.publish_blobs);
        assert_eq!(
            params.finality_proofs,
            Some(PathBuf::from("/tmp/proofs.yaml"))
        );
    }

    #[test]
    fn cli_flags_override_invalid_environment_settings_before_parsing() {
        let bad_env = |name: &str| match name {
            IC_URL_ENV => Some("ftp://bad".into()),
            IC_CYCLES_WALLET_ENV => Some("not-a-principal".into()),
            BLOBS_CANISTER_ENV => Some("not-a-principal".into()),
            BLOBS_HTTP_URL_ENV => Some("ftp://bad-blobs".into()),
            BLOBS_MAX_CYCLES_ENV => Some("not-a-number".into()),
            FINALITY_BITCOIN_CANISTER_ENV => Some("bad-btc".into()),
            FINALITY_LITECOIN_CANISTER_ENV => Some("bad-ltc".into()),
            FINALITY_DOGECOIN_CANISTER_ENV => Some("bad-third".into()),
            FINALITY_CERTIFY_CYCLES_ENV => Some("not-a-number".into()),
            _ => None,
        };

        let ic = IcEndpointParams {
            ic_url: Some("https://icp-api.io".into()),
            cycles_wallet: Some("aaaaa-aa".into()),
        };
        let ic_cfg = ic.to_ic_config_with(bad_env).unwrap();
        assert_eq!(ic_cfg.ic_url, "https://icp-api.io");
        assert!(ic_cfg.cycles_wallet.is_some());

        let blobs = BlobsParams {
            blobs_canister: Some("aaaaa-aa".into()),
            blobs_http_url: Some("https://blobs.example.com".into()),
            blobs_max_cycles: Some(500_000),
        };
        let blobs_cfg = blobs.to_config_with(&ic, bad_env).unwrap();
        assert!(blobs_cfg.is_write_configured());
        assert_eq!(
            blobs_cfg.http_url.as_deref(),
            Some("https://blobs.example.com")
        );
        assert_eq!(blobs_cfg.max_cycles, Some(500_000));

        let finality = FinalityCanisterParams {
            finality_canister: Some("aaaaa-aa".into()),
            finality_bitcoin_canister: Some("not-used-when-default-is-btc".into()),
            finality_litecoin_canister: Some("aaaaa-aa".into()),
            finality_dogecoin_canister: Some("aaaaa-aa".into()),
            finality_certify_cycles: Some(6_000_000_000),
        };
        let fin_cfg = finality
            .to_config_with(&ic, Some(Chain::Bitcoin), bad_env)
            .unwrap();
        assert!(fin_cfg.canister_for(Chain::Bitcoin).is_ok());
        assert!(fin_cfg.canister_for(Chain::Litecoin).is_ok());
        assert!(fin_cfg.canister_for(Chain::Dogecoin).is_ok());
        assert_eq!(fin_cfg.certify_cycles, 6_000_000_000);
    }
}

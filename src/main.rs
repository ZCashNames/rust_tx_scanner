use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use futures::StreamExt;

use lightwallet_protocol::{
    CompactTxStreamerClient, ChainSpec, BlockId, TxFilter, Empty,
};
use tonic::codec::CompressionEncoding;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use tonic::{Code, Status};

use zcash_address::unified::{
    Address, Ufvk, Uivk, Receiver, Fvk, Ivk, Container, Encoding, Revision,
};
use orchard::keys::{PreparedIncomingViewingKey, Scope, FullViewingKey, IncomingViewingKey};
use orchard::note_encryption::IronwoodDomain;
use zcash_protocol::consensus::{pow_target_spacing, BranchId, BlockHeight, Network, Parameters};
use zcash_primitives::transaction::Transaction;
use zcash_note_encryption::try_note_decryption;

/// Maximum concurrent `GetBlock` calls issued while scanning a range.
const BLOCK_FETCH_CONCURRENCY: usize = 24;

/// Maximum concurrent `GetTransaction` calls issued while scanning a range.
const TX_FETCH_CONCURRENCY: usize = 32;

/// How many more times a request is sent that the node failed for a reason that passes
/// (`is_transient()`).
const RETRIES: u32 = 5;

/// The pause before the first of them, doubled before each next one: 1, 2, 4, 8 and 16 s, 31 s in
/// all, each with up to a quarter more at random, so that the requests of a scan do not all come
/// back at once. A public node that limits the requests from one address (zec.rocks: "per-IP rate
/// limit exceeded") lets them through again within that.
#[cfg(not(test))]
const RETRY_FIRST_PAUSE: Duration = Duration::from_secs(1);
#[cfg(test)]
const RETRY_FIRST_PAUSE: Duration = Duration::from_millis(1);

/// Until when every request of this process waits before it is sent: set when the node says it gets
/// too many from this address (`ResourceExhausted`), so that the other requests of a scan, up to
/// `TX_FETCH_CONCURRENCY` of them at once, hold back with the one told so rather than run into the
/// same limit one after another. One process reads one node.
static PAUSED_UNTIL: Mutex<Option<tokio::time::Instant>> = Mutex::new(None);

/// How many blocks past the newest one the node gives (`GetLatestBlock`) a `scan` may end at, waiting
/// for them. One public node can be several servers behind one address (zec.rocks), which get each
/// block a few seconds apart: a block one call of the scanner was told of may be one the server the
/// next call lands on does not have yet. The indexer and the registrar scan the newest block
/// `syncstatus` or `blockcount` named a moment before, and 4 of 103 such scans of zec.rocks failed
/// ("Requested end block … exceeds latest blockchain height", 2026-12-18); 13 of 229 `blockcount`
/// calls in a row there named a block lower than the call before, for 2.5 to 6 s after a new block.
const TIP_SLACK_BLOCKS: u64 = 2;

/// How many times a `scan` asks the node again for its newest block while it waits for those blocks,
/// one `TIP_POLL` apart: 10 s, past the 6 s the servers of zec.rocks were seen apart.
const TIP_POLLS: u32 = 10;
#[cfg(not(test))]
const TIP_POLL: Duration = Duration::from_secs(1);
#[cfg(test)]
const TIP_POLL: Duration = Duration::from_millis(1);

/// A request the node failed, and how many times it was sent (see `send()`).
#[derive(Debug)]
struct NodeError {
    status: Status,
    sent: u32,
}

impl std::fmt::Display for NodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.status)?;
        if self.sent > 1 {
            write!(f, " (sent {} times)", self.sent)?;
        }
        Ok(())
    }
}

impl std::error::Error for NodeError {}

/// Whether a request the node failed is worth sending again: the node gets too many requests from
/// this address (`ResourceExhausted`), cannot take one now (`Unavailable`, `Aborted`), dropped it
/// (`Cancelled`, `DeadlineExceeded`), or the connection went away. tonic tells a connection the
/// node closed or broke - an HTTP/2 GOAWAY, as eu.zec.stardust.rest sends after a while, or a
/// reset - as `Internal` or `Unknown` with the transport error as its source; the channel opens a
/// new connection for the next request. Not what the node answered about the request itself: a
/// transaction or block it does not have (`NotFound`), a request it refuses, an error of its own.
fn is_transient(status: &Status) -> bool {
    match status.code() {
        Code::ResourceExhausted
        | Code::Unavailable
        | Code::Aborted
        | Code::Cancelled
        | Code::DeadlineExceeded => true,
        Code::Internal | Code::Unknown => {
            status.message().starts_with("h2 protocol error")
                || std::error::Error::source(status)
                    .is_some_and(|source| source.downcast_ref::<tonic::transport::Error>().is_some())
        }
        _ => false,
    }
}

/// Whether the node said it gets too many requests from this address: the only failure the probe of
/// `connect_client()` sends its request again for, as any other means the next way to connect is
/// to be tried.
fn is_rate_limited(status: &Status) -> bool {
    status.code() == Code::ResourceExhausted
}

/// Up to `max`, at random enough to spread the retries of one scan.
fn jitter(max: Duration) -> Duration {
    static STATE: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos()));
    let mut x = STATE.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed) ^ nanos;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    max.mul_f64((x % 1000) as f64 / 1000.0)
}

/// Waits while the node has asked this process to hold back (`PAUSED_UNTIL`).
async fn wait_while_paused() {
    let until = *PAUSED_UNTIL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(until) = until {
        tokio::time::sleep_until(until).await;
    }
}

/// Holds back every request of this process until `until`, unless it is held longer already.
fn pause_all_until(until: tokio::time::Instant) {
    let mut paused = PAUSED_UNTIL.lock().unwrap_or_else(|e| e.into_inner());
    if paused.is_none_or(|current| current < until) {
        *paused = Some(until);
    }
}

/// Sends a request made by `request`, and again up to `RETRIES` times while it fails in a way
/// `retry_on` takes for one that passes, pausing before each (`RETRY_FIRST_PAUSE`). Each try is
/// made anew by `request`, on its own clone of the client. Without this, one request of the
/// thousands a scan of many blocks makes, turned away by a node that limits them, failed the scan
/// whole, and the indexer read the same blocks again on the next run, into the same limit.
async fn send<T, F, Fut>(retry_on: fn(&Status) -> bool, mut request: F) -> Result<T, NodeError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<tonic::Response<T>, Status>>,
{
    let mut pause = RETRY_FIRST_PAUSE;
    let mut sent = 0;
    loop {
        wait_while_paused().await;
        sent += 1;
        match request().await {
            Ok(response) => return Ok(response.into_inner()),
            Err(status) if sent <= RETRIES && retry_on(&status) => {
                let wait = pause + jitter(pause / 4);
                if status.code() == Code::ResourceExhausted {
                    pause_all_until(tokio::time::Instant::now() + wait);
                }
                tokio::time::sleep(wait).await;
                pause *= 2;
            }
            Err(status) => return Err(NodeError { status, sent }),
        }
    }
}

/// What `gettx` says when the node did not give the transaction: "Transaction not found" only when
/// the node answered that it does not have it (`NotFound`, as every node of the node list does).
/// The registrar reads those words as "in no block" (`Rpc::notFound()` there), so a node that
/// limited the request, or a connection that went away, said so before, and counted as a node
/// that has the transaction in no block.
fn gettx_error(tx_hash: &str, e: &NodeError) -> String {
    if e.status.code() == Code::NotFound {
        format!("Transaction not found: {e}")
    } else {
        format!("Failed to download transaction {tx_hash}: {e}")
    }
}

/// Whether a block no newer than the newest the node said it gives, which the node then did not give,
/// is worth asking for again: as `is_transient()`, or the server the request landed on does not have
/// it yet (`TIP_SLACK_BLOCKS`). It says so as `OutOfRange` ("block N is newer than the latest block",
/// zec.rocks and eu.zec.stardust.rest) or `NotFound` ("block N is not in the index", zec.global).
/// The same goes for a transaction that such a block lists: a server without the block answers
/// `NotFound` for it, always for the coinbase transaction, which is in no mempool.
fn is_transient_for_served_block(status: &Status) -> bool {
    is_transient(status) || matches!(status.code(), Code::OutOfRange | Code::NotFound)
}

/// The newest block the node gives (`GetLatestBlock`).
async fn get_latest_height(client: &CompactTxStreamerClient<Channel>) -> Result<u64, NodeError> {
    let block = send(is_transient, || {
        let mut client = client.clone();
        async move { client.get_latest_block(ChainSpec::default()).await }
    })
    .await?;
    Ok(block.height)
}

/// The newest block the node gives, waited for until it reaches `wanted`: when `latest`, the node's
/// answer a moment ago, is below `wanted` by at most `TIP_SLACK_BLOCKS`, the node is asked again
/// (`ask`) up to `TIP_POLLS` times, `TIP_POLL` apart; otherwise `latest` is taken as it is. The
/// highest answer counts: a server of the node that has a block shows that the node has it.
async fn wait_for_tip<F, Fut>(wanted: u64, mut latest: u64, mut ask: F) -> Result<u64, NodeError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<u64, NodeError>>,
{
    if latest >= wanted || wanted - latest > TIP_SLACK_BLOCKS {
        return Ok(latest);
    }
    for _ in 0..TIP_POLLS {
        tokio::time::sleep(TIP_POLL).await;
        latest = latest.max(ask().await?);
        if latest >= wanted {
            break;
        }
    }
    Ok(latest)
}

/// The block `gettx` names a transaction of `tx_height` in, the newest block the node gives being
/// `latest_height`: none for one in no block (0, in the mempool; `u64::MAX`, orphaned), nor for one
/// in a block newer than that. Such a block has just come, and the server asked for it may not have
/// it yet (`TIP_SLACK_BLOCKS`): the transaction is given with no block and no confirmations, as it
/// was a moment before, and the next call finds it in its block.
fn served_block(tx_height: u64, latest_height: u64) -> Option<u64> {
    (tx_height > 0 && tx_height < u64::MAX && tx_height <= latest_height).then_some(tx_height)
}

/// Result entry for matched notes during scanning.
#[derive(Clone)]
struct ScanNote {
    amount: u64,
    memo: String,
}

/// Result entry for matched transactions during scanning.
#[derive(Clone)]
struct ScanTx {
    tx_id: String,
    tx_block_index: u64,
    notes: std::collections::BTreeMap<u64, ScanNote>, // input_index -> ScanNote
}

/// Result entry for matched blocks during scanning.
struct ScanBlock {
    block_id: u64,
    block_hash: Vec<u8>,
    /// Header timestamp (unix seconds). Emitted so consumers can bound a command's
    /// nonce against consensus data rather than their own wall clock — every indexer
    /// replaying this block sees the identical value, whenever it replays.
    block_time: u32,
    confirmations: u64,
    txs: Vec<ScanTx>,
}

/// Maps the `--network` argument onto a consensus network.
///
/// Deliberately strict: an unrecognised value is an error rather than a silent fall back
/// to mainnet, because the network selects the consensus branch id used to parse
/// transactions. Guessing wrong does not fail loudly — it makes every scan return
/// nothing, which looks identical to "no payments arrived".
fn parse_network(name: &str) -> Result<Network, Box<dyn std::error::Error>> {
    match name.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok(Network::MainNetwork),
        "testnet" | "test" => Ok(Network::TestNetwork),
        other => Err(format!(
            "Unknown network '{other}'. Expected 'mainnet' or 'testnet'."
        )
        .into()),
    }
}

/// How long a node may go without a new block and still count as synced (`syncstatus`): the 5
/// blocks of 75 s it was given until NU7.
const SYNC_TOLERANCE: Duration = Duration::from_secs(5 * 75);

/// How many blocks a node at `height` may be below its estimate of the chain's height and still
/// count as synced: `SYNC_TOLERANCE` in blocks of that height's target spacing, 5 before NU7 and 15
/// since (25 s blocks). The estimate lightwalletd gives grows by about one block for each 25 s since
/// the newest block, alike on every node (measured on five public nodes, 2026-12-18). A fixed 5
/// blocks, about two minutes since NU7, made every node "not synced" at once whenever a block took a
/// little longer than that, a few times a day.
fn sync_tolerance_blocks(network: &Network, height: BlockHeight) -> u64 {
    let spacing = pow_target_spacing(network, height).as_secs().max(1);
    SYNC_TOLERANCE.as_secs().div_ceil(spacing)
}

/// What `syncstatus` says: the newest block the node serves, and whether it is synced.
///
/// The newest block is the lower of the full node's height (`GetLightdInfo`) and the newest block
/// lightwalletd gives (`GetLatestBlock`): one the node gives, whatever height the full node has
/// reached. The indexer and the registrar then scan that block to see how old it is, in a call of
/// the scanner of its own, which may land on another server of the node, one that does not have the
/// block yet: that `scan` waits for it (`TIP_SLACK_BLOCKS`).
fn sync_status(
    network: &Network,
    node_height: u64,
    served_height: u64,
    estimated_height: u64,
) -> Result<(u64, bool), Box<dyn std::error::Error>> {
    let block_height = node_height.min(served_height);
    let tolerance = sync_tolerance_blocks(network, to_block_height(block_height)?);
    let is_synced = block_height > 0 && block_height.saturating_add(tolerance) >= estimated_height;
    Ok((block_height, is_synced))
}

/// Narrows a block height to the `u32` a `BlockHeight` holds, erroring rather than
/// truncating. Also catches the `u64::MAX` sentinel lightwalletd uses for a transaction
/// that is not in a block.
fn to_block_height(height: u64) -> Result<BlockHeight, Box<dyn std::error::Error>> {
    u32::try_from(height)
        .map(BlockHeight::from_u32)
        .map_err(|_| format!("Block height {height} does not fit in u32").into())
}

/// Returns the raw 43-byte Orchard (0x03) receiver payload from a unified-address item, if present.
fn orchard_receiver_bytes(item: &Receiver) -> Option<[u8; 43]> {
    if let Receiver::Orchard(data) = item {
        Some(*data)
    } else {
        None
    }
}

/// Parses the Orchard (0x03) receiver of a unified address into an `orchard::Address`.
///
/// Ironwood defines no receiver of its own: ZIP 229 states that adding the Ironwood pool
/// "does not change address structures or encodings", and that Orchard key material grants
/// authority over notes in both pools. ZIP 316 leaves 0x04 unassigned, so gating on it
/// would reject every address a real wallet produces. (Since NU8, ZIP 273 gives 0x04 to a
/// post-quantum P2SH receiver, which is transparent: still no Ironwood receiver.)
fn orchard_address_from_ua(ua: &Address) -> Option<orchard::Address> {
    let raw = ua.items().iter().find_map(orchard_receiver_bytes)?;
    Option::from(orchard::Address::from_raw_address_bytes(&raw))
}

/// The ingest gate: whether `address` is a target address this deployment will accept.
///
/// This is the whole of the `validateaddress` subcommand, extracted so it can be tested.
/// `Rpc::validateAddress` in the PHP registrar shells out to exactly this, so every
/// target address in every command passes through here before it can reach a batch.
///
/// It must never accept an address the circuit would reject. `zns-core`'s
/// `is_address_valid` requires a Unified Address, on the matching network, carrying an
/// Orchard receiver; this additionally decodes that receiver as a curve point, because
/// `orchard::Address::from_raw_address_bytes` is available here and is not affordable
/// inside the zkVM (SP1 has no Pallas precompile). Being *stricter* is the safe
/// direction: it can only reject a command early, never admit one that turns out to be
/// unprovable and wedges the batch that carries it.
///
/// For the same reason only ZIP 316 Revision 0 (`u1…`) is accepted. The circuit is built
/// on zcash_address 0.13, which knows no other: it cannot decode the Revision 2 addresses
/// (`zu1…`, `tu1…`) this crate version can.
///
/// Likewise only the lowercase form is accepted. zcash_address 0.15 decodes an
/// all-uppercase encoding as its lowercase form; 0.13 reads its HRP as `U` and rejects it
/// as an unknown prefix. Every other change since 0.13 that touches a Revision 0 address
/// only rejects more (post-quantum P2SH item checks, nonzero Bech32m padding bits, an
/// unknown item no longer counting as shielded), which is the safe direction.
fn address_is_valid(address: &str, network: Network) -> bool {
    if address.bytes().any(|b| b.is_ascii_uppercase()) {
        return false;
    }
    match Address::decode(address) {
        Ok((net, revision, ua)) => {
            revision == Revision::R0
                && net == network.network_type()
                && orchard_address_from_ua(&ua).is_some()
        }
        Err(_) => false,
    }
}

/// Validate the viewing key contains an Orchard (0x03) component for the configured network and
/// prepare the incoming IVK (Scope::External — incoming notes only, never change/internal spends).
fn prepare_orchard_ivk(
    ivk_str: &str,
    network: Network,
) -> Result<PreparedIncomingViewingKey, Box<dyn std::error::Error>> {
    let mut key_payload: Option<Vec<u8>> = None;

    let key_net = if ivk_str.starts_with("uview") {
        let (net, _, ufvk) = Ufvk::decode(ivk_str)
            .map_err(|e| format!("Failed to decode UFVK: {e:?}"))?;
        for fvk in ufvk.items() {
            if let Fvk::Orchard(data) = fvk {
                key_payload = Some(data.to_vec());
                break;
            }
        }
        net
    } else if ivk_str.starts_with("uivk") {
        let (net, _, uivk) = Uivk::decode(ivk_str)
            .map_err(|e| format!("Failed to decode UIVK: {e:?}"))?;
        for ivk in uivk.items() {
            if let Ivk::Orchard(data) = ivk {
                key_payload = Some(data.to_vec());
                break;
            }
        }
        net
    } else {
        return Err("Invalid viewing key format. Must start with uview1... or uivk1...".into());
    };

    if key_net != network.network_type() {
        return Err(format!(
            "Viewing key is for network {key_net:?} but scanner is running with --network {:?}",
            network.network_type()
        )
        .into());
    }

    let payload = key_payload.ok_or("Viewing key must contain an Orchard (0x03) key component")?;

    if payload.len() == 96 {
        let fvk_bytes: [u8; 96] = payload.as_slice().try_into()
            .map_err(|_| "Invalid FVK payload size")?;
        let fvk = FullViewingKey::from_bytes(&fvk_bytes)
            .ok_or("Failed to parse FullViewingKey from bytes")?;
        let external_ivk = fvk.to_ivk(Scope::External);
        Ok(PreparedIncomingViewingKey::new(&external_ivk))
    } else if payload.len() == 64 {
        let ivk_bytes: [u8; 64] = payload.as_slice().try_into()
            .map_err(|_| "Invalid IVK payload size")?;
        let ivk: Option<IncomingViewingKey> = IncomingViewingKey::from_bytes(&ivk_bytes).into();
        let ivk = ivk.ok_or("Failed to parse IncomingViewingKey from bytes")?;
        Ok(PreparedIncomingViewingKey::new(&ivk))
    } else {
        Err(format!("Unexpected viewing key payload length: {}", payload.len()).into())
    }
}

#[derive(Parser)]
#[command(name = "rust_tx_scanner", version, about = "ZCash Ironwood Transactions Scanner")]
struct Cli {
    #[arg(short, long, global = true, default_value = "127.0.0.1:9067")]
    grpc: String,

    #[arg(short, long, global = true, default_value = "mainnet")]
    network: String,

    /// Ironwood viewing key ("uview1…" UFVK or "uivk1…" UIVK). Required by `scan`;
    /// optional for `gettx`, where it enables note decryption.
    ///
    /// Passed on the command line rather than read from a file because an *incoming*
    /// viewing key is published as part of the protocol — it is what lets anyone run an
    /// independent indexer — so it is not a secret and its appearance in the process list
    /// discloses nothing.
    #[arg(short = 'k', long = "ivk", global = true)]
    ivk: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Checks whether an address is a valid Orchard (0x03) Unified Address for the configured network.
    Validateaddress {
        address: String,
    },
    /// Scans a block range for Ironwood notes decryptable by `--ivk`.
    ///
    /// Emits one JSON object per matching block: height, hash, header timestamp,
    /// confirmations, and every matching note with its value and decoded memo.
    Scan {
        start_block: u64,
        block_count: u64,
        /// Set to 1 to include blocks with no matching transactions in the output.
        all: Option<u8>,
    },
    Blockhash {
        block_id: u64,
    },
    Gettx {
        tx_hash: String,
    },
    Blockcount,
    Syncstatus,
}

/// Helper: reverse bytes and hex-encode (ZCash display convention for hashes).
#[inline]
fn reverse_hex(bytes: &[u8]) -> String {
    let mut reversed = bytes.to_vec();
    reversed.reverse();
    const_hex::encode(reversed)
}

/// Decodes a ZIP-302 memo field into its text representation.
///
/// Per ZIP-302 the 512-byte memo is interpreted by its first byte:
/// * `0x00..=0xF4` — a UTF-8 text memo, zero-padded on the right.
/// * `0xF5` — reserved; treated as "not text" here.
/// * `0xF6` followed by all zero bytes — explicitly "no memo".
/// * `0xF7..=0xFF` — reserved for future non-text formats.
///
/// Only trailing padding is stripped (rather than truncating at the first zero byte), so a text
/// memo carrying an embedded NUL keeps everything after it instead of being silently cut short.
///
/// Non-text memos yield an empty string; see `memo_is_text` for distinguishing "no memo" from a
/// reserved/binary payload that this function cannot represent.
fn decode_memo(memo: &[u8; 512]) -> String {
    if !memo_is_text(memo) {
        return String::new();
    }
    let end = memo.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    String::from_utf8_lossy(&memo[..end]).into_owned()
}

/// Returns true when a ZIP-302 memo holds a UTF-8 text payload (first byte `0x00..=0xF4`).
#[inline]
fn memo_is_text(memo: &[u8; 512]) -> bool {
    memo[0] <= 0xF4
}

/// Build candidate URLs from the user-provided gRPC address.
fn build_urls(grpc: &str) -> Vec<String> {
    if grpc.starts_with("http://") || grpc.starts_with("https://") {
        // An explicit scheme is honoured as given. This is the escape hatch for anyone
        // who genuinely needs plaintext to a remote node: they have to ask for it.
        return vec![grpc.to_string()];
    }

    if is_loopback_host(grpc) {
        // Loopback needs no transport security, and a local lightwalletd usually has no
        // certificate, so plaintext is tried first.
        vec![format!("http://{grpc}"), format!("https://{grpc}")]
    } else {
        // HTTPS ONLY for remote hosts — deliberately no plaintext fallback.
        //
        // Falling back would mean that anyone able to disturb the TLS handshake (an
        // expired certificate, a captive portal, or simply dropping port-443 packets)
        // silently downgrades the connection and then controls every block, transaction
        // and memo this scanner reports. Commands are signed, so an attacker could not
        // forge one — but they could omit them, reorder them, or present a fabricated
        // chain, and the reorg check would confirm it against the same compromised node.
        //
        // The registrar batches from this data and independent indexers audit with it,
        // so a silent downgrade undermines both roles at once.
        vec![format!("https://{grpc}")]
    }
}

/// Whether `grpc` refers to the local machine, where plaintext gRPC is acceptable.
fn is_loopback_host(grpc: &str) -> bool {
    let host = grpc.rsplit_once(':').map_or(grpc, |(h, _)| h);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost" || host == "127.0.0.1" || host == "0.0.0.0" || host == "::1"
}

/// Attempt to connect and probe each candidate URL, returning the first working client.
async fn connect_client(urls: Vec<String>) -> Result<CompactTxStreamerClient<Channel>, String> {
    let mut errors = Vec::new();
    for url in urls {
        let endpoint_result = if url.starts_with("https://") {
            let tls = ClientTlsConfig::new().with_native_roots();
            Endpoint::from_shared(url.clone()).and_then(|ep| ep.tls_config(tls))
        } else {
            Endpoint::from_shared(url.clone())
        };

        let endpoint = match endpoint_result {
            // Bound the connection attempt so a firewalled/hung endpoint fails fast instead of
            // hanging the CLI forever with no exit code for the caller to react to.
            Ok(ep) => ep.connect_timeout(Duration::from_secs(10)),
            Err(e) => {
                errors.push(format!("{url}: endpoint error: {e}"));
                continue;
            }
        };

        match endpoint.connect().await {
            Ok(channel) => {
                // Ask the server to gzip responses — worthwhile now that `scan` fetches every
                // full transaction in a block range rather than a compact summary.
                let client = CompactTxStreamerClient::new(channel)
                    .accept_compressed(CompressionEncoding::Gzip);
                // A node that answers it gets too many requests from this address is connected
                // to: asked again after a pause, rather than taken for one that cannot be reached.
                let probe = send(is_rate_limited, || {
                    let mut client = client.clone();
                    async move { client.get_latest_block(ChainSpec::default()).await }
                })
                .await;
                match probe {
                    Ok(_) => return Ok(client),
                    Err(e) => errors.push(format!("{url}: probe error: {e}")),
                }
            }
            Err(e) => errors.push(format!("{url}: connect error: {e}")),
        }
    }
    Err(format!("Failed to connect to gRPC server.\nDetails:\n{}", errors.join("\n")))
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = Cli::parse();
    let network = parse_network(&args.network)?;

    if let Commands::Validateaddress { ref address } = args.command {
        println!("{}", address_is_valid(address, network));
        return Ok(());
    }

    let urls = build_urls(&args.grpc);
    let client = connect_client(urls).await?;

    match args.command {
        Commands::Validateaddress { .. } => unreachable!(),
        Commands::Blockcount => {
            println!("{}", get_latest_height(&client).await?);
        }

        Commands::Syncstatus => {
            let info = send(is_transient, || {
                let mut client = client.clone();
                async move { client.get_lightd_info(Empty {}).await }
            })
            .await?;
            let served_height = get_latest_height(&client).await?;
            let (block_height, is_synced) =
                sync_status(&network, info.block_height, served_height, info.estimated_height)?;
            let result = serde_json::json!({
                "block_height": block_height,
                "estimated_height": info.estimated_height,
                "is_synced": is_synced,
            });
            println!("{}", serde_json::to_string(&result)?);
        }

        Commands::Blockhash { block_id } => {
            let block = send(is_transient, || {
                let mut client = client.clone();
                async move { client.get_block(BlockId { height: block_id, hash: vec![] }).await }
            })
            .await?;
            println!("{}", reverse_hex(&block.hash));
        }

        Commands::Gettx { tx_hash } => {
            let latest_height = get_latest_height(&client).await?;

            let mut txid_bytes = const_hex::decode(&tx_hash)
                .map_err(|e| format!("Invalid hex transaction hash: {e}"))?;
            txid_bytes.reverse();

            let raw_tx = send(is_transient, || {
                let mut client = client.clone();
                let filter = TxFilter { hash: txid_bytes.clone(), ..Default::default() };
                async move { client.get_transaction(filter).await }
            })
            .await
            .map_err(|e| gettx_error(&tx_hash, &e))?;

            let is_orphaned = raw_tx.height == u64::MAX;
            let served = served_block(raw_tx.height, latest_height);
            let confirmations = served.map_or(0, |height| latest_height - height + 1);

            // A block the node will not give is an error, not an empty hash: the registrar counts a
            // transaction with confirmations but no block hash as one in no block.
            let block_hash = if let Some(height) = served {
                let block = send(is_transient_for_served_block, || {
                    let mut client = client.clone();
                    async move { client.get_block(BlockId { height, hash: vec![] }).await }
                })
                .await
                .map_err(|e| format!("Failed to fetch block {height} of transaction {tx_hash}: {e}"))?;
                reverse_hex(&block.hash)
            } else {
                String::new()
            };

            let mut amount = 0u64;

            if !is_orphaned {
                if let Some(ivk) = &args.ivk {
                    if !raw_tx.data.is_empty() {
                        let prepared_ivk = prepare_orchard_ivk(ivk, network)?;

                        let tx_height = if raw_tx.height > 0 && raw_tx.height < u64::MAX {
                            to_block_height(raw_tx.height)?
                        } else {
                            to_block_height(latest_height)?
                        };
                        let branch_id = BranchId::for_height(&network, tx_height);

                        let tx = Transaction::read(&mut &raw_tx.data[..], branch_id)
                            .map_err(|e| format!("Failed to parse raw transaction: {e}"))?;

                        if let Some(bundle) = tx.ironwood_bundle() {
                            for action in bundle.actions() {
                                let domain = IronwoodDomain::for_action(action);
                                // Every note this viewing key can decrypt counts, whichever
                                // diversified address it was sent to. See the note on the
                                // scan loop for why this is not filtered by address.
                                if let Some((note, _recipient, _memo)) = try_note_decryption(&domain, &prepared_ivk, action) {
                                    amount += note.value().inner();
                                }
                            }
                        }
                    }
                }
            }

            let result = serde_json::json!({
                "block_hash": block_hash,
                "confirmations": confirmations,
                "amount": amount,
                "is_orphaned": is_orphaned
            });
            println!("{}", serde_json::to_string(&result)?);
        }

        Commands::Scan { start_block, block_count, all } => {
            let ivk = args.ivk.as_ref().ok_or(
                "scan requires --ivk with an Ironwood viewing key (uview1… or uivk1…)",
            )?;
            let prepared_ivk = prepare_orchard_ivk(ivk, network)?;

            let include_all = all.unwrap_or(0) == 1;
            let latest_height = get_latest_height(&client).await?;

            if block_count == 0 {
                return Err("block_count must be greater than 0".into());
            }

            let requested_end = start_block.saturating_add(block_count - 1);
            let latest_height =
                wait_for_tip(requested_end, latest_height, || get_latest_height(&client)).await?;
            if requested_end > latest_height {
                return Err(format!(
                    "Requested end block {requested_end} exceeds latest blockchain height {latest_height}"
                ).into());
            }

            let end_block = requested_end;

            // `GetBlockRange` defaults to pruning `CompactBlock.vtx` down to transactions that
            // touch the Sapling/Orchard pools only (service.proto: "If no pool types are
            // specified, the server should default to ... returning only data relevant to the
            // shielded (Sapling and Orchard) pools") — and this protocol version has no Ironwood
            // pool type to opt into at all. Confirmed live against testnet.zec.rocks: for a block
            // whose only shielded content was a coinbase transparent output, `GetBlockRange`
            // returned 1 vtx entry while `GetBlock` returned 2 (the pruned one included). A
            // transaction whose *only* shielded content is an Ironwood bundle — no Sapling,
            // Orchard, or otherwise-qualifying data — would be silently dropped from `vtx` the
            // same way under `GetBlockRange`. `GetBlock` is documented to return "transaction data
            // for all value pools" unconditionally, so blocks are fetched individually here
            // (concurrently, bounded) instead of via the pruned range stream.
            let heights: Vec<u64> = (start_block..=end_block).collect();
            let mut block_fetches = futures::stream::iter(heights.iter().map(|&height| {
                let client = client.clone();
                async move {
                    send(is_transient_for_served_block, || {
                        let mut client = client.clone();
                        async move { client.get_block(BlockId { height, hash: vec![] }).await }
                    })
                    .await
                    .map_err(|e| format!("Failed to fetch block {height}: {e}"))
                }
            }))
            .buffer_unordered(BLOCK_FETCH_CONCURRENCY);

            let mut compact_blocks: std::collections::BTreeMap<u64, lightwallet_protocol::CompactBlock> =
                std::collections::BTreeMap::new();
            while let Some(compact_block) = block_fetches.next().await {
                let compact_block = compact_block?;
                if compact_block.height < start_block || compact_block.height > end_block {
                    return Err(format!(
                        "Server returned block at unexpected height {} (requested range {start_block}..={end_block})",
                        compact_block.height
                    ).into());
                }
                compact_blocks.insert(compact_block.height, compact_block);
            }

            // Every height in the requested range must have been returned exactly once — a gap
            // here would mean the scan result silently omits transactions and must not be
            // treated as complete.
            if compact_blocks.len() != heights.len() {
                return Err(format!(
                    "Expected {} blocks in range {start_block}..={end_block} but only received {}",
                    heights.len(),
                    compact_blocks.len()
                ).into());
            }

            // Verify the fetched blocks form one unbroken chain, guarding against a reorg
            // happening mid-scan producing an inconsistent mix of blocks from different tips.
            // Skipped where either hash is empty, since `hash`/`prevHash` are documented as
            // "if present" (may legitimately be unset by some server implementations).
            let mut prev_hash: Option<&Vec<u8>> = None;
            for compact_block in compact_blocks.values() {
                if let Some(expected_prev) = prev_hash {
                    if !expected_prev.is_empty() && !compact_block.prev_hash.is_empty()
                        && compact_block.prev_hash != *expected_prev
                    {
                        return Err(format!(
                            "Chain discontinuity at block {}: prevHash does not match the previous \
                             block's hash — a reorg likely happened mid-scan, retry the scan",
                            compact_block.height
                        ).into());
                    }
                }
                prev_hash = Some(&compact_block.hash);
            }

            // Fetch every transaction across the whole range with one bounded-concurrency
            // pipeline. Fetching per-block instead (a `try_join_all` inside a sequential loop
            // over blocks) serializes on the slowest transaction of each block and yields almost
            // no parallelism for the common case of 1-2 transactions per block.
            //
            // Each response is parsed and trial-decrypted as soon as it arrives and only the
            // (small) extracted notes are retained, so the raw transaction bytes are dropped
            // immediately and peak memory stays bounded by the concurrency level rather than by
            // the size of the scanned range.
            let tx_requests: Vec<(u64, u64, Vec<u8>)> = compact_blocks
                .values()
                .flat_map(|compact_block| {
                    compact_block.vtx.iter().map(move |compact_tx| {
                        (compact_block.height, compact_tx.index, compact_tx.txid.clone())
                    })
                })
                .collect();

            let mut tx_fetches = futures::stream::iter(tx_requests.into_iter().map(
                |(height, index, txid)| {
                    let client = client.clone();
                    async move {
                        // A transaction of a block the node gave: one it does not give is on a
                        // server that lacks the block yet, as a block can be (see
                        // `is_transient_for_served_block()`).
                        let raw_tx = send(is_transient_for_served_block, || {
                            let mut client = client.clone();
                            let filter = TxFilter { hash: txid.clone(), ..Default::default() };
                            async move { client.get_transaction(filter).await }
                        })
                        .await
                        .map_err(|e| format!(
                            "Failed to download transaction {}: {e}",
                            const_hex::encode(&txid)
                        ))?;
                        Ok::<_, String>((height, index, txid, raw_tx))
                    }
                },
            ))
            .buffer_unordered(TX_FETCH_CONCURRENCY);

            // Keyed by (block height, index within block) so output ordering is the canonical
            // chain order regardless of which fetches completed first.
            let mut scanned_txs: std::collections::BTreeMap<(u64, u64), ScanTx> =
                std::collections::BTreeMap::new();

            while let Some(fetched) = tx_fetches.next().await {
                let (height, index, txid, raw_tx_resp) = fetched?;
                let branch_id = BranchId::for_height(&network, to_block_height(height)?);

                let tx = Transaction::read(&mut &raw_tx_resp.data[..], branch_id)
                    .map_err(|e| format!("Failed to parse transaction {}: {}", const_hex::encode(&txid), e))?;

                // Defend against a server bug/inconsistency silently substituting a different
                // transaction's bytes for the one requested — undetected, this would make the
                // real transaction vanish from the scan output instead of raising an error.
                let returned_txid: [u8; 32] = tx.txid().into();
                if returned_txid.as_slice() != txid.as_slice() {
                    return Err(format!(
                        "Server returned transaction {} for requested txid {}",
                        tx.txid(),
                        const_hex::encode(&txid)
                    ).into());
                }

                let mut tx_notes = std::collections::BTreeMap::new();

                if let Some(bundle) = tx.ironwood_bundle() {
                    for (action_idx, action) in bundle.actions().iter().enumerate() {
                        let domain = IronwoodDomain::for_action(action);
                        // Every note this viewing key decrypts is reported, whichever
                        // diversified address it was sent to.
                        //
                        // Filtering on one configured address instead used to drop payments
                        // silently: an incoming viewing key decrypts notes for the whole
                        // account, so a payment to any other diversified address of the same
                        // account was received but never seen — no command, no refund, no
                        // record. Keying on the viewing key alone also means rotating the
                        // published address needs no scanner reconfiguration, and every
                        // independent indexer derives the same set from the published key
                        // rather than from a string each operator has to get right.
                        if let Some((note, _recipient, memo)) = try_note_decryption(&domain, &prepared_ivk, action) {
                            tx_notes.insert(action_idx as u64, ScanNote {
                                amount: note.value().inner(),
                                memo: decode_memo(&memo),
                            });
                        }
                    }
                }

                if !tx_notes.is_empty() {
                    scanned_txs.insert((height, index), ScanTx {
                        tx_id: format!("{}", tx.txid()),
                        tx_block_index: index,
                        notes: tx_notes,
                    });
                }
            }

            let mut results: Vec<ScanBlock> = Vec::new();

            for (block_height, compact_block) in &compact_blocks {
                let block_height = *block_height;
                let block_txs: Vec<ScanTx> = scanned_txs
                    .range((block_height, u64::MIN)..=(block_height, u64::MAX))
                    .map(|(_, tx)| tx.clone())
                    .collect();

                if !block_txs.is_empty() || include_all {
                    let block_confirmations = latest_height.saturating_sub(block_height) + 1;
                    results.push(ScanBlock {
                        block_id: block_height,
                        block_hash: compact_block.hash.clone(),
                        block_time: compact_block.time,
                        confirmations: block_confirmations,
                        txs: block_txs,
                    });
                }
            }

            // Blocks are keyed by height in a BTreeMap and transactions are pushed in `vtx`
            // order, so results are in ascending (block height, tx index) order regardless of
            // the order the concurrent fetches completed in.
            // Serialize directly to stdout to preserve exact order and structure.
            print!("{{");
            for (i, block) in results.iter().enumerate() {
                if i > 0 { print!(","); }
                let block_hash_hex = reverse_hex(&block.block_hash);
                if block.txs.is_empty() {
                    print!(
                        "\"{}\":{{\"hash\":\"{}\",\"time\":{}}}",
                        block.block_id, block_hash_hex, block.block_time
                    );
                } else {
                    print!(
                        "\"{}\":{{\"hash\":\"{}\",\"time\":{},\"confirmations\":{},\"tx\":{{",
                        block.block_id, block_hash_hex, block.block_time, block.confirmations
                    );
                    for (j, tx) in block.txs.iter().enumerate() {
                        if j > 0 { print!(","); }
                        print!("\"{}\":{{\"tx_hash\":\"{}\",\"inputs\":{{", tx.tx_block_index, tx.tx_id);
                        for (k, (&input_idx, note)) in tx.notes.iter().enumerate() {
                            if k > 0 { print!(","); }
                            let memo_escaped = serde_json::to_string(&note.memo)?;
                            print!(
                                "\"{}\":{{\"amount\":{},\"memo\":{}}}",
                                input_idx, note.amount, memo_escaped
                            );
                        }
                        print!("}}}}");
                    }
                    print!("}}}}");
                }
            }
            println!("}}");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use orchard::keys::SpendingKey;
    use zcash_address::unified::{Address as UnifiedAddress, Uitem};
    use zcash_protocol::consensus::NetworkType;

    /// A real Orchard receiver, derived from a fixed spending key.
    ///
    /// Filler bytes will not do: `address_is_valid` decodes this payload as a curve
    /// point, so a test built from arbitrary bytes would assert the opposite of what
    /// the real pipeline does. Same derivation as the prover's gen_ua_corpus.
    fn orchard_receiver(seed: u8) -> Receiver {
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes([seed; 32]))
            .expect("seed is a valid Orchard spending key");
        let raw: [u8; 43] = FullViewingKey::from(&sk)
            .address_at(0u32, Scope::External)
            .to_raw_address_bytes();
        Receiver::Orchard(raw)
    }

    fn ua(receivers: Vec<Receiver>, net: NetworkType) -> String {
        ua_of_revision(Revision::R0, receivers, net)
    }

    fn ua_of_revision(revision: Revision, receivers: Vec<Receiver>, net: NetworkType) -> String {
        let items = receivers.into_iter().map(Uitem::Data).collect();
        let addr =
            UnifiedAddress::try_from_items(revision, items).expect("builds a unified address");
        // The same Encoding trait the gate decodes with, so the test exercises the real
        // bech32m + F4Jumble round trip rather than a hand-built string.
        addr.encode(&net)
    }

    // -- the ingest gate ---------------------------------------------------
    //
    // This gate is what stops a command the circuit cannot prove from entering a batch:
    // the registrar shells out to `validateaddress` for every target address, and a batch
    // containing one the guest rejects can never be proved, halting the checkpoint chain
    // until someone edits the database by hand. The properties below are the ones that
    // keep the gate no looser than `zns-core::is_address_valid`.

    #[test]
    fn accepts_an_orchard_ua_on_the_matching_network() {
        assert!(address_is_valid(
            &ua(vec![orchard_receiver(0x11)], NetworkType::Main),
            Network::MainNetwork
        ));
        assert!(address_is_valid(
            &ua(vec![orchard_receiver(0x11)], NetworkType::Test),
            Network::TestNetwork
        ));
    }

    #[test]
    fn accepts_orchard_alongside_other_receivers() {
        // Only Orchard's presence is required; extra receivers are legitimate and common.
        assert!(address_is_valid(
            &ua(
                vec![orchard_receiver(0x12), Receiver::Sapling([3u8; 43]), Receiver::P2pkh([5u8; 20])],
                NetworkType::Main
            ),
            Network::MainNetwork
        ));
    }

    #[test]
    fn rejects_a_ua_without_an_orchard_receiver() {
        // The registrar pays owners in the Orchard pool, so a Sapling-only address is
        // unpayable. The circuit rejects it too - if this gate ever accepted one, the
        // resulting batch would be unprovable.
        assert!(!address_is_valid(
            &ua(vec![Receiver::Sapling([7u8; 43])], NetworkType::Main),
            Network::MainNetwork
        ));
        assert!(!address_is_valid(
            &ua(vec![Receiver::Sapling([8u8; 43]), Receiver::P2pkh([9u8; 20])], NetworkType::Main),
            Network::MainNetwork
        ));
    }

    #[test]
    fn rejects_a_ua_from_the_wrong_network() {
        let mainnet = ua(vec![orchard_receiver(0x13)], NetworkType::Main);
        let testnet = ua(vec![orchard_receiver(0x13)], NetworkType::Test);
        assert!(!address_is_valid(&mainnet, Network::TestNetwork));
        assert!(!address_is_valid(&testnet, Network::MainNetwork));
    }

    #[test]
    fn rejects_a_revision_2_address() {
        // Well-formed, on the right network and with an Orchard receiver, but with a prefix the
        // circuit does not know, so a batch that carried one could not be proved.
        for (receivers, net, network, hrp) in [
            (vec![orchard_receiver(0x15)], NetworkType::Main, Network::MainNetwork, "zu1"),
            (
                vec![orchard_receiver(0x15), Receiver::P2pkh([5u8; 20])],
                NetworkType::Main,
                Network::MainNetwork,
                "tu1",
            ),
            (vec![orchard_receiver(0x15)], NetworkType::Test, Network::TestNetwork, "zutest1"),
        ] {
            let address = ua_of_revision(Revision::R2, receivers, net);
            assert!(address.starts_with(hrp), "{address}");
            assert!(UnifiedAddress::decode(&address).is_ok(), "{address} does not decode");
            assert!(!address_is_valid(&address, network), "accepted {address}");
        }
    }

    #[test]
    fn rejects_an_address_that_is_not_lowercase() {
        // zcash_address 0.15 decodes the all-uppercase form; the circuit's 0.13 does not, so a
        // batch that carried one could not be proved. Mixed case is invalid Bech32m anyway.
        let address = ua(vec![orchard_receiver(0x16)], NetworkType::Main);
        assert!(address_is_valid(&address, Network::MainNetwork), "{address}");

        let upper = address.to_ascii_uppercase();
        assert!(UnifiedAddress::decode(&upper).is_ok(), "{upper} does not decode");
        assert!(!address_is_valid(&upper, Network::MainNetwork), "accepted {upper}");

        let mixed = format!("U{}", &address[1..]);
        assert!(!address_is_valid(&mixed, Network::MainNetwork), "accepted {mixed}");
    }

    #[test]
    fn rejects_an_orchard_receiver_that_is_not_a_curve_point() {
        // Stricter than the circuit, which only checks the receiver is present. Pinned so
        // the extra strictness is a decision rather than an accident: it may only ever be
        // relaxed toward the circuit, never past it.
        assert!(!address_is_valid(
            &ua(vec![Receiver::Orchard([0xABu8; 43])], NetworkType::Main),
            Network::MainNetwork
        ));
    }

    #[test]
    fn rejects_malformed_and_non_unified_addresses() {
        for bad in [
            "",
            "not-an-address",
            "u1notvalidbech32m",
            // A transparent address is not a Unified Address, whatever else it is.
            "t1KfSLZmQrKJ3ymDgvCF6qHYFbtvpEwPYYP",
            // Uppercase: bech32m forbids mixed case, and the registrar requires
            // lowercase canonical form before it ever gets here.
            &ua(vec![orchard_receiver(0x14)], NetworkType::Main).to_uppercase(),
        ] {
            assert!(!address_is_valid(bad, Network::MainNetwork), "accepted {bad:?}");
        }
    }

    /// Cross-checks this gate against the same corpus the circuit is checked against.
    ///
    /// `zns-core`'s `address_corpus` test reads this file too, so a disagreement between
    /// the ingest gate and the guest's rule shows up here rather than as a batch that
    /// cannot be proved. Skipped when the prover checkout is not beside this one; set
    /// UA_CORPUS to point at it explicitly.
    #[test]
    fn agrees_with_the_reference_corpus() {
        let path = std::env::var("UA_CORPUS").unwrap_or_else(|_| {
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../zcash-name-prover/docs/reference/fixtures/ua_corpus.json"
            )
            .to_string()
        });
        let Ok(raw) = std::fs::read_to_string(&path) else {
            eprintln!("  skipped: no corpus at {path} (set UA_CORPUS to run)");
            return;
        };

        let mut checked = 0usize;
        let mut failures = Vec::new();
        for entry in raw.split("\"addr\":").skip(1) {
            let addr: String =
                serde_json::from_str(entry.split(",\"why\"").next().expect("addr field"))
                    .expect("addr is a JSON string");
            for (key, net) in [
                ("\"mainnet\":", Network::MainNetwork),
                ("\"testnet\":", Network::TestNetwork),
            ] {
                let want = entry
                    .split(key)
                    .nth(1)
                    .map(|t| t.trim_start().starts_with("true"))
                    .expect("verdict for this network");
                let got = address_is_valid(&addr, net);
                if got != want {
                    failures.push(format!("{addr:?} on {net:?}: expected {want}, got {got}"));
                }
                checked += 1;
            }
        }

        assert!(checked > 0, "corpus produced no cases");
        assert!(failures.is_empty(), "{} of {checked} disagree:\n{}", failures.len(), failures.join("\n"));
        eprintln!("  {checked} corpus verdicts agree with the circuit's rule");
    }

    fn memo_with(prefix: &[u8]) -> [u8; 512] {
        let mut memo = [0u8; 512];
        memo[..prefix.len()].copy_from_slice(prefix);
        memo
    }

    #[test]
    fn no_memo_sentinel_decodes_to_empty() {
        // ZIP-302: 0xF6 followed by all zeros means "no memo".
        assert_eq!(decode_memo(&memo_with(&[0xF6])), "");
    }

    #[test]
    fn text_memo_strips_trailing_padding() {
        assert_eq!(decode_memo(&memo_with(b"zns:register:alice")), "zns:register:alice");
    }

    #[test]
    fn text_memo_keeps_bytes_after_embedded_nul() {
        // Truncating at the first zero byte (rather than stripping only trailing padding) would
        // silently drop the second half of a protocol payload.
        let decoded = decode_memo(&memo_with(b"a\x00b"));
        assert_eq!(decoded.len(), 3, "expected embedded NUL to be preserved, got {decoded:?}");
        assert!(decoded.ends_with('b'));
    }

    #[test]
    fn reserved_and_binary_memos_are_not_treated_as_text() {
        // 0xF5 and 0xF7..=0xFF are reserved by ZIP-302 for non-text payloads.
        for first in [0xF5u8, 0xF7, 0xFF] {
            assert!(!memo_is_text(&memo_with(&[first])), "0x{first:02x} must not be text");
        }
        // The whole text range must still be accepted.
        for first in [0x00u8, 0x41, 0xF4] {
            assert!(memo_is_text(&memo_with(&[first])), "0x{first:02x} must be text");
        }
    }

    #[test]
    fn network_parsing_is_strict() {
        assert!(matches!(parse_network("mainnet").unwrap(), Network::MainNetwork));
        assert!(matches!(parse_network("Test").unwrap(), Network::TestNetwork));
        // A typo must fail loudly rather than silently defaulting to mainnet, which would
        // select the wrong consensus branch and make scans return nothing.
        assert!(parse_network("tesnet").is_err());
        assert!(parse_network("regtest").is_err());
    }

    #[test]
    fn knows_the_network_upgrades_that_are_active() {
        // A transaction of an upgrade these crates do not know, or know by a placeholder id,
        // fails to parse, and no block from the upgrade on can be scanned: NU7 on mainnet, which
        // zcash_protocol 0.10 had at 0xffffffff and without a height; NU8 likewise, which
        // zcash_protocol 0.11 did not know at all.
        let id = |network: Network, height: u32| {
            u32::from(BranchId::for_height(&network, BlockHeight::from_u32(height)))
        };
        assert_eq!(id(Network::MainNetwork, 3_543_404), 0x37a5_165b);
        assert_eq!(id(Network::MainNetwork, 3_543_405), 0x7719_0ad9);
        assert_eq!(id(Network::TestNetwork, 4_465_025), 0x37a5_165b);
        assert_eq!(id(Network::TestNetwork, 4_465_026), 0x7719_0ad9);
        assert_eq!(id(Network::MainNetwork, 3_684_999), 0x7719_0ad9);
        assert_eq!(id(Network::MainNetwork, 3_685_000), 0x42e1_3092);
        assert_eq!(id(Network::TestNetwork, 4_725_999), 0x7719_0ad9);
        assert_eq!(id(Network::TestNetwork, 4_726_000), 0x42e1_3092);
    }

    #[test]
    fn reverse_hex_matches_zcash_display_order() {
        assert_eq!(reverse_hex(&[0x01, 0x02, 0x03]), "030201");
    }

    #[test]
    fn block_height_conversion_rejects_out_of_range() {
        assert!(to_block_height(u64::from(u32::MAX) + 1).is_err());
        assert!(to_block_height(4_195_674).is_ok());
    }

    #[test]
    fn local_targets_prefer_plaintext_remote_prefer_tls() {
        assert_eq!(build_urls("127.0.0.1:9067")[0], "http://127.0.0.1:9067");
        assert_eq!(build_urls("testnet.zec.rocks:443")[0], "https://testnet.zec.rocks:443");
        // An explicit scheme must be honoured verbatim, not probed.
        assert_eq!(build_urls("http://example:1"), vec!["http://example:1"]);
    }

    // -- requests the node failed ------------------------------------------
    //
    // The statuses are the ones public nodes gave a scan of 3,911 blocks (2026-12-18):
    // zec.rocks limits the requests from one address, eu.zec.stardust.rest closes the
    // connection with an HTTP/2 GOAWAY, which tonic gives as `Internal`.

    #[test]
    fn passing_failures_are_sent_again() {
        assert!(is_transient(&Status::resource_exhausted("per-IP rate limit exceeded")));
        assert!(is_transient(&Status::internal("h2 protocol error: http2 error")));
        assert!(is_transient(&Status::unavailable("connection refused")));
        assert!(is_transient(&Status::cancelled("Timeout expired")));
        assert!(is_transient(&Status::deadline_exceeded("deadline")));
        assert!(is_transient(&Status::aborted("aborted")));
    }

    #[test]
    fn answers_about_the_request_are_not_sent_again() {
        assert!(!is_transient(&Status::not_found("Transaction not found in mempool or best chain")));
        assert!(!is_transient(&Status::invalid_argument("height out of range")));
        assert!(!is_transient(&Status::internal("GetBlock: getblock failed")));
        assert!(!is_transient(&Status::unknown("some error of the node")));
        assert!(!is_transient(&Status::permission_denied("denied")));
        assert!(!is_transient(&Status::unimplemented("no such method")));
    }

    #[test]
    fn the_probe_waits_out_a_rate_limit_only() {
        assert!(is_rate_limited(&Status::resource_exhausted("per-IP rate limit exceeded")));
        assert!(!is_rate_limited(&Status::unavailable("connection refused")));
        assert!(!is_rate_limited(&Status::internal("h2 protocol error: http2 error")));
    }

    #[tokio::test]
    async fn a_request_is_sent_again_until_it_goes_through() {
        let calls = std::cell::Cell::new(0u32);
        let answer = send(is_transient, || {
            calls.set(calls.get() + 1);
            let n = calls.get();
            async move {
                match n {
                    1 => Err(Status::resource_exhausted("per-IP rate limit exceeded")),
                    2 => Err(Status::internal("h2 protocol error: http2 error")),
                    _ => Ok(tonic::Response::new(n)),
                }
            }
        })
        .await
        .expect("goes through on the third try");
        assert_eq!(answer, 3);
        assert_eq!(calls.get(), 3);
    }

    #[tokio::test]
    async fn a_request_is_given_up_after_the_retries() {
        let calls = std::cell::Cell::new(0u32);
        let e = send(is_transient, || {
            calls.set(calls.get() + 1);
            async { Err::<tonic::Response<()>, _>(Status::unavailable("node down")) }
        })
        .await
        .expect_err("never goes through");
        assert_eq!(calls.get(), RETRIES + 1);
        assert_eq!(e.sent, RETRIES + 1);
        assert_eq!(e.status.code(), Code::Unavailable);
        assert!(e.to_string().ends_with(&format!(" (sent {} times)", RETRIES + 1)));
    }

    #[tokio::test]
    async fn an_answer_about_the_request_is_not_sent_again() {
        let calls = std::cell::Cell::new(0u32);
        let e = send(is_transient, || {
            calls.set(calls.get() + 1);
            async { Err::<tonic::Response<()>, _>(Status::not_found("Transaction not found")) }
        })
        .await
        .expect_err("not found");
        assert_eq!(calls.get(), 1);
        // Sent once, it reads as before: the registrar matches on the status text.
        assert!(!e.to_string().contains("sent"));
    }

    #[tokio::test]
    async fn a_transaction_of_a_block_a_server_lacks_yet_is_asked_for_again() {
        let calls = std::cell::Cell::new(0u32);
        let answer = send(is_transient_for_served_block, || {
            calls.set(calls.get() + 1);
            let n = calls.get();
            async move {
                match n {
                    1 => Err(Status::not_found(
                        "Transaction not found in mempool or best chain",
                    )),
                    _ => Ok(tonic::Response::new(n)),
                }
            }
        })
        .await
        .expect("the next server has the block");
        assert_eq!(answer, 2);
    }

    #[test]
    fn gettx_says_not_found_only_of_a_transaction_the_node_lacks() {
        let tx = "ab".repeat(32);
        let lacks = NodeError { status: Status::not_found("transaction not found"), sent: 1 };
        assert!(gettx_error(&tx, &lacks).starts_with("Transaction not found: "));
        let limited = NodeError { status: Status::resource_exhausted("per-IP rate limit exceeded"), sent: 6 };
        let said = gettx_error(&tx, &limited);
        assert!(!said.contains("Transaction not found"));
        assert!(said.starts_with(&format!("Failed to download transaction {tx}: ")));
    }

    // -- the newest block, on a node of several servers ---------------------
    //
    // The answers are the ones public nodes gave for a block past their newest (2026-12-18).

    /// An `ask` for `wait_for_tip()` that gives `answers` one after another, the last one again
    /// once they are used up, and counts the calls.
    fn answers<'a>(
        list: &[u64],
        calls: &'a std::cell::Cell<u32>,
    ) -> impl FnMut() -> std::future::Ready<Result<u64, NodeError>> + 'a {
        let list = list.to_vec();
        move || {
            let n = calls.get() as usize;
            calls.set(calls.get() + 1);
            std::future::ready(Ok(list[n.min(list.len() - 1)]))
        }
    }

    #[tokio::test]
    async fn a_scan_waits_for_a_block_a_server_does_not_have_yet() {
        let calls = std::cell::Cell::new(0u32);
        let tip = wait_for_tip(3_689_001, 3_689_000, answers(&[3_689_000, 3_689_000, 3_689_001], &calls)).await;
        assert_eq!(tip.unwrap(), 3_689_001);
        assert_eq!(calls.get(), 3);
        // Two blocks ahead, as well.
        let calls = std::cell::Cell::new(0u32);
        assert_eq!(wait_for_tip(3_689_002, 3_689_000, answers(&[3_689_002], &calls)).await.unwrap(), 3_689_002);
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test]
    async fn a_scan_waits_no_longer_than_its_polls() {
        let calls = std::cell::Cell::new(0u32);
        // A server that lags keeps the highest answer of all.
        let tip = wait_for_tip(3_689_001, 3_689_000, answers(&[3_688_999], &calls)).await;
        assert_eq!(tip.unwrap(), 3_689_000);
        assert_eq!(calls.get(), TIP_POLLS);
    }

    #[tokio::test]
    async fn a_scan_does_not_wait_for_a_block_it_has_or_one_far_ahead() {
        let calls = std::cell::Cell::new(0u32);
        assert_eq!(wait_for_tip(3_689_000, 3_689_000, answers(&[0], &calls)).await.unwrap(), 3_689_000);
        assert_eq!(wait_for_tip(3_688_000, 3_689_000, answers(&[0], &calls)).await.unwrap(), 3_689_000);
        assert_eq!(wait_for_tip(3_689_003, 3_689_000, answers(&[0], &calls)).await.unwrap(), 3_689_000);
        assert_eq!(calls.get(), 0);
    }

    #[tokio::test]
    async fn a_failed_ask_for_the_newest_block_fails_the_wait() {
        let e = wait_for_tip(3_689_001, 3_689_000, || {
            std::future::ready(Err::<u64, _>(NodeError { status: Status::unavailable("node down"), sent: 6 }))
        })
        .await
        .expect_err("the node is gone");
        assert_eq!(e.status.code(), Code::Unavailable);
    }

    #[test]
    fn a_block_a_server_does_not_have_yet_is_asked_again() {
        assert!(is_transient_for_served_block(&Status::out_of_range(
            "GetBlock: block 3689001 is newer than the latest block"
        )));
        assert!(is_transient_for_served_block(&Status::not_found("block 3689001 is not in the index")));
        assert!(is_transient_for_served_block(&Status::resource_exhausted("per-IP rate limit exceeded")));
        assert!(!is_transient_for_served_block(&Status::invalid_argument("height out of range")));
        assert!(!is_transient_for_served_block(&Status::internal("GetBlock: getblock failed")));
        // A transaction of such a block, which that server does not have either.
        assert!(is_transient_for_served_block(&Status::not_found(
            "Transaction not found in mempool or best chain"
        )));
        // Of any other request, an answer about it, as before.
        assert!(!is_transient(&Status::out_of_range("GetBlock: block 3689001 is newer than the latest block")));
    }

    #[test]
    fn gettx_names_no_block_newer_than_the_node_gives() {
        assert_eq!(served_block(3_689_000, 3_689_000), Some(3_689_000));
        assert_eq!(served_block(3_688_990, 3_689_000), Some(3_688_990));
        // In a block the node does not give yet: no block, no confirmations.
        assert_eq!(served_block(3_689_001, 3_689_000), None);
        // In the mempool, or orphaned.
        assert_eq!(served_block(0, 3_689_000), None);
        assert_eq!(served_block(u64::MAX, 3_689_000), None);
    }

    // -- syncstatus ----------------------------------------------------------

    #[test]
    fn a_node_may_lag_six_minutes_of_blocks() {
        let nu7 = Network::MainNetwork
            .activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu7)
            .expect("NU7 is active on mainnet");
        assert_eq!(sync_tolerance_blocks(&Network::MainNetwork, nu7 - 1), 5);
        assert_eq!(sync_tolerance_blocks(&Network::MainNetwork, nu7), 15);
        assert_eq!(sync_tolerance_blocks(&Network::MainNetwork, BlockHeight::from_u32(3_689_000)), 15);
    }

    #[test]
    fn syncstatus_names_the_newest_block_lightwalletd_gives() {
        let net = Network::MainNetwork;
        // The node is a block ahead of lightwalletd: the block lightwalletd has is named.
        assert_eq!(sync_status(&net, 3_689_002, 3_689_001, 3_689_002).unwrap(), (3_689_001, true));
        assert_eq!(sync_status(&net, 3_689_001, 3_689_002, 3_689_002).unwrap(), (3_689_001, true));
    }

    #[test]
    fn syncstatus_allows_fifteen_blocks_since_nu7() {
        let net = Network::MainNetwork;
        assert!(sync_status(&net, 3_689_000, 3_689_000, 3_689_015).unwrap().1);
        assert!(!sync_status(&net, 3_689_000, 3_689_000, 3_689_016).unwrap().1);
        // Before NU7, five, as before.
        assert!(sync_status(&net, 3_000_000, 3_000_000, 3_000_005).unwrap().1);
        assert!(!sync_status(&net, 3_000_000, 3_000_000, 3_000_006).unwrap().1);
        // No block: not synced.
        assert!(!sync_status(&net, 0, 0, 0).unwrap().1);
    }

    #[test]
    fn jitter_stays_within_its_bound() {
        let max = Duration::from_millis(250);
        for _ in 0..1000 {
            assert!(jitter(max) <= max);
        }
        assert_eq!(jitter(Duration::ZERO), Duration::ZERO);
    }
}

# rust_tx_scanner

A command-line scanner for **ZCash Ironwood shielded notes**. It connects to a
[lightwalletd](https://github.com/zcash/lightwalletd) gRPC endpoint, decrypts the notes a
viewing key can see, and prints them as JSON — value, memo, and position in chain order.

It is the ingest half of the [ZCash Name Service (zNS)](https://zcashnames.co): the
registrar's commands arrive as shielded notes, and this is what reads them. It is also
what makes the service **auditable by anyone** — the registrar publishes its protocol
address and viewing key, so a third party can point this tool at them and reconstruct the
entire command history independently.

Nothing about the tool is zNS-specific, though. It scans any Unified Address you hold a
viewing key for.

---

## What it does

* **Scans a block range** for notes decryptable by a viewing key, emitting one JSON object
  per matching block: height, hash, header timestamp, confirmations, and each note's value
  and decoded ZIP-302 memo.
* **Validates addresses** against the Orchard rule the zNS circuit enforces, so a command
  accepted at ingest is one the prover can also prove.
* **Reads single transactions**, blocks and chain tip, for diagnostics.

Note values and memos come from decryption, not from any index — so what it reports is what
the chain actually contains, independent of any server's bookkeeping.

## Building

```bash
cargo build --release
```

The binary lands at `target/release/rust_tx_scanner`.

## Usage

```
rust_tx_scanner [OPTIONS] <COMMAND>
```

| Option | Default | Notes |
|:---|:---|:---|
| `-g`, `--grpc` | `127.0.0.1:9067` | lightwalletd endpoint. A bare `host:port` gets `https://` unless it is local; an explicit scheme is honoured verbatim. |
| `-n`, `--network` | `mainnet` | `mainnet` or `testnet`. |
| `-k`, `--ivk` | — | Viewing key, `uview1…` (UFVK) or `uivk1…` (UIVK). Required by `scan`; optional for `gettx`, where it enables decryption. |

`--network` is deliberately strict — an unrecognised value is an error, never a silent
fall back to mainnet. The network selects the consensus branch id used to parse
transactions, and guessing wrong does not fail loudly: it makes every scan return nothing,
which is indistinguishable from "no payments arrived".

### Commands

| Command | Arguments | Purpose |
|:---|:---|:---|
| `scan` | `<START_BLOCK> <BLOCK_COUNT> [ALL]` | Scan a range for notes the key can decrypt. `ALL=1` also emits blocks with no matches. A range that ends one or two blocks past the node's newest block waits up to 10 s for them (see [Nodes of several servers](#nodes-of-several-servers)). |
| `validateaddress` | `<ADDRESS>` | Prints `true`/`false` — is this a valid Orchard Unified Address (`u1…`, ZIP 316 Revision 0, lowercase) on this network? |
| `gettx` | `<TX_HASH>` | Fetch one transaction; decrypts its notes when `--ivk` is given. |
| `blockhash` | `<BLOCK_ID>` | Block hash at a height. |
| `blockcount` | — | Current chain tip. |
| `syncstatus` | — | Endpoint sync state: the newest block it serves, its estimate of the chain's height, and whether it is synced (at most about 6 minutes of blocks behind that estimate: 5 blocks before NU7, 15 since). |

### Examples

Scan 1,000 blocks from height 3429124:

```bash
rust_tx_scanner --grpc lightwalletd.example:443 --ivk uview1... scan 3429124 1000
```

Check an address the way the zNS circuit would:

```bash
rust_tx_scanner validateaddress u1...
```

### Busy nodes

A scan of many blocks sends thousands of requests, up to 32 at a time. Public nodes turn
some away: zec.rocks answers "per-IP rate limit exceeded" (`ResourceExhausted`), and
eu.zec.stardust.rest closes the connection after a while (an HTTP/2 GOAWAY). Since 0.1.4
such a request is sent again, up to 5 more times, after 1, 2, 4, 8 and 16 seconds (each
with up to a quarter more at random). A rate limit also holds back every other request of
the scan for that long. An answer about the request itself, such as a transaction or block
the node does not have (`NotFound`), is not retried. When all the tries fail, the error
says how many times the request was sent.

`gettx` says "Transaction not found" only when the node answered that it does not have the
transaction. The zNS registrar reads those words as "not in a block on this node"; before
0.1.4 a node that refused the request said them as well.

### Nodes of several servers

One public node can be several servers behind one address (zec.rocks), and they get each
new block a few seconds apart. A block one call of the scanner was told of (`blockcount`,
`syncstatus`) may then be one that the server the next call lands on does not have yet.
Since 0.1.5 a `scan` that ends one or two blocks past the newest block the node gives asks
the node for its newest block again every second, for up to 10 seconds, before it fails
("Requested end block ... exceeds latest blockchain height"). A block of the range that a
server answers it does not have yet (`OutOfRange`, `NotFound`) is asked for again, like a
request turned away; since 0.1.6 so is a transaction of such a block (`NotFound`), as the
coinbase transaction is in no mempool of a server that lacks the block. `gettx` gives a
transaction in a block newer than the newest the node gives with no block hash and no
confirmations, as a moment before, instead of failing on that block.

## Viewing keys

A **UIVK** (`uivk1…`) reveals only notes *received*. A **UFVK** (`uview1…`) additionally
reveals notes *sent*. Scanning uses the incoming (`External`) scope in both cases, so it
never reports change or internal spends as income.

The key is passed on the command line rather than read from a file, which is a deliberate
choice for this tool's purpose: an *incoming* viewing key is published as part of the zNS
protocol — it is precisely what lets anyone run an independent indexer — so it is not a
secret, and its appearance in a process list discloses nothing that is not already public.

> [!IMPORTANT]
> That reasoning covers incoming keys. A **UFVK also exposes everything the wallet sent**,
> so treat one for a wallet you control as sensitive: prefer a UIVK when you only need to
> scan for incoming payments, and do not commit either to a repository.

## Auditing the zNS registrar

The registrar publishes its protocol address and viewing key in the
[zNS documentation](https://docs.zcashnames.co). With those you can replay the whole
command stream yourself:

```bash
rust_tx_scanner --ivk <published-key> scan <genesis-block> <count>
```

Every zNS command is a shielded note whose **value is the payment** and whose **ZIP-302
memo is the signed command**, so intent and payment are bound together in a single note
and cannot be separated. Feeding that stream through the open-source indexer reproduces
the state root, which can then be compared with the root anchored on-chain.

Before trusting a published pair, check that the key really controls the address:

```bash
cargo run --release --bin probe_ufvk -- <viewing-key> <address>
```

It prints `PAIRING OK` or `PAIRING FAIL`. This matters because a mismatched pair scans
clean — an auditor sees an empty result and cannot tell an honest "nothing here" from a
wrong key.

## Tests

```bash
cargo test
```

The suite covers ZIP-302 memo decoding (text, "no memo", reserved and binary forms,
embedded NULs, trailing padding), network parsing, block-height narrowing, endpoint URL
derivation, which node errors are retried and how often, the wait for a block a server
does not have yet, the sync state, and the address-validation gate — including a
cross-check of every case in the prover's shared `ua_corpus.json`, so this tool's
address rule cannot drift from the rule the zNS circuit enforces. That check is skipped
with a notice if the prover checkout is not beside this one.

## License

GNU Affero General Public License v3.0 — see [LICENSE](LICENSE).

# Validator penalty history

From v0.3.7 every node keeps a record of what happened to each validator: who was slashed or
jailed, how much stake was lost, in which block and when. Before v0.3.7 the chain state only
showed a validator's current stake and missed-block counter, so a slash could be seen in the
stability pool balance but not attributed to anyone.

The record does not change consensus. It is derived from the validator set before and after each
block, kept in files next to the chain data, and never enters the state root. A node that syncs
from block 1 with v0.3.7 builds the complete history by itself.

## What is recorded

One record per block that changes a validator's standing. Each event has:

| Field | Meaning |
|---|---|
| `kind` | `liveness_slash`, `unjail`, `stake_increase`, `stake_decrease`, `validator_joined`, `validator_removed`, `allowlist_added`, `allowlist_removed` |
| `address` | Validator address (32 bytes, hex) |
| `amountWei` | Amount of the event in wei (decimal string). For `liveness_slash`, the stake lost in that block |
| `stakeBeforeWei`, `stakeAfterWei` | Stake before and after the block |
| `height`, `blockHash`, `timestamp` | The block that contains the event |

Exactness: amounts are the net change of a validator's stake in the block. If one block both
slashes a validator and moves its stake in another way, the figures are the net result. Plain
transfers to the stability pool or to the zero address are not penalties and are not recorded.

## Retention and disk use

- Raw events are kept for 180 days (by block time), in one file per month under
  `<data-dir>/penalty_log/`.
- Older months are folded into `summary.json` (per validator and month: number of liveness
  slashes, total slashed, unjails) and the raw file is deleted. Summaries are kept 60 months.
- The raw files never exceed 256 MiB: past that, the oldest months are folded first.
- Real use is a few kilobytes. If the log cannot be written the node counts the failure and
  keeps running.

## Comparing two nodes

Every record carries `roll`, a BLAKE3 hash chained over all earlier records. The node reports
the latest value as `rollingHash` together with `lastRecordHeight`. Two nodes that have recorded
up to the same height must report the same hash.

## Query

JSON-RPC, on the node:

```json
{"jsonrpc":"2.0","id":1,"method":"vera_getPenalties",
 "params":[{"address":"0x1a2b3c4d…","fromHeight":0,"limit":100}]}
```

Answer:

```json
{"events":[{"kind":"liveness_slash","address":"0x1a2b3c4d…","amountWei":"320000000000000000",
            "stakeBeforeWei":"32000000000000000000","stakeAfterWei":"31680000000000000000",
            "height":123,"blockHash":"0x…","timestamp":1796169600}],
 "more":false,"nextFromHeight":null,"rollingHash":"0x…","chainHeight":2299}
```

Parameters are read strictly. An unknown name, a value of the wrong type or a malformed address is
refused (JSON-RPC error `-32602`, HTTP 400 on REST), never ignored: ignoring a filter would return
every validator's history. The summary and the checkpoint cover the whole network and take no filter.

At most 100 events come back per call; when `more` is true, repeat with `fromHeight` set to
`nextFromHeight`. Other methods: `vera_getPenaltySummary` (folded monthly totals plus the hash) and
`vera_getPenaltyLogCheckpoint` (`rollingHash`, `lastRecordHeight`, `chainHeight`, `writeFailures`).

Command line:

```
vera_cli penalties [--address <hex>] [--from-height <n>] [--limit <n>] [--json]
vera_cli penalties summary [--json]
vera_cli penalties checkpoint [--json]
```

Explorer REST (same data, read-only):

```
GET /v1/explorer/penalties?address=<hex>&fromHeight=<n>&limit=<n>
GET /v1/explorer/penalties/summary
GET /v1/explorer/penalties/checkpoint
```

## For AI agents (MCP and similar tool interfaces)

The history is safe to expose to an agent because it is read-only and contains only hex values,
integers and fixed names: no free text from third parties. A tool server for it should stay
read-only: no keys, no file access, no way to sign or send a transaction.

Suggested tool definitions (each maps to one REST route above):

```json
[
  {"name": "vera_validator_penalties",
   "description": "Penalty history of VERA validators: slashes, jails and unjails with amounts, blocks and dates. Read-only.",
   "inputSchema": {"type": "object", "properties": {
     "address": {"type": "string", "description": "Validator address, 0x + 64 hex characters. Omit for all validators."},
     "fromHeight": {"type": "integer", "minimum": 0},
     "limit": {"type": "integer", "minimum": 1, "maximum": 100}}}},
  {"name": "vera_penalty_summary",
   "description": "Monthly per-validator penalty totals for months older than the raw retention window.",
   "inputSchema": {"type": "object", "properties": {}}},
  {"name": "vera_penalty_checkpoint",
   "description": "Rolling hash of the penalty log and the last recorded height, to compare two nodes.",
   "inputSchema": {"type": "object", "properties": {}}}
]
```

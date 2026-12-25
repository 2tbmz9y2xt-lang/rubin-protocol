# POLICY: P2P Transport Hardening

**Status:** NON-CONSENSUS / production relay policy
**Date:** 2026-04-28
**Applies to:** P2P transport, relay, compact block peers
**Canonical precedence:** `RUBIN_L1_CANONICAL.md` remains the only source of consensus validity.

## 0. Scope Boundary

This document is a protocol-side policy baseline. It does not change consensus
validity, P2P wire format, conformance fixtures, Go implementation, Rust
implementation, or CI behavior.

The envelope shown below describes the bounded transport policy surface. It is
illustrative only; it does not define a new wire format or, by itself, an
implementation change.

Authenticated transport remains roadmap work unless separately approved and
implemented in a future slice.

Terms in this policy are guardrail names, not new public API. If an
implementation does not already expose a matching name such as
`MAX_RELAY_MSG_BYTES`, the future implementation slice must bind the policy to
its existing local cap before rollout. Peer scoring and disconnect thresholds
are local relay policy parameters; they are not consensus inputs and are not
specified by this document.

Transport byte caps distinguish one `CURRENT_FRAME`, one `PROCESSING_ACTIVE`,
and the FIFO `QUEUED_WAITING` backlog of complete frames. The 64-message and
8_388_608-byte limits charge only `QUEUED_WAITING`; current and active frames
remain separately bounded and subject to their applicable per-message caps.
A legal current frame larger than 8 MiB may complete without a waiting-backlog
charge. It cannot queue; if it cannot start handling, it remains `CURRENT_FRAME`
and blocks later reads. Queue saturation cannot pause a started frame.

## 1. Decision

Production relay implementations MUST enforce bounded transport behavior.

The P2P checksum remains corruption detection only. It is not authentication.

## 2. Envelope

Recommended envelope:

```text
Envelope {
  magic: bytes4
  command: bytes12
  payload_len: u32le
  checksum: bytes4
}
```

Checksum:

```text
checksum = first_4_bytes(SHA3-256(payload))
```

A successful checksum match MUST NOT increase peer trust score.

## 3. Deadlines and Caps

Production defaults:

```text
P2P_READ_DEADLINE_MS = 15_000
P2P_MAX_PAYLOAD_READ_BYTES = MAX_RELAY_MSG_BYTES
P2P_MAX_INFLIGHT_MSGS_PER_CONN = 64
P2P_MAX_INFLIGHT_BYTES_PER_CONN = 8_388_608
```

`READ_ELIGIBLE` in `RUBIN_L1_P2P_AUX.md` §2.1 requires `OPEN`, no
`CURRENT_FRAME` or older `READ_BARRIER_PENDING`, and both waiting counters
below cap; when active is empty, an older FIFO head is promoted first.
Kernel-buffered TCP bytes do not start a frame. A started frame retains its
first-byte deadline and applicable per-message cap.

Every post-handshake Go/Rust frame with validated payload length `L` uses `absolute_budget_ms(L) = max(15_000, (120_000 * L + 71_999_999) div 72_000_000)`. Boundaries are `15_000 ms` through `L = 9_000_000`, `53_334 ms` at `32_000_000`, `120_000 ms` at `72_000_000`, and `160_000 ms` at `96_000_000`.
Read idle behavior before the first envelope-header byte is unchanged. That byte starts a provisional 15-second header deadline, effective as `min(provisional_header_deadline, stall_deadline)`; after structural, global, and command-cap validation it becomes `frame_start + absolute_budget_ms(L)`, not a second budget. A decoded `blocktxn` instead promotes after structural and global validation, before its command-cap, body, and classification checks.
For reads/writes, the stall interval is `min(configured positive timeout, 15_000 ms)`. Its deadline starts at `frame_start`, refreshes only on positive bytes (including bytes returned with an error), and is unchanged by zero-byte errors/retries. The effective deadline is `min(stall_deadline, absolute_deadline)`. A `blocktxn` retains that inherited first-byte effective deadline. An interrupted compact fallback may clear its outstanding request and record late context only after its complete header and payload write succeeds within that same deadline. A write clock starts before its first header-byte attempt, after payload validation. Equality is accepted; later failures never reset/extend timing. Handshake timing is unchanged.

## 4. Enforcement

Disconnect the peer if:

1. Header read is strictly later than its effective provisional/stall deadline
   after the first partial header byte was received.
2. A payload read or frame write is strictly later than its effective stall or
   size-derived absolute deadline.
3. Payload exceeds maximum read bytes.
4. Frame checksum validation fails for a received frame.

For the handling of malformed compact payloads, see `RUBIN_L1_P2P_AUX.md` §4.7;
for local peer penalties and the peer quality score, see
`RUBIN_COMPACT_BLOCKS.md` §3.2 and §14 respectively.

An idle timeout before any frame bytes are received is not by itself a
disconnect condition. A timeout after partial header progress, or after the
header has been received and payload read starts, is terminal for that
connection and MUST NOT be followed by parsing later bytes as a fresh frame.

A checksum failure is a terminal frame-read error for that connection. It
remains corruption detection only, not adversarial tamper protection.

Local waiting-queue saturation is receiver-side backpressure only: it MUST NOT
by itself change peer score, ban, or disconnect a peer, however long local
processing takes. It does not lower `P2P_MAX_PAYLOAD_READ_BYTES`. Independent
malformed-frame, checksum, terminal-timeout, and other peer-fault rules retain
their existing dispositions; saturation adds none and suppresses none.

## 5. Handshake Rules

A peer SHOULD send `version` first.

Implementations MAY accept an early `verack` before receiving the peer's
`version`, but MUST NOT mark the handshake complete or apply any
`version`-gated state changes until that peer's `version` has been received and
validated.

Other non-`version` messages received before the peer's `version` MUST NOT
complete the handshake and SHOULD be ignored or treated as a local transport
policy violation.

`version.payload_len` MUST be exactly 89 bytes.

Reject or disconnect if:

1. `chain_id` differs.
2. `genesis_hash` differs.
3. `protocol_version` is 0.
4. `protocol_version` is greater than 1024.
5. `protocol_version` differs by more than 1.

`tx_relay` parsing note: a value of `1` is interpreted as `true`; all other
values are normalized to `false`. Non-`0`/`1` values MAY be treated as a local
transport policy violation and MAY affect peer score, but are not by themselves
a reject/disconnect condition.

## 6. Compact Relay Payloads

Malformed compact payloads MUST NOT affect consensus validity.

Treat these as malformed relay inputs:

- truncated payload;
- non-minimal CompactSize;
- impossible lengths;
- duplicate prefilled indices;
- invalid transaction index mappings;

For `sendcmpct`, require exactly nine payload bytes, then validate that `mode`
is `0`, `1`, or `2` before classifying `version`. Any other mode remains
malformed regardless of version. With a valid mode,
`version != 1` is unsupported but not malformed and is consumed as a
state-neutral ignore: it MUST NOT mutate compact state, affect score or ban
state, disconnect the peer, return a public handler error, or prevent the same
session from processing its next valid frame. Only `version == 1` with a valid
mode may update compact state.

Malformed relay inputs MAY affect peer score.

## 7. Authenticated Transport Roadmap

Authenticated transport is roadmap work.

Any authenticated profile MUST:

1. Keep consensus payload bytes unchanged.
2. Define capability negotiation.
3. Define anti-downgrade behavior.
4. Define replay handling.
5. Bind peer identity.
6. Publish conformance vectors.
7. Preserve bounded fallback during migration.

## 8. Telemetry

Nodes SHOULD expose:

The names below are policy counter suffixes. Implementations MAY namespace them
for their telemetry backend, for example by adding the existing `rubin_node_`
Prometheus prefix.

```text
p2p_header_timeout_total
p2p_payload_timeout_total
p2p_payload_oversize_total
p2p_checksum_fail_total
p2p_inflight_msg_cap_hit_total
p2p_queued_decoded_byte_cap_hit_total
p2p_protocol_version_disconnect_total
p2p_chain_id_mismatch_total
p2p_genesis_hash_mismatch_total
p2p_malformed_compact_payload_total
```

`p2p_queued_decoded_byte_cap_hit_total` counts hits on the
`P2P_MAX_INFLIGHT_BYTES_PER_CONN` bound over complete `QUEUED_WAITING` frame
payload lengths; its suffix does not define a separate decoded-work budget.

## 9. Security Wording

Operator-facing output MUST NOT describe the 4-byte checksum as:

- authentication;
- identity proof;
- anti-replay;
- anti-spoofing;
- encrypted transport;
- MITM protection.

Correct wording:

```text
4-byte checksum provides transport corruption detection only.
```

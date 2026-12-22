#!/usr/bin/env python3

import argparse
import base64
import binascii
from fractions import Fraction
import hashlib
import json
import math
import os
import pathlib
import re
# This conformance runner invokes fixed local tool commands with shell=False.
import subprocess  # nosec B404
import sys
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Set, Tuple, Union

RUNNER_DIR = pathlib.Path(__file__).resolve().parent
if str(RUNNER_DIR) not in sys.path:
    sys.path.insert(0, str(RUNNER_DIR))

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "conformance" / "fixtures"
BIN_DIR = REPO_ROOT / "conformance" / "bin"


COMPACT_DEFAULTS: Dict[str, int] = {
    "DA_ORPHAN_TTL_BLOCKS": 3,
    "DA_ORPHAN_POOL_PER_PEER_MAX": 4 * 1024 * 1024,
    "DA_ORPHAN_POOL_PER_DA_ID_MAX": 8 * 1024 * 1024,
    "DA_ORPHAN_POOL_SIZE": 64 * 1024 * 1024,
    "MAX_DA_BYTES_PER_BLOCK": 32_000_000,
    "CHUNK_BYTES": 524_288,
    "PREFETCH_BYTES_PER_SEC": 4_000_000,
    "PREFETCH_GLOBAL_BPS": 32_000_000,
}


LOCAL_OPS = {
    op.strip()
    for op in os.getenv("RUBIN_CONFORMANCE_LOCAL_OPS", "").split(",")
    if op.strip()
}

RETIRED_GATES = frozenset()


def is_retired_gate(gate: str) -> bool:
    return gate in RETIRED_GATES


def known_gate_names(fixtures: List[Dict[str, Any]]) -> Set[str]:
    gates = {str(f.get("gate")) for f in fixtures if f.get("gate")}
    return gates | set(RETIRED_GATES)


def select_requested_fixtures(
    fixtures: List[Dict[str, Any]],
    requested: Optional[List[str]],
) -> Tuple[List[Dict[str, Any]], Set[str], List[str]]:
    requested_gates = set(requested or [])
    if not requested_gates:
        return fixtures, set(), []

    unknown_gates = sorted(requested_gates - known_gate_names(fixtures))
    selected = [f for f in fixtures if f.get("gate") in requested_gates]
    requested_retired_gates = requested_gates & set(RETIRED_GATES)
    return selected, requested_retired_gates, unknown_gates


def normalized_vector_op(gate: str, vector: Dict[str, Any]) -> Optional[str]:
    op = vector.get("op")
    stripped = op.strip() if isinstance(op, str) else op
    if isinstance(op, str) and op != stripped:
        return op
    if not op:
        return None
    return str(op)


def run(cmd: List[str], cwd: pathlib.Path) -> None:
    p = subprocess.run(  # nosec B603
        cmd, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    if p.returncode != 0:
        out = p.stdout.decode("utf-8", errors="replace")
        raise RuntimeError(f"command failed: {' '.join(cmd)}\n{out}")


def build_go_tool() -> pathlib.Path:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    go_cli = BIN_DIR / "go-consensus-cli"
    if sys.platform.startswith("win"):
        go_cli = go_cli.with_suffix(".exe")
    run(
        ["go", "build", "-o", str(go_cli), "./cmd/rubin-consensus-cli"],
        cwd=REPO_ROOT / "clients" / "go",
    )
    if not go_cli.exists():
        raise RuntimeError(f"missing go cli binary: {go_cli}")
    return go_cli


def build_tools() -> Tuple[pathlib.Path, pathlib.Path]:
    go_cli = build_go_tool()
    run(
        ["cargo", "build", "-p", "rubin-consensus-cli"],
        cwd=REPO_ROOT / "clients" / "rust",
    )
    rust_cli = REPO_ROOT / "clients" / "rust" / "target" / "debug" / "rubin-consensus-cli"
    if sys.platform.startswith("win"):
        rust_cli = rust_cli.with_suffix(".exe")
    if not rust_cli.exists():
        raise RuntimeError(f"missing rust cli binary: {rust_cli}")
    return go_cli, rust_cli


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-JSON constant: {token}")


def _reject_dup_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {_safe_text(k)}")
        out[k] = v
    return out


MAX_JSON_DEPTH = 256


def _exceeds_nesting_depth(root: Any, limit: int = MAX_JSON_DEPTH) -> bool:
    stack: List[Tuple[Any, int]] = [(root, 0)]
    while stack:
        obj, depth = stack.pop()
        if isinstance(obj, dict):
            children = obj.values()
        elif isinstance(obj, (list, tuple, set)):
            children = obj
        else:
            continue
        if depth + 1 > limit:
            return True
        for val in children:
            stack.append((val, depth + 1))
    return False


def _parse_finite_json_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float: {_safe_text(token)}")
    return val


def _loads_strict_json(text: str, reject_overflow_float: bool = False) -> Any:
    parse_float = _parse_finite_json_float if reject_overflow_float else float
    parsed = json.loads(text, parse_constant=_reject_json_constant, parse_float=parse_float, object_pairs_hook=_reject_dup_json_keys)
    if _exceeds_nesting_depth(parsed):
        raise ValueError(f"JSON nesting exceeds max depth {MAX_JSON_DEPTH}")
    return parsed


def _decode_tool_json(tool_path: pathlib.Path, raw: bytes) -> Dict[str, Any]:
    try:
        out = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise RuntimeError(f"tool returned non-utf8: {tool_path}: {e}")
    try:
        return _loads_strict_json(out, reject_overflow_float=True)
    except (json.JSONDecodeError, ValueError, RecursionError) as e:
        raise RuntimeError(f"tool returned non-json: {tool_path}\n{_safe_repr(out[:200])}\n{e}")


def call_tool(tool_path: pathlib.Path, req: Dict[str, Any]) -> Dict[str, Any]:
    try:
        payload = (json.dumps(req, allow_nan=False) + "\n").encode("utf-8")
    except (TypeError, ValueError, RecursionError, UnicodeEncodeError) as e:
        raise RuntimeError(f"tool request encode failed: {tool_path}: {e}")
    try:
        p = subprocess.run(  # nosec B603
            [str(tool_path)],
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(os.environ),
        )
    except ValueError as e:
        raise RuntimeError(f"tool spawn failed: {tool_path}: {e}")
    if p.returncode != 0:
        stderr = p.stderr.decode("utf-8", errors="replace")
        raise RuntimeError(f"tool failed: {tool_path} rc={p.returncode} stderr={stderr}")
    return _decode_tool_json(tool_path, p.stdout)


def normalize_suite_ids_field(resp: Dict[str, Any]) -> Any:
    suite_ids = resp.get("suite_ids")
    if isinstance(suite_ids, str):
        try:
            return list(base64.b64decode(suite_ids, validate=True))
        except (binascii.Error, ValueError):
            return suite_ids
    return suite_ids


def load_fixtures() -> List[Dict[str, Any]]:
    fixtures = []
    for p in sorted(FIXTURES_DIR.glob("CV-*.json")):
        fixtures.append(json.loads(p.read_text(encoding="utf-8")))
    return fixtures


def sha3_256(payload: bytes) -> bytes:
    return hashlib.sha3_256(payload).digest()


def u16le(value: int) -> bytes:
    return int(value).to_bytes(2, "little", signed=False)


def u32le(value: int) -> bytes:
    return int(value).to_bytes(4, "little", signed=False)


def u64le(value: int) -> bytes:
    return int(value).to_bytes(8, "little", signed=False)


def encode_compact_size(value: int) -> bytes:
    value = int(value)
    if value < 0xFD:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xFD" + u16le(value)
    if value <= 0xFFFF_FFFF:
        return b"\xFE" + u32le(value)
    return b"\xFF" + u64le(value)


def _weight_tx_parts(core: bytes, witness: bytes, da_payload: bytes, *, tx_kind: int) -> Dict[str, Any]:
    full = b"".join([core, witness, encode_compact_size(len(da_payload)), da_payload])
    return {
        "core": core,
        "full": full,
        "base_size": len(core),
        "witness_size": len(witness),
        "da_size": len(encode_compact_size(len(da_payload))) + len(da_payload),
        "da_bytes": len(da_payload) if tx_kind != 0x00 else 0,
    }


def _txid(parts: Dict[str, Any]) -> bytes:
    return sha3_256(parts["core"])


def _wtxid(parts: Dict[str, Any]) -> bytes:
    return sha3_256(parts["full"])


def _merkle_root_tagged(ids: List[bytes], leaf_tag: int, node_tag: int) -> bytes:
    if not ids:
        raise ValueError("empty merkle tree")
    level = [sha3_256(bytes([leaf_tag]) + item) for item in ids]
    while len(level) > 1:
        nxt: List[bytes] = []
        idx = 0
        while idx < len(level):
            if idx == len(level) - 1:
                nxt.append(level[idx])
                idx += 1
                continue
            nxt.append(sha3_256(bytes([node_tag]) + level[idx] + level[idx + 1]))
            idx += 2
        level = nxt
    return level[0]


def _merkle_root_txids(txids: List[bytes]) -> bytes:
    return _merkle_root_tagged(txids, 0x00, 0x01)


def _witness_merkle_root_wtxids(wtxids: List[bytes]) -> bytes:
    ids = list(wtxids)
    ids[0] = b"\x00" * 32
    return _merkle_root_tagged(ids, 0x02, 0x03)


def _witness_commitment_hash(witness_root: bytes) -> bytes:
    return sha3_256(b"RUBIN-WITNESS/" + witness_root)


def _decode_hex_bytes(name: str, value: Any, expected_len: int) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be hex string")
    raw = value.removeprefix("0x").removeprefix("0X")
    out = bytes.fromhex(raw)
    if len(out) != expected_len:
        raise ValueError(f"{name} must be {expected_len} bytes")
    return out


def _p2pk_covenant_data() -> bytes:
    return bytes([0x01]) + (b"\x00" * 32)


def _coinbase_with_witness_commitment(height: int, non_coinbase: List[Dict[str, Any]]) -> Dict[str, Any]:
    witness_root = _witness_merkle_root_wtxids([b"\x00" * 32] + [_wtxid(tx) for tx in non_coinbase])
    commitment = _witness_commitment_hash(witness_root)
    outputs = b"".join([u64le(0), u16le(0x0002), encode_compact_size(len(commitment)), commitment])
    core = b"".join(
        [
            u32le(1),
            b"\x00",
            u64le(0),
            encode_compact_size(1),
            b"\x00" * 32,
            u32le(0xFFFF_FFFF),
            encode_compact_size(0),
            u32le(0xFFFF_FFFF),
            encode_compact_size(1),
            outputs,
            u32le(height),
        ]
    )
    return _weight_tx_parts(core, encode_compact_size(0), b"", tx_kind=0x00)


def _non_da_tx_with_outputs(tx_nonce: int, outputs: List[Tuple[int, int, bytes]], witness_items: Optional[List[Tuple[int, bytes, bytes]]] = None) -> Dict[str, Any]:
    encoded_outputs = bytearray()
    for value, covenant_type, covenant_data in outputs:
        encoded_outputs.extend(u64le(value))
        encoded_outputs.extend(u16le(covenant_type))
        encoded_outputs.extend(encode_compact_size(len(covenant_data)))
        encoded_outputs.extend(covenant_data)
    core = b"".join(
        [
            u32le(1),
            b"\x00",
            u64le(tx_nonce),
            encode_compact_size(1),
            b"\x00" * 32,
            u32le(0),
            encode_compact_size(0),
            u32le(0),
            encode_compact_size(len(outputs)),
            bytes(encoded_outputs),
            u32le(0),
        ]
    )
    witness = bytearray()
    witness_items = witness_items or []
    witness.extend(encode_compact_size(len(witness_items)))
    for suite_id, pubkey, signature in witness_items:
        witness.append(int(suite_id) & 0xFF)
        witness.extend(encode_compact_size(len(pubkey)))
        witness.extend(pubkey)
        witness.extend(encode_compact_size(len(signature)))
        witness.extend(signature)
    return _weight_tx_parts(core, bytes(witness), b"", tx_kind=0x00)


def _da_commit_tx(tx_nonce: int, da_id: bytes, payload_commitment: bytes, manifest: bytes) -> Dict[str, Any]:
    dummy_input = b"".join([b"\xA1" * 32, u32le(0), encode_compact_size(0), u32le(0)])
    outputs = b"".join([u64le(0), u16le(0x0103), encode_compact_size(32), payload_commitment])
    core = b"".join(
        [
            u32le(1),
            b"\x01",
            u64le(tx_nonce),
            encode_compact_size(1),
            dummy_input,
            encode_compact_size(1),
            outputs,
            u32le(0),
            da_id,
            u16le(1),
            b"\x42" * 32,
            u64le(1),
            b"\x10" * 32,
            b"\x11" * 32,
            b"\x12" * 32,
            b"\x01",
            encode_compact_size(4),
            b"BBBB",
        ]
    )
    return _weight_tx_parts(core, encode_compact_size(0), manifest, tx_kind=0x01)


def _da_chunk_tx(tx_nonce: int, da_id: bytes, payload: bytes) -> Dict[str, Any]:
    dummy_input = b"".join([b"\xA2" * 32, u32le(0), encode_compact_size(0), u32le(0)])
    core = b"".join(
        [
            u32le(1),
            b"\x02",
            u64le(tx_nonce),
            encode_compact_size(1),
            dummy_input,
            encode_compact_size(0),
            u32le(0),
            da_id,
            u16le(0),
            sha3_256(payload),
        ]
    )
    return _weight_tx_parts(core, encode_compact_size(0), payload, tx_kind=0x02)


def _da_fee_floor_policy_tx(scenario: Dict[str, Any]) -> Dict[str, Any]:
    kind = str(scenario.get("kind", ""))
    tx_nonce = int(scenario.get("tx_nonce", 1))
    if kind == "da_commit":
        manifest_len = int(scenario.get("manifest_len", 10))
        if manifest_len <= 0:
            raise ValueError("da_fee_floor da_commit requires positive manifest_len")
        fill = int(scenario.get("manifest_fill", 0x4D)) & 0xFF
        seed = int(scenario.get("da_id_fill", 0x53)) & 0xFF
        manifest = bytes([fill]) * manifest_len
        return _da_commit_tx(tx_nonce, bytes([seed]) * 32, sha3_256(manifest), manifest)
    if kind == "non_da":
        return _non_da_tx_with_outputs(tx_nonce, [(0, 0x0000, _p2pk_covenant_data())])
    raise ValueError(f"unsupported da_fee_floor scenario kind={kind!r}")


def _da_fee_floor_policy_utxos(v: Dict[str, Any]) -> List[Dict[str, Any]]:
    scenario = v.get("scenario")
    if not isinstance(scenario, dict):
        raise ValueError("da_fee_floor_policy requires scenario or explicit utxos")
    fee_problems: List[str] = []
    fee = exact_uint(scenario.get("fee", ABSENT), fee_problems, "da_fee_floor_policy scenario fee")
    if fee is None:
        raise ValueError(
            "da_fee_floor_policy scenario requires an exact unsigned fee: "
            + ("; ".join(fee_problems) or "missing")
        )
    if fee > MAX_U64:
        # This scenario fee funds the single UTXO the transaction spends, and
        # per-UTXO values stay u64 (RUB-1127 canonical_domain) even though the
        # derived fee is u128. Diagnose the out-of-domain scenario here rather
        # than emitting a UTXO both clients reject opaquely at decode.
        raise ValueError(
            "da_fee_floor_policy scenario fee exceeds the u64 UTXO value domain: "
            f"{fee}"
        )
    kind = str(scenario.get("kind", ""))
    if kind == "da_commit":
        prev_txid = "a1" * 32
    elif kind == "non_da":
        prev_txid = "00" * 32
    else:
        raise ValueError(f"unsupported da_fee_floor scenario kind={kind!r}")
    return [
        {
            "txid": prev_txid,
            "vout": 0,
            "value": fee,
            "covenant_type": 0,
            "covenant_data": "",
            "creation_height": 1,
            "created_by_coinbase": False,
        }
    ]


def _block_weight(parts: List[Dict[str, Any]]) -> int:
    return sum((4 * int(tx["base_size"])) + int(tx["witness_size"]) + int(tx["da_size"]) for tx in parts)


def _build_cv_weight_block_hex(vector: Dict[str, Any]) -> str:
    scenario = vector.get("scenario")
    if not isinstance(scenario, dict):
        raise ValueError("CV-WEIGHT block_basic_check requires scenario")
    prev_hash = _decode_hex_bytes("expected_prev_hash", vector.get("expected_prev_hash"), 32)
    target = _decode_hex_bytes("expected_target", vector.get("expected_target"), 32)
    height = int(vector.get("height", 1))
    nonce = int(scenario.get("nonce", 42))
    kind = str(scenario.get("kind", ""))

    if kind == "exact_weight_exceeded":
        large_count = int(scenario.get("large_payload_count", 259))
        large_len = int(scenario.get("large_payload_len", 65535))
        tail_len = int(scenario.get("tail_payload_len", 22784))
        outputs = [(0, 0x0002, bytes([0x41]) * large_len) for _ in range(large_count)]
        outputs.append((0, 0x0002, bytes([0x42]) * tail_len))
        heavyweight_tx = _non_da_tx_with_outputs(int(scenario.get("tx_nonce", 1)), outputs)
        pad_tx = _non_da_tx_with_outputs(
            int(scenario.get("pad_tx_nonce", 2)),
            [(1, 0x0000, _p2pk_covenant_data())],
            witness_items=[(0x00, b"", b"")],
        )
        txs = [heavyweight_tx, pad_tx]
        coinbase = _coinbase_with_witness_commitment(height, txs)
        all_txs = [coinbase] + txs
        if _block_weight(all_txs) != 68_000_001:
            raise ValueError("exact_weight_exceeded scenario did not reach MAX_BLOCK_WEIGHT+1")
    elif kind == "da_bytes_exceeded":
        payload_len = int(scenario.get("payload_len", 32_000_001))
        payload_fill = int(scenario.get("payload_fill", 0x55)) & 0xFF
        max_manifest = int(scenario.get("manifest_chunk_len", 65_536))
        if max_manifest <= 0 or payload_len <= 0:
            raise ValueError("da_bytes_exceeded requires positive payload_len and manifest_chunk_len")
        txs: List[Dict[str, Any]] = []
        remaining = payload_len
        tx_nonce = int(scenario.get("commit_nonce", 5))
        da_seed = int(scenario.get("da_id_fill", 0x53)) & 0xFF
        while remaining > 0:
            manifest_len = min(remaining, max_manifest)
            manifest = bytes([payload_fill]) * manifest_len
            da_id = bytes([da_seed]) * 31 + bytes([len(txs) & 0xFF])
            txs.append(_da_commit_tx(tx_nonce, da_id, sha3_256(manifest), manifest))
            remaining -= manifest_len
            tx_nonce += 1
        coinbase = _coinbase_with_witness_commitment(height, txs)
        all_txs = [coinbase] + txs
        if sum(int(tx["da_bytes"]) for tx in all_txs) != 32_000_001:
            raise ValueError("da_bytes_exceeded scenario did not reach MAX_DA_BYTES_PER_BLOCK+1")
    else:
        raise ValueError(f"unsupported CV-WEIGHT scenario kind={kind!r}")

    merkle_root = _merkle_root_txids([_txid(tx) for tx in all_txs])
    header = b"".join([u32le(1), prev_hash, merkle_root, u64le(1), target, u64le(nonce)])
    block = b"".join([header, encode_compact_size(len(all_txs))] + [tx["full"] for tx in all_txs])
    return block.hex()


def as_int(x: Any) -> int:
    if x is None:
        return 0
    try:
        return int(x)
    except (ValueError, TypeError):
        return 0


CANONICAL_DECIMAL = re.compile(r"^(0|[1-9][0-9]*)\Z")
MAX_U64 = (1 << 64) - 1
MAX_U128 = (1 << 128) - 1
MAX_U128_DIGITS = len(str(MAX_U128))

# Sentinel separating an ABSENT key from a PRESENT JSON null. Read an optional
# field as `d.get(key, ABSENT)`: absence keeps its optional semantics, while a
# null reaching `exact_uint` is a value-position null and fails the gate.
ABSENT = object()


def _safe_text(val: str) -> str:
    try:
        val.encode("utf-8")
        return val
    except UnicodeEncodeError:
        return val.encode("ascii", "backslashreplace").decode("ascii")


def _safe_stream_text(val: str, stream: Any = None) -> str:
    text = _safe_text(val)
    enc = getattr(sys.stdout if stream is None else stream, "encoding", None) or "utf-8"
    try:
        text.encode(enc)
        return text
    except UnicodeEncodeError:
        return text.encode(enc, "backslashreplace").decode(enc)
    except LookupError:
        return text.encode("ascii", "backslashreplace").decode("ascii")


def _safe_repr(val: Any) -> str:
    if _exceeds_nesting_depth(val):
        return f"<{type(val).__name__}>"
    try:
        return _safe_text(repr(val))
    except (ValueError, RecursionError):
        return f"<int bit_length={val.bit_length()}>" if type(val) is int else f"<{type(val).__name__}>"


def _parse_u128_decimal(value: str) -> Optional[int]:
    if len(value) > MAX_U128_DIGITS:
        return None
    parsed = int(value)
    return parsed if parsed <= MAX_U128 else None


def _exact_uint_int(value: int, problems: List[str], ctx: str) -> Optional[int]:
    if value < 0 or value > MAX_U64:
        problems.append(f"{ctx}: legacy numeric token out of u64 range: {_safe_repr(value)}")
        return None
    return value


def _exact_uint_str(value: str, problems: List[str], ctx: str) -> Optional[int]:
    if not CANONICAL_DECIMAL.match(value):
        problems.append(f"{ctx}: not a canonical unsigned decimal value: {_safe_repr(value)}")
        return None
    parsed = _parse_u128_decimal(value)
    if parsed is None:
        problems.append(f"{ctx}: value exceeds u128: {value}")
        return None
    return parsed


def exact_uint(value: Any, problems: List[str], ctx: str) -> Optional[int]:
    """Read a widened (u128-domain) value exactly, or record a problem.

    Accepts the canonical decimal string form ("0" or [1-9][0-9]*, through
    u128) and a legacy JSON integer token bounded to u64 — the same reader
    contract both clients implement. Unlike `as_int`, a malformed token is
    never silently coerced to 0: a fee that cannot be read exactly must fail
    the gate rather than compare equal to another unreadable fee.

    A JSON null is a malformed token, not a missing one: both clients reject
    null in a value position, so an authored or emitted null records a problem
    here instead of returning a bare None that a caller's `or 0` or `is None:
    continue` would silently swallow. Only the `ABSENT` sentinel returns None
    without a problem.
    """
    if value is ABSENT:
        return None
    if value is None:
        problems.append(f"{ctx}: null is not a value in a widened (u128) position")
        return None
    if isinstance(value, bool):
        problems.append(f"{ctx}: expected an unsigned integer, got bool")
        return None
    if isinstance(value, int):
        return _exact_uint_int(value, problems, ctx)
    if isinstance(value, str):
        return _exact_uint_str(value, problems, ctx)
    problems.append(f"{ctx}: not a canonical unsigned decimal value: {_safe_repr(value)}")
    return None


def canonical_uint128_output(value: Any, problems: List[str], ctx: str) -> Optional[int]:
    """Read one required client u128 output in its canonical JSON form."""
    if value is ABSENT:
        problems.append(f"{ctx}: missing canonical decimal string")
        return None
    if not isinstance(value, str):
        problems.append(f"{ctx}: expected canonical decimal string, got {_safe_repr(value)}")
        return None
    return exact_uint(value, problems, ctx)


def as_sorted_ints(values: Any) -> List[int]:
    if not isinstance(values, list):
        return []
    out: List[int] = []
    for v in values:
        out.append(int(v))
    return sorted(out)


def check_expect(problems: List[str], prefix: str, got: Any, expected: Any, field: str) -> None:
    if expected != got:
        problems.append(f"{prefix}: {field} expected={expected} got={got}")


def parse_hex_uint(value: Any) -> int:
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        raise ValueError("expected integer or hex string")
    text = value.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if text == "":
        return 0
    return int(text, 16)


MAX_U256 = (1 << 256) - 1


def parse_hex_u256_for_conformance(value: Any) -> tuple[Optional[int], Optional[str]]:
    if not isinstance(value, str):
        return None, "bad target"
    text = value.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if text == "":
        return None, "bad target"
    if len(text) % 2 == 1:
        text = "0" + text
    if len(text) > 64:
        return None, "bad target"
    try:
        return int(text, 16), None
    except ValueError:
        return None, "bad target"


def parse_hex_bytes(value: Any) -> bytes:
    if not isinstance(value, str):
        raise ValueError("expected hex string")
    text = value.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if len(text) % 2 == 1:
        text = "0" + text
    return bytes.fromhex(text)


def materialize_tx_hex(
    v: Dict[str, Any],
    vectors_by_id: Optional[Dict[str, Dict[str, Any]]] = None,
    seen_ids: Optional[Set[str]] = None,
) -> str:
    tx_hex = v.get("tx_hex")
    if isinstance(tx_hex, str) and tx_hex.strip() != "":
        return tx_hex.strip()

    scenario = v.get("scenario")
    if isinstance(scenario, dict) and v.get("op") == "da_fee_floor_policy":
        return _da_fee_floor_policy_tx(scenario)["full"].hex()

    tx_hex_from = v.get("tx_hex_from")
    if isinstance(tx_hex_from, str) and tx_hex_from.strip() != "":
        if vectors_by_id is None:
            raise ValueError("tx_hex_from requires vectors_by_id context")
        ref_id = tx_hex_from.strip()
        ref = vectors_by_id.get(ref_id)
        if not isinstance(ref, dict):
            raise ValueError(f"tx_hex_from reference not found: {ref_id}")
        seen = set(seen_ids or set())
        if ref_id in seen:
            raise ValueError(f"tx_hex_from recursion detected at {ref_id}")
        seen.add(ref_id)
        base_hex = materialize_tx_hex(ref, vectors_by_id=vectors_by_id, seen_ids=seen)
        base = bytearray(bytes.fromhex(base_hex))
        muts = v.get("tx_hex_mutations", [])
        if muts is None:
            muts = []
        if not isinstance(muts, list):
            raise ValueError("tx_hex_mutations must be a list")
        for m in muts:
            if not isinstance(m, dict):
                raise ValueError("tx_hex_mutations entries must be objects")
            offset = m.get("offset")
            b = m.get("byte")
            if not isinstance(offset, int):
                raise ValueError("tx_hex_mutations.offset must be int")
            if not isinstance(b, str):
                raise ValueError("tx_hex_mutations.byte must be hex string")
            hb = b.strip().lower()
            if hb.startswith("0x"):
                hb = hb[2:]
            if len(hb) != 2:
                raise ValueError("tx_hex_mutations.byte must encode exactly one byte")
            if offset < 0 or offset >= len(base):
                raise ValueError(
                    f"tx_hex_mutations.offset out of range: {offset} (len={len(base)})"
                )
            base[offset] = int(hb, 16)
        return base.hex()

    parts = v.get("tx_hex_parts")
    if not isinstance(parts, list) or len(parts) == 0:
        raise ValueError("missing tx_hex (or tx_hex_parts or tx_hex_from)")

    out: List[str] = []
    for p in parts:
        if isinstance(p, str):
            out.append(p.strip())
            continue
        if isinstance(p, dict):
            repeat_byte = p.get("repeat_byte")
            count = p.get("count")
            if not isinstance(repeat_byte, str) or not isinstance(count, int):
                raise ValueError("tx_hex_parts dict must have repeat_byte (string) and count (int)")
            b = repeat_byte.strip().lower()
            if b.startswith("0x"):
                b = b[2:]
            if len(b) != 2:
                raise ValueError("repeat_byte must be exactly 1 byte hex (2 chars)")
            int(b, 16)  # validate
            if count < 0:
                raise ValueError("repeat_byte count must be non-negative")
            out.append(b * count)
            continue
        raise ValueError("tx_hex_parts entries must be strings or dict repeat blocks")

    return "".join(out)


def validate_local_vector(gate: str, v: Dict[str, Any]) -> List[str]:
    op = v.get("op")
    vid = v.get("id", "?")
    prefix = f"{gate}/{vid}"
    problems: List[str] = []

    if op == "compact_collision_fallback":
        missing = as_sorted_ints(v.get("missing_indices", []))
        getblocktxn_ok = bool(v.get("getblocktxn_ok", True))
        request_getblocktxn = len(missing) > 0
        request_full_block = request_getblocktxn and not getblocktxn_ok
        penalize_peer = False

        if "expect_request_getblocktxn" in v:
            check_expect(
                problems,
                prefix,
                request_getblocktxn,
                bool(v["expect_request_getblocktxn"]),
                "request_getblocktxn",
            )
        if "expect_request_full_block" in v:
            check_expect(
                problems,
                prefix,
                request_full_block,
                bool(v["expect_request_full_block"]),
                "request_full_block",
            )
        if "expect_penalize_peer" in v:
            check_expect(
                problems,
                prefix,
                penalize_peer,
                bool(v["expect_penalize_peer"]),
                "penalize_peer",
            )
        return problems

    if op == "compact_witness_roundtrip":
        suite_id = int(v.get("suite_id", 0x01))
        pub_len = int(v.get("pubkey_length", 0))
        sig_len = int(v.get("sig_length", 0))

        def enc_compact_size(n: int) -> bytes:
            if n < 0xFD:
                return bytes([n])
            if n <= 0xFFFF:
                return bytes([0xFD, n & 0xFF, (n >> 8) & 0xFF])
            if n <= 0xFFFFFFFF:
                return bytes(
                    [
                        0xFE,
                        n & 0xFF,
                        (n >> 8) & 0xFF,
                        (n >> 16) & 0xFF,
                        (n >> 24) & 0xFF,
                    ]
                )
            out = [0xFF]
            for i in range(8):
                out.append((n >> (8 * i)) & 0xFF)
            return bytes(out)

        wire = bytearray()
        wire.append(suite_id & 0xFF)
        wire.extend(enc_compact_size(pub_len))
        wire.extend(bytes([0x11]) * pub_len)
        wire.extend(enc_compact_size(sig_len))
        wire.extend(bytes([0x22]) * sig_len)

        # Decode immediately and compare structural equality (round-trip).
        off = 0

        def dec_compact_size(buf: bytes, o: int) -> Tuple[int, int]:
            pfx = buf[o]
            if pfx < 0xFD:
                return pfx, o + 1
            if pfx == 0xFD:
                return (buf[o + 1] | (buf[o + 2] << 8)), o + 3
            if pfx == 0xFE:
                return (
                    buf[o + 1]
                    | (buf[o + 2] << 8)
                    | (buf[o + 3] << 16)
                    | (buf[o + 4] << 24),
                    o + 5,
                )
            n = 0
            for i in range(8):
                n |= buf[o + 1 + i] << (8 * i)
            return n, o + 9

        suite2 = wire[off]
        off += 1
        pub2, off = dec_compact_size(wire, off)
        pub_bytes = wire[off : off + pub2]
        off += pub2
        sig2, off = dec_compact_size(wire, off)
        sig_bytes = wire[off : off + sig2]
        off += sig2
        roundtrip_ok = (
            suite2 == suite_id
            and pub2 == pub_len
            and sig2 == sig_len
            and len(pub_bytes) == pub_len
            and len(sig_bytes) == sig_len
            and off == len(wire)
        )

        if "expect_roundtrip_ok" in v:
            check_expect(
                problems,
                prefix,
                roundtrip_ok,
                bool(v["expect_roundtrip_ok"]),
                "roundtrip_ok",
            )
        if "expect_wire_bytes" in v:
            check_expect(problems, prefix, len(wire), int(v["expect_wire_bytes"]), "wire_bytes")
        return problems

    if op == "compact_batch_verify":
        batch_size = int(v.get("batch_size", 64))
        invalid = as_sorted_ints(v.get("invalid_indices", []))
        for idx in invalid:
            if idx < 0 or idx >= batch_size:
                problems.append(f"{prefix}: invalid index out of range ({idx}) for batch_size={batch_size}")
                return problems

        batch_ok = len(invalid) == 0
        fallback_used = not batch_ok

        if "expect_batch_ok" in v:
            check_expect(problems, prefix, batch_ok, bool(v["expect_batch_ok"]), "batch_ok")
        if "expect_fallback" in v:
            check_expect(problems, prefix, fallback_used, bool(v["expect_fallback"]), "fallback")
        if "expect_invalid_indices" in v:
            check_expect(
                problems,
                prefix,
                invalid,
                as_sorted_ints(v["expect_invalid_indices"]),
                "invalid_indices",
            )
        return problems

    if op == "compact_prefill_roundtrip":
        tx_count = int(v["tx_count"])
        prefilled = set(as_sorted_ints(v.get("prefilled_indices", [])))
        mempool = set(as_sorted_ints(v.get("mempool_indices", [])))
        blocktxn = as_sorted_ints(v.get("blocktxn_indices", []))

        all_indices = set(range(tx_count))
        shortid_indices = sorted(all_indices - prefilled)
        missing = sorted([i for i in shortid_indices if i not in mempool])
        request_getblocktxn = len(missing) > 0

        reconstructed = False
        if not request_getblocktxn:
            reconstructed = True
        elif blocktxn == missing:
            reconstructed = True

        request_full_block = request_getblocktxn and not reconstructed

        if "expect_missing_indices" in v:
            check_expect(
                problems,
                prefix,
                missing,
                as_sorted_ints(v["expect_missing_indices"]),
                "missing_indices",
            )
        if "expect_reconstructed" in v:
            check_expect(problems, prefix, reconstructed, bool(v["expect_reconstructed"]), "reconstructed")
        if "expect_request_full_block" in v:
            check_expect(
                problems,
                prefix,
                request_full_block,
                bool(v["expect_request_full_block"]),
                "request_full_block",
            )
        return problems

    if op == "compact_state_machine":
        chunk_count = int(v["chunk_count"])
        ttl_cfg = int(v.get("ttl_blocks", COMPACT_DEFAULTS["DA_ORPHAN_TTL_BLOCKS"]))
        chunks = set(as_sorted_ints(v.get("initial_chunks", [])))
        commit_seen = bool(v.get("initial_commit_seen", False))
        state = "C" if (commit_seen and len(chunks) == chunk_count) else ("B" if commit_seen else "A")
        pinned = state == "C"
        ttl = ttl_cfg if state in ("A", "B") else 0
        ttl_reset_count = 0
        evicted = False
        checkblock_results: List[bool] = []

        for e in v.get("events", []):
            et = e.get("type")
            if et == "chunk":
                idx = int(e.get("index", -1))
                if 0 <= idx < chunk_count and state != "EVICTED":
                    chunks.add(idx)
                if commit_seen and len(chunks) == chunk_count:
                    state = "C"
                    pinned = True
            elif et == "commit":
                if state != "EVICTED":
                    if state == "A":
                        ttl = ttl_cfg
                        ttl_reset_count += 1
                    commit_seen = True
                    if len(chunks) == chunk_count:
                        state = "C"
                        pinned = True
                    else:
                        state = "B"
                        pinned = False
            elif et == "tick":
                if state in ("A", "B"):
                    ttl -= int(e.get("blocks", 1))
                    if ttl <= 0:
                        state = "EVICTED"
                        evicted = True
                        commit_seen = False
                        chunks.clear()
                        pinned = False
                        ttl = 0
            elif et == "checkblock":
                checkblock_results.append(commit_seen and len(chunks) == chunk_count)
            else:
                problems.append(f"{prefix}: unknown state-machine event type={et}")
                return problems

        if "expect_final_state" in v:
            check_expect(problems, prefix, state, v["expect_final_state"], "final_state")
        if "expect_evicted" in v:
            check_expect(problems, prefix, evicted, bool(v["expect_evicted"]), "evicted")
        if "expect_pinned" in v:
            check_expect(problems, prefix, pinned, bool(v["expect_pinned"]), "pinned")
        if "expect_ttl" in v:
            check_expect(problems, prefix, ttl, int(v["expect_ttl"]), "ttl")
        if "expect_ttl_reset_count" in v:
            check_expect(problems, prefix, ttl_reset_count, int(v["expect_ttl_reset_count"]), "ttl_reset_count")
        if "expect_checkblock_results" in v:
            expected = [bool(x) for x in v["expect_checkblock_results"]]
            check_expect(problems, prefix, checkblock_results, expected, "checkblock_results")
        return problems

    if op == "compact_orphan_limits":
        per_peer_limit = int(v.get("per_peer_limit", COMPACT_DEFAULTS["DA_ORPHAN_POOL_PER_PEER_MAX"]))
        per_da_id_limit = int(v.get("per_da_id_limit", COMPACT_DEFAULTS["DA_ORPHAN_POOL_PER_DA_ID_MAX"]))
        global_limit = int(v.get("global_limit", COMPACT_DEFAULTS["DA_ORPHAN_POOL_SIZE"]))
        current_peer = int(v.get("current_peer_bytes", 0))
        current_da_id = int(v.get("current_da_id_bytes", 0))
        current_global = int(v.get("current_global_bytes", 0))
        incoming = int(v.get("incoming_chunk_bytes", 0))

        admit = (
            current_peer + incoming <= per_peer_limit
            and current_da_id + incoming <= per_da_id_limit
            and current_global + incoming <= global_limit
        )
        if "expect_admit" in v:
            check_expect(problems, prefix, admit, bool(v["expect_admit"]), "admit")
        return problems

    if op == "compact_orphan_storm":
        global_limit = int(v.get("global_limit", COMPACT_DEFAULTS["DA_ORPHAN_POOL_SIZE"]))
        current_global = int(v.get("current_global_bytes", 0))
        incoming_chunk = int(v.get("incoming_chunk_bytes", 0))
        storm_trigger_pct = float(v.get("storm_trigger_pct", 90.0))

        fill_pct = 0.0 if global_limit <= 0 else (100.0 * current_global / global_limit)
        storm_mode = fill_pct > storm_trigger_pct
        admit = current_global + incoming_chunk <= global_limit

        if "expect_fill_pct" in v:
            expected = float(v["expect_fill_pct"])
            if abs(fill_pct - expected) > 1e-9:
                problems.append(f"{prefix}: fill_pct expected={expected} got={fill_pct}")
        if "expect_storm_mode" in v:
            check_expect(problems, prefix, storm_mode, bool(v["expect_storm_mode"]), "storm_mode")
        if "expect_admit" in v:
            check_expect(problems, prefix, admit, bool(v["expect_admit"]), "admit")
        return problems

    if op == "compact_chunk_count_cap":
        max_count = int(
            v.get(
                "max_da_chunk_count",
                COMPACT_DEFAULTS["MAX_DA_BYTES_PER_BLOCK"] // COMPACT_DEFAULTS["CHUNK_BYTES"],
            )
        )
        chunk_count = int(v.get("chunk_count", 0))
        ok = 0 <= chunk_count <= max_count
        expected_ok = bool(v.get("expect_ok", True))
        check_expect(problems, prefix, ok, expected_ok, "ok")
        if not ok and "expect_err" in v:
            check_expect(problems, prefix, "TX_ERR_PARSE", v["expect_err"], "err")
        return problems

    if op == "compact_sendcmpct_modes":
        def compute_mode(payload: Dict[str, Any]) -> int:
            in_ibd = bool(payload.get("in_ibd", False))
            warmup_done = bool(payload.get("warmup_done", False))
            miss_rate_pct = float(payload.get("miss_rate_pct", 0.0))
            miss_blocks = int(payload.get("miss_rate_blocks", 0))

            if in_ibd:
                return 0
            if miss_rate_pct > 10.0 and miss_blocks >= 5:
                return 0
            if warmup_done and miss_rate_pct <= 0.5:
                return 2
            if warmup_done:
                return 1
            return 0

        if isinstance(v.get("phases"), list):
            phases = v["phases"]
            modes = [compute_mode(p if isinstance(p, dict) else {}) for p in phases]
            if "expect_modes" in v:
                check_expect(
                    problems,
                    prefix,
                    modes,
                    [int(x) for x in v["expect_modes"]],
                    "modes",
                )
        else:
            mode = compute_mode(v)
            if "expect_mode" in v:
                check_expect(problems, prefix, mode, int(v["expect_mode"]), "mode")
        return problems

    if op == "compact_peer_quality":
        score = int(v.get("start_score", 50))
        grace = bool(v.get("grace_period_active", False))
        events = v.get("events", [])
        deltas = {
            "reconstruct_no_getblocktxn": 2,
            "getblocktxn_first_try": 1,
            "prefetch_completed": 1,
            "incomplete_set": -5,
            "getblocktxn_required": -3,
            "full_block_required": -10,
            "prefetch_cap_exceeded": -2,
        }

        for ev in events:
            if ev not in deltas:
                problems.append(f"{prefix}: unknown peer-quality event={ev}")
                return problems
            delta = deltas[ev]
            if grace and delta < 0:
                delta = int(delta / 2)  # penalty halved, rounded toward zero
            score = max(0, min(100, score + delta))

        elapsed_blocks = int(v.get("elapsed_blocks", 0))
        for _ in range(elapsed_blocks // 144):
            if score > 50:
                score -= 1
            elif score < 50:
                score += 1

        if score >= 75:
            mode = 2
        elif score >= 40:
            mode = 1
        else:
            mode = 0

        if "expect_score" in v:
            check_expect(problems, prefix, score, int(v["expect_score"]), "score")
        if "expect_mode" in v:
            check_expect(problems, prefix, mode, int(v["expect_mode"]), "mode")
        return problems

    if op == "compact_prefetch_caps":
        per_peer_bps = int(v.get("per_peer_bps", COMPACT_DEFAULTS["PREFETCH_BYTES_PER_SEC"]))
        global_bps = int(v.get("global_bps", COMPACT_DEFAULTS["PREFETCH_GLOBAL_BPS"]))
        streams = [int(x) for x in v.get("peer_streams_bps", [])]
        if not streams:
            per_peer = int(v.get("peer_stream_bps", 0))
            active = int(v.get("active_sets", 1))
            streams = [per_peer for _ in range(active)]

        peer_exceeded = any(s > per_peer_bps for s in streams)
        global_exceeded = sum(streams) > global_bps
        quality_penalty = peer_exceeded or global_exceeded
        disconnect = False

        if "expect_peer_exceeded" in v:
            check_expect(problems, prefix, peer_exceeded, bool(v["expect_peer_exceeded"]), "peer_exceeded")
        if "expect_global_exceeded" in v:
            check_expect(
                problems,
                prefix,
                global_exceeded,
                bool(v["expect_global_exceeded"]),
                "global_exceeded",
            )
        if "expect_quality_penalty" in v:
            check_expect(
                problems,
                prefix,
                quality_penalty,
                bool(v["expect_quality_penalty"]),
                "quality_penalty",
            )
        if "expect_disconnect" in v:
            check_expect(problems, prefix, disconnect, bool(v["expect_disconnect"]), "disconnect")
        return problems

    if op == "compact_telemetry_rate":
        completed = int(v.get("completed_sets", 0))
        total = int(v.get("total_sets", 0))
        if total < 0 or completed < 0 or completed > total:
            problems.append(f"{prefix}: invalid completed/total values")
            return problems
        rate = 1.0 if total == 0 else (completed / total)
        if "expect_rate" in v:
            expected = float(v["expect_rate"])
            if abs(rate - expected) > 1e-9:
                problems.append(f"{prefix}: rate expected={expected} got={rate}")
        return problems

    if op == "compact_telemetry_fields":
        telemetry = v.get("telemetry", {})
        if not isinstance(telemetry, dict):
            problems.append(f"{prefix}: telemetry must be object")
            return problems
        required = [
            "shortid_collision_count",
            "shortid_collision_blocks",
            "shortid_collision_peers",
            "da_mempool_fill_pct",
            "orphan_pool_fill_pct",
            "miss_rate_bytes_L1",
            "miss_rate_bytes_DA",
            "partial_set_count",
            "partial_set_age_p95",
            "recovery_success_rate",
            "prefetch_latency_ms",
            "peer_quality_score",
        ]
        missing = sorted([k for k in required if k not in telemetry])
        if "expect_missing_fields" in v:
            check_expect(
                problems,
                prefix,
                missing,
                sorted([str(x) for x in v["expect_missing_fields"]]),
                "missing_fields",
            )
        if "expect_ok" in v:
            check_expect(problems, prefix, len(missing) == 0, bool(v["expect_ok"]), "ok")
        return problems

    if op == "compact_grace_period":
        grace_period_blocks = int(v.get("grace_period_blocks", 1440))
        elapsed_blocks = int(v.get("elapsed_blocks", 0))
        grace_active = elapsed_blocks < grace_period_blocks
        score = int(v.get("start_score", 50))
        events = [str(e) for e in v.get("events", [])]
        deltas = {
            "reconstruct_no_getblocktxn": 2,
            "getblocktxn_first_try": 1,
            "prefetch_completed": 1,
            "incomplete_set": -5,
            "getblocktxn_required": -3,
            "full_block_required": -10,
            "prefetch_cap_exceeded": -2,
        }
        for ev in events:
            if ev not in deltas:
                problems.append(f"{prefix}: unknown grace event={ev}")
                return problems
            delta = deltas[ev]
            if grace_active and delta < 0:
                delta = int(delta / 2)
            score = max(0, min(100, score + delta))
        disconnect = (score < 5) and (not grace_active)
        if "expect_grace_active" in v:
            check_expect(problems, prefix, grace_active, bool(v["expect_grace_active"]), "grace_active")
        if "expect_score" in v:
            check_expect(problems, prefix, score, int(v["expect_score"]), "score")
        if "expect_disconnect" in v:
            check_expect(problems, prefix, disconnect, bool(v["expect_disconnect"]), "disconnect")
        if "expect_ok" in v:
            check_expect(problems, prefix, True, bool(v["expect_ok"]), "ok")
        return problems

    if op == "compact_eviction_tiebreak":
        entries = v.get("entries", [])
        if not isinstance(entries, list) or len(entries) == 0:
            problems.append(f"{prefix}: entries must be non-empty array")
            return problems

        normalized: List[Tuple[str, Fraction, int]] = []
        for entry in entries:
            if not isinstance(entry, dict):
                problems.append(f"{prefix}: entry must be object")
                return problems
            da_id = str(entry.get("da_id", ""))
            fee = exact_uint(entry.get("fee", 0), problems, f"{prefix}: entry fee")
            if fee is None:
                return problems
            wire_bytes = int(entry.get("wire_bytes", 0))
            received_time = int(entry.get("received_time", 0))
            if da_id == "" or wire_bytes <= 0:
                problems.append(f"{prefix}: invalid da_id/wire_bytes")
                return problems
            normalized.append((da_id, Fraction(fee, wire_bytes), received_time))

        order = [x[0] for x in sorted(normalized, key=lambda x: (x[1], x[2], x[0]))]
        if "expect_evict_order" in v:
            check_expect(
                problems,
                prefix,
                order,
                [str(x) for x in v["expect_evict_order"]],
                "evict_order",
            )
        if "expect_ok" in v:
            check_expect(problems, prefix, True, bool(v["expect_ok"]), "ok")
        return problems

    if op == "compact_a_to_b_retention":
        chunk_count = int(v.get("chunk_count", 0))
        initial_chunks = sorted(set(as_sorted_ints(v.get("initial_chunks", []))))
        commit_arrives = bool(v.get("commit_arrives", True))
        if chunk_count <= 0:
            problems.append(f"{prefix}: chunk_count must be > 0")
            return problems

        retained_chunks = list(initial_chunks)
        missing_chunks = [i for i in range(chunk_count) if i not in set(retained_chunks)]
        state = "A"
        if commit_arrives:
            state = "C" if len(missing_chunks) == 0 else "B"
        prefetch_targets = missing_chunks if state == "B" else []
        discarded_chunks: List[int] = []

        if "expect_state" in v:
            check_expect(problems, prefix, state, str(v["expect_state"]), "state")
        if "expect_retained_chunks" in v:
            check_expect(
                problems,
                prefix,
                retained_chunks,
                sorted(set(as_sorted_ints(v["expect_retained_chunks"]))),
                "retained_chunks",
            )
        if "expect_missing_chunks" in v:
            check_expect(
                problems,
                prefix,
                missing_chunks,
                sorted(set(as_sorted_ints(v["expect_missing_chunks"]))),
                "missing_chunks",
            )
        if "expect_prefetch_targets" in v:
            check_expect(
                problems,
                prefix,
                prefetch_targets,
                sorted(set(as_sorted_ints(v["expect_prefetch_targets"]))),
                "prefetch_targets",
            )
        if "expect_discarded_chunks" in v:
            check_expect(
                problems,
                prefix,
                discarded_chunks,
                sorted(set(as_sorted_ints(v["expect_discarded_chunks"]))),
                "discarded_chunks",
            )
        if "expect_ok" in v:
            check_expect(problems, prefix, True, bool(v["expect_ok"]), "ok")
        return problems

    if op == "compact_duplicate_commit":
        target_da_id = str(v.get("da_id", ""))
        commits = v.get("commits", [])
        if not isinstance(commits, list) or len(commits) == 0:
            problems.append(f"{prefix}: commits must be non-empty array")
            return problems

        first_seen_peer = None
        duplicates_dropped = 0
        penalized_peers: List[str] = []
        for c in commits:
            if not isinstance(c, dict):
                problems.append(f"{prefix}: commit entry must be object")
                return problems
            da_id = str(c.get("da_id", ""))
            peer = str(c.get("peer", ""))
            if da_id == "" or peer == "":
                problems.append(f"{prefix}: invalid duplicate-commit entry")
                return problems
            if target_da_id == "":
                target_da_id = da_id
            if da_id != target_da_id:
                continue
            if first_seen_peer is None:
                first_seen_peer = peer
            else:
                duplicates_dropped += 1
                penalized_peers.append(peer)

        replaced = False
        if "expect_retained_peer" in v:
            check_expect(problems, prefix, first_seen_peer, str(v["expect_retained_peer"]), "retained_peer")
        if "expect_duplicates_dropped" in v:
            check_expect(
                problems,
                prefix,
                duplicates_dropped,
                int(v["expect_duplicates_dropped"]),
                "duplicates_dropped",
            )
        if "expect_penalized_peers" in v:
            check_expect(
                problems,
                prefix,
                sorted(penalized_peers),
                sorted([str(x) for x in v["expect_penalized_peers"]]),
                "penalized_peers",
            )
        if "expect_replaced" in v:
            check_expect(problems, prefix, replaced, bool(v["expect_replaced"]), "replaced")
        if "expect_ok" in v:
            check_expect(problems, prefix, True, bool(v["expect_ok"]), "ok")
        return problems

    if op == "compact_total_fee":
        commit_fee = int(v.get("commit_fee", 0))
        chunk_fees = [int(x) for x in v.get("chunk_fees", [])]
        total_fee = commit_fee + sum(chunk_fees)
        if "expect_total_fee" in v:
            check_expect(problems, prefix, total_fee, int(v["expect_total_fee"]), "total_fee")
        if "expect_ok" in v:
            check_expect(problems, prefix, True, bool(v["expect_ok"]), "ok")
        return problems

    if op == "compact_pinned_accounting":
        current_payload = int(v.get("current_pinned_payload_bytes", 0))
        incoming_payload = int(v.get("incoming_payload_bytes", 0))
        commit_overhead = int(v.get("incoming_commit_overhead_bytes", 0))
        cap = int(v.get("cap_bytes", 96_000_000))

        counted_bytes = current_payload + incoming_payload
        admit = counted_bytes <= cap
        ignored_overhead = commit_overhead

        if "expect_counted_bytes" in v:
            check_expect(problems, prefix, counted_bytes, int(v["expect_counted_bytes"]), "counted_bytes")
        if "expect_admit" in v:
            check_expect(problems, prefix, admit, bool(v["expect_admit"]), "admit")
        if "expect_ignored_overhead_bytes" in v:
            check_expect(
                problems,
                prefix,
                ignored_overhead,
                int(v["expect_ignored_overhead_bytes"]),
                "ignored_overhead_bytes",
            )
        if "expect_ok" in v:
            check_expect(problems, prefix, True, bool(v["expect_ok"]), "ok")
        return problems

    if op == "compact_storm_commit_bearing":
        contains_commit = bool(v.get("contains_commit", False))
        contains_chunk_for_known_commit = bool(v.get("contains_chunk_for_known_commit", False))
        contains_block_with_commit = bool(v.get("contains_block_with_commit", False))
        fill_pct = float(v.get("orphan_pool_fill_pct", 0.0))
        trigger_pct = float(v.get("storm_trigger_pct", 90.0))

        commit_bearing = (
            contains_commit or contains_chunk_for_known_commit or contains_block_with_commit
        )
        storm_mode = fill_pct > trigger_pct
        prioritize = (not storm_mode) or commit_bearing

        if "expect_storm_mode" in v:
            check_expect(problems, prefix, storm_mode, bool(v["expect_storm_mode"]), "storm_mode")
        if "expect_commit_bearing" in v:
            check_expect(
                problems,
                prefix,
                commit_bearing,
                bool(v["expect_commit_bearing"]),
                "commit_bearing",
            )
        if "expect_prioritize" in v:
            check_expect(problems, prefix, prioritize, bool(v["expect_prioritize"]), "prioritize")
        if "expect_ok" in v:
            check_expect(problems, prefix, True, bool(v["expect_ok"]), "ok")
        return problems

    if op == "vault_policy_rules":
        owner_lock_id = str(v.get("owner_lock_id", "owner"))
        vault_input_count = int(v.get("vault_input_count", 0))
        non_vault_lock_ids = [str(x) for x in v.get("non_vault_lock_ids", [])]
        has_owner_auth = bool(v.get("has_owner_auth", owner_lock_id in non_vault_lock_ids))
        sum_out = int(v.get("sum_out", 0))
        sum_in_vault = int(v.get("sum_in_vault", 0))
        slots = int(v.get("slots", 0))
        key_count = int(v.get("key_count", 0))
        sig_threshold_ok = bool(v.get("sig_threshold_ok", True))

        sentinel_suite_id = int(v.get("sentinel_suite_id", 0))
        sentinel_pubkey_len = int(v.get("sentinel_pubkey_len", 0))
        sentinel_sig_len = int(v.get("sentinel_sig_len", 0))
        sentinel_verify_called = bool(v.get("sentinel_verify_called", False))
        sentinel_ok = (
            sentinel_suite_id == 0
            and sentinel_pubkey_len == 0
            and sentinel_sig_len == 0
            and not sentinel_verify_called
        )

        whitelist = [str(x) for x in v.get("whitelist", [])]
        whitelist_ok = whitelist == sorted(whitelist) and len(set(whitelist)) == len(whitelist)
        owner_destination_ok = owner_lock_id not in whitelist

        checks = {
            "multi_vault": (
                vault_input_count <= 1,
                "TX_ERR_VAULT_MULTI_INPUT_FORBIDDEN",
            ),
            "owner_auth": (
                has_owner_auth,
                "TX_ERR_VAULT_OWNER_AUTH_REQUIRED",
            ),
            "fee_sponsor": (
                all(lock_id == owner_lock_id for lock_id in non_vault_lock_ids),
                "TX_ERR_VAULT_FEE_SPONSOR_FORBIDDEN",
            ),
            "witness_slots": (
                slots == key_count,
                "TX_ERR_PARSE",
            ),
            "sentinel": (
                sentinel_ok,
                "TX_ERR_PARSE",
            ),
            "sig_threshold": (
                sig_threshold_ok,
                "TX_ERR_SIG_INVALID",
            ),
            "whitelist": (
                whitelist_ok,
                "TX_ERR_VAULT_WHITELIST_NOT_CANONICAL",
            ),
            "owner_destination": (
                owner_destination_ok,
                "TX_ERR_VAULT_OWNER_DESTINATION_FORBIDDEN",
            ),
            "value": (
                sum_out >= sum_in_vault,
                "TX_ERR_VALUE_CONSERVATION",
            ),
        }

        validation_order = [str(x) for x in v.get("validation_order", [
            "multi_vault",
            "owner_auth",
            "fee_sponsor",
            "witness_slots",
            "sentinel",
            "sig_threshold",
            "whitelist",
            "owner_destination",
            "value",
        ])]

        err = None
        for rule in validation_order:
            if rule not in checks:
                problems.append(f"{prefix}: unknown vault validation rule={rule}")
                return problems
            ok, code = checks[rule]
            if not ok:
                err = code
                break
        ok = err is None

        if "expect_ok" in v:
            check_expect(problems, prefix, ok, bool(v["expect_ok"]), "ok")
        if "expect_err" in v:
            check_expect(problems, prefix, err, str(v["expect_err"]), "err")
        return problems

    if op == "htlc_ordering_policy":
        path = str(v.get("path", "claim")).lower()
        structural_ok = bool(v.get("structural_ok", True))
        locktime_ok = bool(v.get("locktime_ok", True))
        suite_id = int(v.get("suite_id", 1))
        _block_height = int(v.get("block_height", 0))
        selector_payload_len_ok = bool(v.get("selector_payload_len_ok", True))
        lengths_ok = bool(v.get("lengths_ok", True))
        key_binding_ok = bool(v.get("key_binding_ok", True))
        preimage_ok = bool(v.get("preimage_ok", True))
        verify_ok = bool(v.get("verify_ok", True))

        verify_called = False
        err = None
        if not structural_ok:
            err = "TX_ERR_PARSE"
        elif path == "refund" and not selector_payload_len_ok:
            err = "TX_ERR_PARSE"
        elif path == "refund" and not locktime_ok:
            err = "TX_ERR_TIMELOCK_NOT_MET"
        elif suite_id != 1:
            err = "TX_ERR_SIG_ALG_INVALID"
        elif not lengths_ok:
            err = "TX_ERR_SIG_NONCANONICAL"
        elif not key_binding_ok:
            err = "TX_ERR_SIG_INVALID"
        elif path == "claim" and not preimage_ok:
            err = "TX_ERR_SIG_INVALID"
        else:
            verify_called = True
            if not verify_ok:
                err = "TX_ERR_SIG_INVALID"

        ok = err is None
        if "expect_ok" in v:
            check_expect(problems, prefix, ok, bool(v["expect_ok"]), "ok")
        if "expect_err" in v:
            check_expect(problems, prefix, err, str(v["expect_err"]), "err")
        if "expect_verify_called" in v:
            check_expect(
                problems,
                prefix,
                verify_called,
                bool(v["expect_verify_called"]),
                "verify_called",
            )
        return problems

    if op == "nonce_replay_intrablock":
        nonces = [int(x) for x in v.get("nonces", [])]
        seen = set()
        duplicates: List[int] = []
        for nonce in nonces:
            if nonce in seen:
                duplicates.append(nonce)
            else:
                seen.add(nonce)
        replay = len(duplicates) > 0
        ok = not replay
        err = "TX_ERR_NONCE_REPLAY" if replay else None
        if "expect_duplicates" in v:
            check_expect(
                problems,
                prefix,
                sorted(duplicates),
                sorted([int(x) for x in v["expect_duplicates"]]),
                "duplicates",
            )
        if "expect_ok" in v:
            check_expect(problems, prefix, ok, bool(v["expect_ok"]), "ok")
        if "expect_err" in v:
            check_expect(problems, prefix, err, v["expect_err"], "err")
        return problems

    if op == "timestamp_bounds":
        timestamp = int(v.get("timestamp", 0))
        mtp = int(v.get("mtp", 0))
        max_future_drift = int(v.get("max_future_drift", 7_200))
        ok = True
        err = None
        if timestamp <= mtp:
            ok = False
            err = "BLOCK_ERR_TIMESTAMP_OLD"
        elif timestamp > mtp + max_future_drift:
            ok = False
            err = "BLOCK_ERR_TIMESTAMP_FUTURE"
        if "expect_ok" in v:
            check_expect(problems, prefix, ok, bool(v["expect_ok"]), "ok")
        if "expect_err" in v:
            check_expect(problems, prefix, err, v["expect_err"], "err")
        return problems

    if op == "fork_work":
        target, err = parse_hex_u256_for_conformance(v.get("target"))
        ok = target is not None and 0 < target <= MAX_U256
        if target is not None and target <= 0:
            err = "TX_ERR_PARSE"
        work_hex = hex((1 << 256) // target) if ok else None
        if "expect_work" in v:
            expected_work = hex(parse_hex_uint(v["expect_work"])) if ok else None
            check_expect(problems, prefix, work_hex, expected_work, "work")
        if "expect_ok" in v:
            check_expect(problems, prefix, ok, bool(v["expect_ok"]), "ok")
        if "expect_err" in v:
            check_expect(problems, prefix, err, v["expect_err"], "err")
        return problems

    if op == "fork_choice_select":
        chains = v.get("chains", [])
        if not isinstance(chains, list) or len(chains) == 0:
            problems.append(f"{prefix}: chains must be non-empty array")
            return problems

        best_id = None
        best_work = -1
        best_tip = None
        ok = True
        err = None
        for chain in chains:
            if not isinstance(chain, dict):
                problems.append(f"{prefix}: chain entry must be object")
                return problems
            cid = str(chain.get("id"))
            try:
                tip_hash = parse_hex_bytes(chain.get("tip_hash", ""))
            except ValueError:
                ok = False
                err = "bad tip_hash"
                break
            targets = chain.get("targets", [])
            if not isinstance(targets, list) or len(targets) == 0:
                problems.append(f"{prefix}: chain {cid} targets must be non-empty array")
                return problems
            total_work = 0
            for t in targets:
                target, target_err = parse_hex_u256_for_conformance(t)
                if target is None:
                    ok = False
                    err = target_err
                    break
                if target <= 0:
                    ok = False
                    err = "TX_ERR_PARSE"
                    break
                total_work += (1 << 256) // target
            if not ok:
                break

            if (total_work > best_work) or (
                total_work == best_work and (best_tip is None or tip_hash < best_tip)
            ):
                best_work = total_work
                best_tip = tip_hash
                best_id = cid

        if "expect_winner" in v and ok:
            check_expect(problems, prefix, best_id, str(v["expect_winner"]), "winner")
        if "expect_chainwork" in v and ok:
            expected_work = parse_hex_uint(v["expect_chainwork"])
            check_expect(problems, prefix, best_work, expected_work, "chainwork")
        if "expect_ok" in v:
            check_expect(problems, prefix, ok, bool(v["expect_ok"]), "ok")
        if "expect_err" in v:
            check_expect(problems, prefix, err, v["expect_err"], "err")
        return problems

    if op == "determinism_order":
        keys = v.get("keys", [])
        if not isinstance(keys, list):
            problems.append(f"{prefix}: keys must be array")
            return problems

        def key_bytes(item: Any) -> bytes:
            if isinstance(item, str):
                stripped = item.strip().lower()
                if stripped.startswith("0x"):
                    return parse_hex_bytes(stripped)
                return item.encode("utf-8")
            return str(item).encode("utf-8")

        sorted_keys = sorted(keys, key=lambda x: key_bytes(x))
        if "expect_sorted_keys" in v:
            check_expect(problems, prefix, sorted_keys, v["expect_sorted_keys"], "sorted_keys")
        if "expect_ok" in v:
            check_expect(problems, prefix, True, bool(v["expect_ok"]), "ok")
        return problems

    if op == "validation_order":
        checks = v.get("checks", [])
        if not isinstance(checks, list) or len(checks) == 0:
            problems.append(f"{prefix}: checks must be non-empty array")
            return problems
        first_err = None
        evaluated: List[str] = []
        for check in checks:
            if not isinstance(check, dict):
                problems.append(f"{prefix}: check entry must be object")
                return problems
            name = str(check.get("name", ""))
            evaluated.append(name)
            if bool(check.get("fails", False)):
                first_err = check.get("err")
                break
        if "expect_first_err" in v:
            check_expect(problems, prefix, first_err, v["expect_first_err"], "first_err")
        if "expect_evaluated" in v:
            check_expect(problems, prefix, evaluated, v["expect_evaluated"], "evaluated")
        if "expect_ok" in v:
            expected_ok = bool(v["expect_ok"])
            check_expect(problems, prefix, first_err is None, expected_ok, "ok")
        return problems

    problems.append(f"{prefix}: unknown local op {op}")
    return problems


def validate_vector(
    gate: str,
    v: Dict[str, Any],
    go_cli: pathlib.Path,
    rust_cli: Optional[pathlib.Path],
    vectors_by_id: Dict[str, Dict[str, Any]],
    *,
    go_only: bool = False,
    go_context: Optional["GoRunContext"] = None,
) -> Tuple[List[str], bool]:
    vid = v.get("id", "?")
    op = normalized_vector_op(gate, v)
    if not op:
        return [f"{gate}/{vid}: missing op"], False

    if not go_only and op in LOCAL_OPS:
        return validate_local_vector(gate, v), False

    try:
        tx_hex = materialize_tx_hex(v, vectors_by_id=vectors_by_id)
    except Exception:
        tx_hex = ""

    req: Dict[str, Any] = {"op": op}

    def include_rotation_network() -> None:
        if "network" in v:
            req["network"] = str(v["network"])

    def include_block_context(*, require_height: bool) -> None:
        if require_height:
            req["height"] = int(v["height"])
        elif "height" in v:
            req["height"] = int(v["height"])
        if isinstance(v.get("prev_timestamps"), list):
            req["prev_timestamps"] = [int(x) for x in v["prev_timestamps"]]
        if "expected_prev_hash" in v:
            req["expected_prev_hash"] = v["expected_prev_hash"]
        if "expected_target" in v:
            req["expected_target"] = v["expected_target"]

    if op == "parse_tx":
        if tx_hex == "":
            return [f"{gate}/{v.get('id','?')}: missing tx_hex"]
        req["tx_hex"] = tx_hex
    elif op == "merkle_root":
        req["txids"] = v["txids"]
    elif op == "sighash_v1":
        if tx_hex == "":
            return [f"{gate}/{v.get('id','?')}: missing tx_hex"]
        req["tx_hex"] = tx_hex
        req["chain_id"] = v["chain_id"]
        req["input_index"] = v["input_index"]
        req["input_value"] = v["input_value"]
    elif op == "tx_weight_and_stats":
        if tx_hex == "":
            return [f"{gate}/{v.get('id','?')}: missing tx_hex"]
        req["tx_hex"] = tx_hex
        if "height" in v:
            req["height"] = int(v["height"])
        if "rotation_descriptor" in v:
            req["rotation_descriptor"] = v["rotation_descriptor"]
        if "suite_registry" in v:
            req["suite_registry"] = v.get("suite_registry", [])
    elif op in ("da_fee_floor_policy", "mempool_relay_metadata_policy"):
        if tx_hex == "":
            return [f"{gate}/{v.get('id','?')}: missing tx_hex"], False
        req["tx_hex"] = tx_hex
        if "utxos" in v:
            req["utxos"] = v["utxos"]
        elif op == "mempool_relay_metadata_policy":
            return [f"{gate}/{vid}: mempool_relay_metadata_policy requires explicit utxos"], False
        else:
            try:
                req["utxos"] = _da_fee_floor_policy_utxos(v)
            except Exception as exc:
                return [f"{gate}/{vid}: {exc}"], False
        if "chain_id" in v:
            req["chain_id"] = v["chain_id"]
        if "height" in v:
            req["height"] = int(v["height"])
        for key in (
            "current_mempool_min_fee_rate",
            "min_da_fee_rate",
            "da_surcharge_per_byte",
        ):
            if key in v:
                req[key] = int(v[key])
    elif op in ("rotation_create_suite_check", "rotation_native_create_suites"):
        include_rotation_network()
        if "height" not in v:
            return [f"{gate}/{v.get('id','?')}: missing height"]
        req["height"] = int(v["height"])
        if "suite_id" in v:
            req["suite_id"] = int(v["suite_id"])
        if "rotation_descriptor" not in v:
            return [f"{gate}/{v.get('id','?')}: missing rotation_descriptor"]
        req["rotation_descriptor"] = v["rotation_descriptor"]
        req["suite_registry"] = v.get("suite_registry", [])
        if op == "rotation_create_suite_check" and "suite_id" not in v:
            return [f"{gate}/{v.get('id','?')}: missing suite_id"]
    elif op == "rotation_spend_suite_check":
        include_rotation_network()
        if "height" not in v:
            return [f"{gate}/{v.get('id','?')}: missing height"]
        if "suite_id" not in v:
            return [f"{gate}/{v.get('id','?')}: missing suite_id"]
        if "covenant_type" not in v:
            return [f"{gate}/{v.get('id','?')}: missing covenant_type"]
        if "rotation_descriptor" not in v:
            return [f"{gate}/{v.get('id','?')}: missing rotation_descriptor"]
        req["height"] = int(v["height"])
        req["suite_id"] = int(v["suite_id"])
        req["covenant_type"] = int(v["covenant_type"])
        req["rotation_descriptor"] = v["rotation_descriptor"]
        req["suite_registry"] = v.get("suite_registry", [])
    elif op == "rotation_descriptor_check":
        include_rotation_network()
        if "rotation_descriptor" in v:
            req["rotation_descriptor"] = v["rotation_descriptor"]
        if "rotation_descriptors" in v:
            req["rotation_descriptors"] = v["rotation_descriptors"]
        req["suite_registry"] = v.get("suite_registry", [])
    elif op == "block_hash":
        req["header_hex"] = v["header_hex"]
    elif op == "pow_check":
        req["header_hex"] = v["header_hex"]
        req["target_hex"] = v["target_hex"]
    elif op == "retarget_v1":
        req["target_old"] = v["target_old"]
        req["timestamp_first"] = v["timestamp_first"]
        req["timestamp_last"] = v["timestamp_last"]
        if isinstance(v.get("window_timestamps"), list):
            req["window_timestamps"] = [int(x) for x in v["window_timestamps"]]
        elif isinstance(v.get("window_pattern"), dict):
            p = v["window_pattern"]
            mode = str(p.get("mode", ""))
            if mode == "step_with_last_jump":
                window_size = int(p.get("window_size", 10_080))
                start = int(p.get("start", 0))
                step = int(p.get("step", 120))
                last_jump = int(p.get("last_jump", 0))
                if window_size < 2:
                    return [f"{gate}/{v.get('id','?')}: window_pattern.window_size must be >= 2"]
                if step < 0 or last_jump < 0:
                    return [f"{gate}/{v.get('id','?')}: window_pattern step/jump must be non-negative"]
                ts = [start]
                for _ in range(1, window_size):
                    ts.append(ts[-1] + step)
                if last_jump > 0:
                    ts[-1] = ts[-2] + last_jump
                req["window_timestamps"] = ts
            else:
                return [f"{gate}/{v.get('id','?')}: unknown window_pattern.mode={_safe_text(mode)}"]
    elif op == "block_basic_check":
        block_hex = v.get("block_hex")
        if not block_hex and gate == "CV-WEIGHT":
            block_hex = _build_cv_weight_block_hex(v)
        if not block_hex:
            return [f"{gate}/{v.get('id','?')}: missing block_hex"]
        req["block_hex"] = block_hex
        include_block_context(require_height=False)
    elif op == "block_basic_check_with_fees":
        req["block_hex"] = v["block_hex"]
        include_block_context(require_height=True)
        already_generated_token = v.get("already_generated", 0)
        already_generated_problems: List[str] = []
        if exact_uint(
            already_generated_token,
            already_generated_problems,
            f"{gate}/{vid}: already_generated",
        ) is None:
            return already_generated_problems
        req["already_generated"] = already_generated_token
        # sum_fees follows the same widened input contract: forward the authored
        # token unchanged so a canonical string stays a string and a legacy
        # numeric stays numeric.
        sum_fees_token = v.get("sum_fees", 0)
        sum_fees_problems: List[str] = []
        # The token is never ABSENT (it defaults to 0), so an unreadable one —
        # a null included — always leaves a diagnostic behind.
        if exact_uint(sum_fees_token, sum_fees_problems, f"{gate}/{vid}: sum_fees") is None:
            return sum_fees_problems
        req["sum_fees"] = sum_fees_token
    elif op == "connect_block_basic":
        req["block_hex"] = v["block_hex"]
        include_block_context(require_height=True)
        already_generated_token = v.get("already_generated", 0)
        already_generated_problems = []
        if exact_uint(
            already_generated_token,
            already_generated_problems,
            f"{gate}/{vid}: already_generated",
        ) is None:
            return already_generated_problems
        req["already_generated"] = already_generated_token
        req["utxos"] = v.get("utxos", [])
    elif op == "covenant_genesis_check":
        if tx_hex == "":
            return [f"{gate}/{v.get('id','?')}: missing tx_hex"]
        req["tx_hex"] = tx_hex
    elif op == "utxo_apply_basic":
        if tx_hex == "":
            return [f"{gate}/{v.get('id','?')}: missing tx_hex"]
        req["tx_hex"] = tx_hex
        req["utxos"] = v["utxos"]
        req["height"] = v["height"]
        req["block_timestamp"] = v["block_timestamp"]
        if "block_mtp" in v:
            req["block_mtp"] = int(v["block_mtp"])
    elif op == "fork_work":
        req["target"] = v["target"]
    elif op == "fork_choice_select":
        req["chains"] = v["chains"]
    elif op == "featurebits_state":
        req["name"] = str(v.get("name", ""))
        req["bit"] = int(v.get("bit", 0))
        req["start_height"] = int(v.get("start_height", 0))
        req["timeout_height"] = int(v.get("timeout_height", 0))
        if "activation_height" in v:
            req["activation_height"] = int(v["activation_height"])
        req["height"] = int(v.get("height", 0))
        req["window_signal_counts"] = [int(x) for x in v.get("window_signal_counts", [])]
    elif op == "compact_shortid":
        req["wtxid"] = v["wtxid"]
        req["nonce1"] = v["nonce1"]
        req["nonce2"] = v["nonce2"]
    elif op == "output_descriptor_bytes":
        cov_type = v["input"]["covenant_type"]
        if isinstance(cov_type, str):
            cov_type = int(cov_type, 0)
        req["covenant_type"] = cov_type
        req["covenant_data_hex"] = v["input"]["covenant_data_hex"]
    elif op == "output_descriptor_hash":
        cov_type = v["input"]["covenant_type"]
        if isinstance(cov_type, str):
            cov_type = int(cov_type, 0)
        req["covenant_type"] = cov_type
        req["covenant_data_hex"] = v["input"]["covenant_data_hex"]
    elif op == "witness_merkle_root":
        req["wtxids"] = v["wtxids"]
    elif op.startswith("compact_") and op != "compact_shortid":
        for key, value in v.items():
            if key in ("id", "op") or key.startswith("expect_"):
                continue
            req[key] = value
    elif op == "nonce_replay_intrablock":
        req["nonces"] = [int(x) for x in v.get("nonces", [])]
    elif op == "timestamp_bounds":
        req["mtp"] = int(v.get("mtp", 0))
        req["timestamp"] = int(v.get("timestamp", 0))
        req["max_future_drift"] = int(v.get("max_future_drift", 7_200))
    elif op == "determinism_order":
        req["keys"] = v.get("keys", [])
    elif op == "validation_order":
        req["checks"] = v.get("checks", [])
    elif op == "htlc_ordering_policy":
        req["path"] = str(v.get("path", "claim"))
        req["structural_ok"] = bool(v.get("structural_ok", True))
        req["locktime_ok"] = bool(v.get("locktime_ok", True))
        req["suite_id"] = int(v.get("suite_id", 1))
        req["height"] = int(v.get("block_height", 0))
        req["selector_payload_len_ok"] = bool(v.get("selector_payload_len_ok", True))
        req["key_binding_ok"] = bool(v.get("key_binding_ok", True))
        req["preimage_ok"] = bool(v.get("preimage_ok", True))
        req["verify_ok"] = bool(v.get("verify_ok", True))
    elif op == "vault_policy_rules":
        req["owner_lock_id"] = str(v.get("owner_lock_id", "owner"))
        req["vault_input_count"] = int(v.get("vault_input_count", 0))
        req["non_vault_lock_ids"] = [str(x) for x in v.get("non_vault_lock_ids", [])]
        if "has_owner_auth" in v:
            req["has_owner_auth"] = bool(v["has_owner_auth"])
        req["sum_out"] = int(v.get("sum_out", 0))
        req["sum_in_vault"] = int(v.get("sum_in_vault", 0))
        req["slots"] = int(v.get("slots", 0))
        req["key_count"] = int(v.get("key_count", 0))
        req["sig_threshold_ok"] = bool(v.get("sig_threshold_ok", True))
        req["sentinel_suite_id"] = int(v.get("sentinel_suite_id", 0))
        req["sentinel_pubkey_len"] = int(v.get("sentinel_pubkey_len", 0))
        req["sentinel_sig_len"] = int(v.get("sentinel_sig_len", 0))
        req["sentinel_verify_called"] = bool(v.get("sentinel_verify_called", False))
        req["whitelist"] = [str(x) for x in v.get("whitelist", [])]
        if "validation_order" in v and isinstance(v["validation_order"], list):
            req["validation_order"] = [str(x) for x in v["validation_order"]]
    elif op == "simplicity_exec_vector":
        req["program_hex"] = str(v.get("program_hex", ""))
        req["witness_hex"] = str(v.get("witness_hex", ""))
        req["covenant_cmr_hex"] = str(v.get("covenant_cmr_hex", ""))
        if "semantics_version" in v:
            req["semantics_version"] = int(v["semantics_version"])
        if "eval_steps" in v:
            req["eval_steps"] = int(v["eval_steps"])
        if isinstance(v.get("frame_bit_widths"), list):
            req["frame_bit_widths"] = [int(x) for x in v["frame_bit_widths"]]
        if "jet_accepted" in v:
            req["jet_accepted"] = bool(v["jet_accepted"])
        if "jet_cost" in v:
            req["jet_cost"] = int(v["jet_cost"])
    else:
        return [f"{gate}/{vid}: unknown op {op}"], False

    if go_only:
        return _dispatch_and_validate_go_vector(gate, v, req, go_cli, go_context), False

    if rust_cli is None:
        return [f"{gate}/{vid}: missing rust cli path"], False
    go_resp = call_tool(go_cli, req)
    rust_resp = call_tool(rust_cli, req)

    problems: List[str] = []
    vid = v.get("id", "?")

    if bool(go_resp.get("ok")) != bool(rust_resp.get("ok")):
        problems.append(f"{gate}/{vid}: go ok={go_resp.get('ok')} rust ok={rust_resp.get('ok')}")
        return problems

    if op == "simplicity_exec_vector":
        present_keys = set()
        for key, expect_key in (
            ("accepted", "expect_accepted"),
            ("final_counter", "expect_final_counter"),
        ):
            go_has_key = key in go_resp
            rust_has_key = key in rust_resp
            if expect_key not in v:
                if go_has_key or rust_has_key:
                    problems.append(
                        f"{gate}/{vid}: unexpected {key} output go_has={go_has_key} rust_has={rust_has_key}"
                    )
                continue
            if not go_has_key or not rust_has_key:
                problems.append(
                    f"{gate}/{vid}: missing {key} output go_has={go_has_key} rust_has={rust_has_key}"
                )
                continue
            present_keys.add(key)
            if go_resp[key] != rust_resp[key]:
                problems.append(
                    f"{gate}/{vid}: {key} mismatch go={go_resp[key]} rust={rust_resp[key]}"
                )
        if (
            "expect_accepted" in v
            and "accepted" in present_keys
            and go_resp["accepted"] != bool(v["expect_accepted"])
        ):
            problems.append(f"{gate}/{vid}: expect_accepted mismatch")
        if (
            "expect_final_counter" in v
            and "final_counter" in present_keys
            and go_resp["final_counter"] != int(v["expect_final_counter"])
        ):
            problems.append(f"{gate}/{vid}: expect_final_counter mismatch")

    expected_ok = bool(v.get("expect_ok", True))
    if expected_ok != bool(go_resp.get("ok")):
        problems.append(f"{gate}/{vid}: expect_ok={expected_ok} got_ok={go_resp.get('ok')}")
        return problems

    if not go_resp.get("ok"):
        ge = go_resp.get("err")
        re = rust_resp.get("err")
        if ge != re:
            problems.append(f"{gate}/{vid}: err mismatch go={ge} rust={re}")
        if "expect_err" in v and ge != v["expect_err"]:
            problems.append(f"{gate}/{vid}: expect_err={v['expect_err']} got_err={ge}")
        return problems

    # ok=true
    if op == "parse_tx":
        for k in ["txid", "wtxid"]:
            if go_resp.get(k) != rust_resp.get(k):
                problems.append(
                    f"{gate}/{vid}: {k} mismatch go={go_resp.get(k)} rust={rust_resp.get(k)}"
                )
        if go_resp.get("consumed") != rust_resp.get("consumed"):
            problems.append(
                f"{gate}/{vid}: consumed mismatch go={go_resp.get('consumed')} rust={rust_resp.get('consumed')}"
            )
        if "expect_txid" in v and go_resp.get("txid") != v["expect_txid"]:
            problems.append(f"{gate}/{vid}: expect_txid mismatch")
        if "expect_wtxid" in v and go_resp.get("wtxid") != v["expect_wtxid"]:
            problems.append(f"{gate}/{vid}: expect_wtxid mismatch")
        if "expect_consumed" in v and go_resp.get("consumed") != v["expect_consumed"]:
            problems.append(f"{gate}/{vid}: expect_consumed mismatch")
    elif op == "merkle_root":
        if go_resp.get("merkle_root") != rust_resp.get("merkle_root"):
            problems.append(
                f"{gate}/{vid}: merkle_root mismatch go={go_resp.get('merkle_root')} rust={rust_resp.get('merkle_root')}"
            )
        if "expect_merkle_root" in v and go_resp.get("merkle_root") != v["expect_merkle_root"]:
            problems.append(f"{gate}/{vid}: expect_merkle_root mismatch")
        if "expect_not_merkle_root" in v and go_resp.get("merkle_root") == v["expect_not_merkle_root"]:
            problems.append(f"{gate}/{vid}: expect_not_merkle_root violated")
    elif op == "witness_merkle_root":
        if go_resp.get("witness_merkle_root") != rust_resp.get("witness_merkle_root"):
            problems.append(
                f"{gate}/{vid}: witness_merkle_root mismatch go={go_resp.get('witness_merkle_root')} rust={rust_resp.get('witness_merkle_root')}"
            )
        if "expect_witness_merkle_root" in v and go_resp.get("witness_merkle_root") != v["expect_witness_merkle_root"]:
            problems.append(f"{gate}/{vid}: expect_witness_merkle_root mismatch")
    elif op == "sighash_v1":
        if go_resp.get("digest") != rust_resp.get("digest"):
            problems.append(
                f"{gate}/{vid}: digest mismatch go={go_resp.get('digest')} rust={rust_resp.get('digest')}"
            )
        if "expect_digest" in v and go_resp.get("digest") != v["expect_digest"]:
            problems.append(f"{gate}/{vid}: expect_digest mismatch")
    elif op == "rotation_native_create_suites":
        go_suite_ids = normalize_suite_ids_field(go_resp)
        rust_suite_ids = normalize_suite_ids_field(rust_resp)
        if go_suite_ids != rust_suite_ids:
            problems.append(
                f"{gate}/{vid}: suite_ids mismatch go={go_suite_ids} rust={rust_suite_ids}"
            )
        if "expect_suite_ids" in v and go_suite_ids != v["expect_suite_ids"]:
            problems.append(
                f"{gate}/{vid}: expect_suite_ids={v['expect_suite_ids']} got_suite_ids={go_suite_ids}"
            )
    elif op == "block_hash":
        if go_resp.get("block_hash") != rust_resp.get("block_hash"):
            problems.append(
                f"{gate}/{vid}: block_hash mismatch go={go_resp.get('block_hash')} rust={rust_resp.get('block_hash')}"
            )
        if "expect_block_hash" in v and go_resp.get("block_hash") != v["expect_block_hash"]:
            problems.append(f"{gate}/{vid}: expect_block_hash mismatch")
    elif op == "retarget_v1":
        if go_resp.get("target_new") != rust_resp.get("target_new"):
            problems.append(
                f"{gate}/{vid}: target_new mismatch go={go_resp.get('target_new')} rust={rust_resp.get('target_new')}"
            )
        if "expect_target_new" in v and go_resp.get("target_new") != v["expect_target_new"]:
            problems.append(f"{gate}/{vid}: expect_target_new mismatch")
    elif op == "pow_check":
        # ok/err parity is already checked above.
        pass
    elif op == "block_basic_check":
        if go_resp.get("block_hash") != rust_resp.get("block_hash"):
            problems.append(
                f"{gate}/{vid}: block_hash mismatch go={go_resp.get('block_hash')} rust={rust_resp.get('block_hash')}"
            )
        if "expect_block_hash" in v and go_resp.get("block_hash") != v["expect_block_hash"]:
            problems.append(f"{gate}/{vid}: expect_block_hash mismatch")
    elif op == "block_basic_check_with_fees":
        if go_resp.get("block_hash") != rust_resp.get("block_hash"):
            problems.append(
                f"{gate}/{vid}: block_hash mismatch go={go_resp.get('block_hash')} rust={rust_resp.get('block_hash')}"
            )
        if "expect_block_hash" in v and go_resp.get("block_hash") != v["expect_block_hash"]:
            problems.append(f"{gate}/{vid}: expect_block_hash mismatch")
    elif op == "connect_block_basic":
        # sum_fees is a widened (u128) value: read it exactly, never via the
        # lenient as_int coercion that maps an unreadable token to 0.
        # Zero-emission is ASYMMETRIC across the clients and this lane absorbs
        # it: Go routes the field through u128PtrOmitZero, so a zero sum_fees
        # is an absent key, while Rust always emits `Some(summary.sum_fees)`,
        # so a zero is present as "0". Absence and "0" both normalize to 0
        # here, which is what makes the comparison below sound. The asymmetry
        # is pre-existing and is not changed by this slice.
        go_sum_fees = exact_uint(go_resp.get("sum_fees", ABSENT), problems, f"{gate}/{vid}: go.sum_fees") or 0
        rust_sum_fees = exact_uint(rust_resp.get("sum_fees", ABSENT), problems, f"{gate}/{vid}: rust.sum_fees") or 0
        if go_sum_fees != rust_sum_fees:
            problems.append(f"{gate}/{vid}: sum_fees mismatch go={go_sum_fees} rust={rust_sum_fees}")
        gv = as_int(go_resp.get("utxo_count"))
        rv = as_int(rust_resp.get("utxo_count"))
        if gv != rv:
            problems.append(f"{gate}/{vid}: utxo_count mismatch go={gv} rust={rv}")

        supply_values: Dict[str, Dict[str, int]] = {"go": {}, "rust": {}}
        for key in ("already_generated", "already_generated_n1"):
            for side, resp in (("go", go_resp), ("rust", rust_resp)):
                value = canonical_uint128_output(
                    resp.get(key, ABSENT),
                    problems,
                    f"{gate}/{vid}: {side}.{key}",
                )
                if value is not None:
                    supply_values[side][key] = value
            if key in supply_values["go"] and key in supply_values["rust"]:
                go_value = supply_values["go"][key]
                rust_value = supply_values["rust"][key]
                if go_value != rust_value:
                    problems.append(
                        f"{gate}/{vid}: {key} mismatch go={go_value} rust={rust_value}"
                    )

        if go_resp.get("digest") != rust_resp.get("digest"):
            problems.append(
                f"{gate}/{vid}: digest mismatch go={go_resp.get('digest')} rust={rust_resp.get('digest')}"
            )
        if "expect_sum_fees" in v:
            want = exact_uint(v["expect_sum_fees"], problems, f"{gate}/{vid}: expect_sum_fees")
            # An omitted go.sum_fees means zero; see the response-side note on
            # the Go/Rust zero-emission asymmetry above.
            if (go_sum_fees or 0) != want:
                problems.append(f"{gate}/{vid}: expect_sum_fees mismatch")
        if "expect_utxo_count" in v and as_int(go_resp.get("utxo_count")) != int(v["expect_utxo_count"]):
            problems.append(f"{gate}/{vid}: expect_utxo_count mismatch")
        for key in ("already_generated", "already_generated_n1"):
            expect_key = f"expect_{key}"
            if expect_key not in v:
                continue
            want = exact_uint(v[expect_key], problems, f"{gate}/{vid}: {expect_key}")
            if want is None:
                continue
            for side in ("go", "rust"):
                if key in supply_values[side] and supply_values[side][key] != want:
                    problems.append(f"{gate}/{vid}: {side}.{expect_key} mismatch")
        if "expect_digest" in v and go_resp.get("digest") != v["expect_digest"]:
            problems.append(f"{gate}/{vid}: expect_digest mismatch")
    elif op == "covenant_genesis_check":
        # ok/err parity is already checked above.
        pass
    elif op == "utxo_apply_basic":
        # fee is a widened (u128) value: read it exactly, never via the
        # lenient as_int coercion that maps an unreadable token to 0.
        # Zero-emission is ASYMMETRIC exactly as for sum_fees above: Go omits
        # the key at zero via u128PtrOmitZero, Rust always emits
        # `Some(summary.fee)`. Absence and "0" both normalize to 0 here.
        go_fee = exact_uint(go_resp.get("fee", ABSENT), problems, f"{gate}/{vid}: go.fee") or 0
        rust_fee = exact_uint(rust_resp.get("fee", ABSENT), problems, f"{gate}/{vid}: rust.fee") or 0
        if go_fee != rust_fee:
            problems.append(f"{gate}/{vid}: fee mismatch go={go_fee} rust={rust_fee}")
        gv = as_int(go_resp.get("utxo_count"))
        rv = as_int(rust_resp.get("utxo_count"))
        if gv != rv:
            problems.append(f"{gate}/{vid}: utxo_count mismatch go={gv} rust={rv}")
        if "expect_fee" in v:
            want = exact_uint(v["expect_fee"], problems, f"{gate}/{vid}: expect_fee")
            # An omitted go.fee means zero; see the response-side note on the
            # Go/Rust zero-emission asymmetry above.
            if (go_fee or 0) != want:
                problems.append(f"{gate}/{vid}: expect_fee mismatch")
        if "expect_utxo_count" in v and as_int(go_resp.get("utxo_count")) != int(v["expect_utxo_count"]):
            problems.append(f"{gate}/{vid}: expect_utxo_count mismatch")
    elif op == "fork_work":
        if go_resp.get("work") != rust_resp.get("work"):
            problems.append(f"{gate}/{vid}: work mismatch go={go_resp.get('work')} rust={rust_resp.get('work')}")
        if "expect_work" in v and go_resp.get("work") != v["expect_work"]:
            problems.append(f"{gate}/{vid}: expect_work mismatch")
    elif op == "fork_choice_select":
        if go_resp.get("winner") != rust_resp.get("winner"):
            problems.append(
                f"{gate}/{vid}: winner mismatch go={go_resp.get('winner')} rust={rust_resp.get('winner')}"
            )
        if "expect_winner" in v and go_resp.get("winner") != v["expect_winner"]:
            problems.append(f"{gate}/{vid}: expect_winner mismatch")
        if go_resp.get("chainwork") != rust_resp.get("chainwork"):
            problems.append(
                f"{gate}/{vid}: chainwork mismatch go={go_resp.get('chainwork')} rust={rust_resp.get('chainwork')}"
            )
        if "expect_chainwork" in v and go_resp.get("chainwork") != v["expect_chainwork"]:
            problems.append(f"{gate}/{vid}: expect_chainwork mismatch")
    elif op == "featurebits_state":
        for k in [
            "state",
            "boundary_height",
            "prev_window_signal_count",
            "signal_window",
            "signal_threshold",
            "estimated_activation_height",
            "activation_height",
            "consensus_active",
        ]:
            if go_resp.get(k) != rust_resp.get(k):
                problems.append(
                    f"{gate}/{vid}: {k} mismatch go={go_resp.get(k)} rust={rust_resp.get(k)}"
                )
        if "expect_state" in v and go_resp.get("state") != v["expect_state"]:
            problems.append(f"{gate}/{vid}: expect_state mismatch")
        if "expect_boundary_height" in v and as_int(go_resp.get("boundary_height")) != int(v["expect_boundary_height"]):
            problems.append(f"{gate}/{vid}: expect_boundary_height mismatch")
        if "expect_prev_window_signal_count" in v and as_int(go_resp.get("prev_window_signal_count")) != int(v["expect_prev_window_signal_count"]):
            problems.append(f"{gate}/{vid}: expect_prev_window_signal_count mismatch")
        if "expect_signal_window" in v and as_int(go_resp.get("signal_window")) != int(v["expect_signal_window"]):
            problems.append(f"{gate}/{vid}: expect_signal_window mismatch")
        if "expect_signal_threshold" in v and as_int(go_resp.get("signal_threshold")) != int(v["expect_signal_threshold"]):
            problems.append(f"{gate}/{vid}: expect_signal_threshold mismatch")
        if "expect_estimated_activation_height" in v and as_int(go_resp.get("estimated_activation_height")) != int(v["expect_estimated_activation_height"]):
            problems.append(f"{gate}/{vid}: expect_estimated_activation_height mismatch")
        if "expect_activation_height" in v and as_int(go_resp.get("activation_height")) != int(v["expect_activation_height"]):
            problems.append(f"{gate}/{vid}: expect_activation_height mismatch")
        if "expect_consensus_active" in v and go_resp.get("consensus_active") != bool(v["expect_consensus_active"]):
            problems.append(f"{gate}/{vid}: expect_consensus_active mismatch")
    elif op == "compact_shortid":
        go_sid = go_resp.get("short_id") or go_resp.get("digest")
        rust_sid = rust_resp.get("short_id") or rust_resp.get("digest")
        if go_sid != rust_sid:
            problems.append(
                f"{gate}/{vid}: short_id mismatch go={go_sid} rust={rust_sid}"
            )
        if "expect_short_id" in v and go_sid != v["expect_short_id"]:
            problems.append(f"{gate}/{vid}: expect_short_id mismatch")
    elif op == "output_descriptor_bytes":
        go_desc = go_resp.get("descriptor_hex") or go_resp.get("digest")
        rust_desc = rust_resp.get("descriptor_hex") or rust_resp.get("digest")
        if go_desc != rust_desc:
            problems.append(
                f"{gate}/{vid}: descriptor_hex mismatch go={go_desc} rust={rust_desc}"
            )
        if "expected_hex" in v and go_desc != v["expected_hex"]:
            problems.append(f"{gate}/{vid}: expected_hex mismatch")
    elif op == "output_descriptor_hash":
        go_hash = go_resp.get("digest")
        rust_hash = rust_resp.get("digest")
        if go_hash != rust_hash:
            problems.append(
                f"{gate}/{vid}: digest mismatch go={go_hash} rust={rust_hash}"
            )
        if "expected_hash" in v and go_hash != v["expected_hash"]:
            problems.append(f"{gate}/{vid}: expected_hash mismatch")
    elif op == "tx_weight_and_stats":
        for k in ["weight", "da_bytes", "anchor_bytes"]:
            if go_resp.get(k) != rust_resp.get(k):
                problems.append(
                    f"{gate}/{vid}: {k} mismatch go={go_resp.get(k)} rust={rust_resp.get(k)}"
                )
        if "expect_weight" in v and go_resp.get("weight") != v["expect_weight"]:
            problems.append(f"{gate}/{vid}: expect_weight mismatch")
        if "expect_da_bytes" in v and go_resp.get("da_bytes") != v["expect_da_bytes"]:
            problems.append(f"{gate}/{vid}: expect_da_bytes mismatch")
        if "expect_anchor_bytes" in v and go_resp.get("anchor_bytes") != v["expect_anchor_bytes"]:
            problems.append(f"{gate}/{vid}: expect_anchor_bytes mismatch")
    elif op in ("da_fee_floor_policy", "mempool_relay_metadata_policy"):
        def policy_has(resp: Dict[str, Any], key: str) -> bool:
            return key in resp

        def policy_value(resp: Dict[str, Any], key: str) -> Any:
            return resp[key]

        def policy_int(resp: Dict[str, Any], key: str, side: str) -> Optional[int]:
            if not policy_has(resp, key):
                return None
            value = policy_value(resp, key)
            if value is None:
                problems.append(f"{gate}/{vid}: {side}.{key} is null")
                return None
            # Every policy int_field is an unsigned monetary/size quantity, so
            # it is read with the same canonical-aware reader the consensus
            # lane uses. A bare int() accepted " 1", "+1", and "01" here while
            # rejecting them on the consensus lane for the same `fee` field.
            return exact_uint(value, problems, f"{gate}/{vid}: {side}.{key}")

        def policy_bool(resp: Dict[str, Any], key: str, default: bool) -> bool:
            if not policy_has(resp, key):
                return default
            value = policy_value(resp, key)
            if value is None:
                problems.append(f"{gate}/{vid}: {key} is null")
                return default
            return bool(value)

        def policy_str(resp: Dict[str, Any], key: str, default: str, side: str) -> str:
            if not policy_has(resp, key):
                return default
            value = policy_value(resp, key)
            if value is None:
                problems.append(f"{gate}/{vid}: {side}.{key} is null")
                return default
            return str(value)

        int_fields = [
            "fee",
            "weight",
            "da_bytes",
            "wire_bytes",
            "relay_fee_floor",
            "da_fee_floor",
            "da_surcharge",
            "da_required_fee",
            "required_fee",
            "pool_len_before",
            "pool_len_after",
        ]
        str_fields = ["admit_class", "dominant_floor", "reject_reason", "policy_entrypoint"]
        bool_fields = [
            "mutation_checked",
            "mutated",
            "duplicate_conflict_capacity_checked",
        ]
        if policy_bool(go_resp, "admit", False) != policy_bool(rust_resp, "admit", False):
            problems.append(f"{gate}/{vid}: admit mismatch go={go_resp.get('admit')} rust={rust_resp.get('admit')}")
        if policy_bool(go_resp, "ok", False) != policy_bool(rust_resp, "ok", False):
            problems.append(f"{gate}/{vid}: ok mismatch go={go_resp.get('ok')} rust={rust_resp.get('ok')}")
        if "expect_ok" in v and policy_bool(go_resp, "ok", False) != bool(v["expect_ok"]):
            problems.append(f"{gate}/{vid}: expect_ok mismatch")
        if policy_str(go_resp, "err", "", "go") != policy_str(rust_resp, "err", "", "rust"):
            problems.append(f"{gate}/{vid}: err mismatch go={go_resp.get('err')} rust={rust_resp.get('err')}")
        for key in bool_fields:
            go_has = policy_has(go_resp, key)
            rust_has = policy_has(rust_resp, key)
            if go_has != rust_has:
                problems.append(
                    f"{gate}/{vid}: {key} presence mismatch go={go_has} rust={rust_has}"
                )
                continue
            if go_has and policy_bool(go_resp, key, False) != policy_bool(rust_resp, key, False):
                problems.append(
                    f"{gate}/{vid}: {key} mismatch go={go_resp.get(key)} rust={rust_resp.get(key)}"
                )
        if "expect_policy_entrypoint" in v:
            expected = str(v["expect_policy_entrypoint"])
            for side, resp in (("go", go_resp), ("rust", rust_resp)):
                if policy_str(resp, "policy_entrypoint", "", side) != expected:
                    problems.append(f"{gate}/{vid}: {side}.expect_policy_entrypoint mismatch")
        if "expect_duplicate_conflict_capacity_checked" in v:
            key = "duplicate_conflict_capacity_checked"
            expected = bool(v["expect_duplicate_conflict_capacity_checked"])
            for side, resp in (("go", go_resp), ("rust", rust_resp)):
                if not policy_has(resp, key):
                    problems.append(f"{gate}/{vid}: missing {side}.{key}")
                elif policy_bool(resp, key, False) != expected:
                    problems.append(f"{gate}/{vid}: {side}.expect_duplicate_conflict_capacity_checked mismatch")
        if "expect_no_mutation" in v:
            expected_mutated = not bool(v["expect_no_mutation"])
            for side, resp in (("go", go_resp), ("rust", rust_resp)):
                if not policy_bool(resp, "mutation_checked", False):
                    problems.append(f"{gate}/{vid}: {side}.mutation_checked missing/false")
                if not policy_has(resp, "mutated"):
                    problems.append(f"{gate}/{vid}: missing {side}.mutated")
                elif policy_bool(resp, "mutated", True) != expected_mutated:
                    problems.append(f"{gate}/{vid}: {side}.expect_no_mutation mismatch")
        for key in bool_fields:
            expect_key = f"expect_{key}"
            if expect_key in v:
                expected = bool(v[expect_key])
                for side, resp in (("go", go_resp), ("rust", rust_resp)):
                    if not policy_has(resp, key):
                        problems.append(f"{gate}/{vid}: missing {side}.{key} for {expect_key}")
                        continue
                    if policy_bool(resp, key, False) != expected:
                        problems.append(f"{gate}/{vid}: {side}.{expect_key} mismatch")
        for key in int_fields:
            expect_key = f"expect_{key}"
            if expect_key in v:
                # The expectation side gets the same canonical-aware reader the
                # response side already uses. Only `fee` is widened here (the
                # other int_fields, including `required_fee` and
                # `relay_fee_floor`, stay u64 in both clients), but a bare
                # int() would read an authored token the clients themselves
                # would reject, so every expectation goes through exact_uint.
                expected = exact_uint(v[expect_key], problems, f"{gate}/{vid}: {expect_key}")
                if expected is None:
                    continue
                for side, resp in (("go", go_resp), ("rust", rust_resp)):
                    if not policy_has(resp, key):
                        problems.append(f"{gate}/{vid}: missing {side}.{key} for {expect_key}")
                        continue
                    if policy_int(resp, key, side) != expected:
                        problems.append(f"{gate}/{vid}: {side}.{expect_key} mismatch")
        if not policy_bool(go_resp, "ok", False) or not policy_bool(rust_resp, "ok", False):
            if "expect_err" in v and policy_str(go_resp, "err", "", "go") != str(v["expect_err"]):
                problems.append(f"{gate}/{vid}: expect_err mismatch")
            if "expect_err" not in v:
                for side, resp in (("go", go_resp), ("rust", rust_resp)):
                    if policy_str(resp, "err", "", side) != "":
                        problems.append(f"{gate}/{vid}: unexpected {side} replay err={resp.get('err')}")
            return
        for key in int_fields:
            go_has = policy_has(go_resp, key)
            rust_has = policy_has(rust_resp, key)
            if go_has != rust_has:
                problems.append(
                    f"{gate}/{vid}: {key} presence mismatch go={go_has} rust={rust_has}"
                )
                continue
            if not go_has:
                continue
            go_value = policy_int(go_resp, key, "go")
            rust_value = policy_int(rust_resp, key, "rust")
            if go_value != rust_value:
                problems.append(
                    f"{gate}/{vid}: {key} mismatch go={go_resp.get(key)} rust={rust_resp.get(key)}"
                )
        for key in str_fields:
            if policy_str(go_resp, key, "", "go") != policy_str(rust_resp, key, "", "rust"):
                problems.append(
                    f"{gate}/{vid}: {key} mismatch go={go_resp.get(key)} rust={rust_resp.get(key)}"
                )

        if "expect_admit" in v and policy_bool(go_resp, "admit", False) != bool(v["expect_admit"]):
            problems.append(f"{gate}/{vid}: expect_admit mismatch")
        if "expect_admit_class" in v and policy_str(go_resp, "admit_class", "", "go") != str(v["expect_admit_class"]):
            problems.append(f"{gate}/{vid}: expect_admit_class mismatch")
        if "expect_dominant_floor" in v and policy_str(go_resp, "dominant_floor", "", "go") != str(v["expect_dominant_floor"]):
            problems.append(f"{gate}/{vid}: expect_dominant_floor mismatch")
        if "expect_reject_reason" in v and policy_str(go_resp, "reject_reason", "", "go") != str(v["expect_reject_reason"]):
            problems.append(f"{gate}/{vid}: expect_reject_reason mismatch")
        if "expect_reject_reason" not in v and policy_str(go_resp, "reject_reason", "", "go") != "":
            problems.append(f"{gate}/{vid}: unexpected reject_reason={go_resp.get('reject_reason')}")
        if "expect_err" in v and policy_str(go_resp, "err", "", "go") != str(v["expect_err"]):
            problems.append(f"{gate}/{vid}: expect_err mismatch")
        if "expect_err" not in v:
            for side, resp in (("go", go_resp), ("rust", rust_resp)):
                if policy_str(resp, "err", "", side) != "":
                    problems.append(f"{gate}/{vid}: unexpected {side} replay err={resp.get('err')}")
        for key in int_fields:
            expect_key = f"expect_{key}"
            if expect_key in v:
                continue
            elif policy_has(go_resp, key):
                problems.append(f"{gate}/{vid}: unexpected {key}={go_resp.get(key)}")
    elif op.startswith("compact_") and op != "compact_shortid":
        def normalize_compact_response(resp: Dict[str, Any]) -> Dict[str, Any]:
            normalized = dict(resp or {})
            bool_fields = {
                "request_getblocktxn",
                "request_full_block",
                "penalize_peer",
                "roundtrip_ok",
                "batch_ok",
                "fallback",
                "reconstructed",
                "evicted",
                "pinned",
                "admit",
                "storm_mode",
                "peer_exceeded",
                "global_exceeded",
                "quality_penalty",
                "disconnect",
                "replaced",
                "commit_bearing",
                "prioritize",
            }
            int_fields = {
                "wire_bytes",
                "ttl",
                "ttl_reset_count",
                "mode",
                "score",
                "duplicates_dropped",
                "total_fee",
                "counted_bytes",
                "ignored_overhead_bytes",
            }
            float_fields = {"fill_pct", "rate"}
            list_fields = {
                "invalid_indices",
                "missing_indices",
                "checkblock_results",
                "missing_fields",
                "evict_order",
                "retained_chunks",
                "prefetch_targets",
                "discarded_chunks",
                "penalized_peers",
            }
            str_fields = {"state", "retained_peer"}

            for key in bool_fields:
                normalized.setdefault(key, False)
            for key in int_fields:
                normalized.setdefault(key, 0)
            for key in float_fields:
                normalized.setdefault(key, 0.0)
            for key in list_fields:
                normalized.setdefault(key, [])
            for key in str_fields:
                normalized.setdefault(key, "")
            return normalized

        go_resp = normalize_compact_response(go_resp)
        rust_resp = normalize_compact_response(rust_resp)

        field_map = {
            "compact_collision_fallback": ["request_getblocktxn", "request_full_block", "penalize_peer"],
            "compact_witness_roundtrip": ["roundtrip_ok", "wire_bytes"],
            "compact_batch_verify": ["batch_ok", "fallback", "invalid_indices"],
            "compact_prefill_roundtrip": ["missing_indices", "reconstructed", "request_full_block"],
            "compact_state_machine": [
                "state",
                "evicted",
                "pinned",
                "ttl",
                "ttl_reset_count",
                "checkblock_results",
            ],
            "compact_orphan_limits": ["admit"],
            "compact_orphan_storm": ["fill_pct", "storm_mode", "admit"],
            "compact_sendcmpct_modes": ["invalid_indices", "mode"],
            "compact_peer_quality": ["score", "mode"],
            "compact_prefetch_caps": ["peer_exceeded", "global_exceeded", "quality_penalty", "disconnect"],
            "compact_telemetry_rate": ["rate"],
            "compact_telemetry_fields": ["missing_fields"],
            "compact_grace_period": ["storm_mode", "score", "disconnect"],
            "compact_eviction_tiebreak": ["evict_order"],
            "compact_a_to_b_retention": [
                "state",
                "retained_chunks",
                "missing_indices",
                "prefetch_targets",
                "discarded_chunks",
            ],
            "compact_duplicate_commit": [
                "retained_peer",
                "duplicates_dropped",
                "penalized_peers",
                "replaced",
            ],
            "compact_total_fee": ["total_fee"],
            "compact_pinned_accounting": ["counted_bytes", "admit", "ignored_overhead_bytes"],
            "compact_storm_commit_bearing": ["storm_mode", "commit_bearing", "prioritize"],
        }
        for key in field_map.get(op, []):
            if go_resp.get(key) != rust_resp.get(key):
                problems.append(
                    f"{gate}/{vid}: {key} mismatch go={go_resp.get(key)} rust={rust_resp.get(key)}"
                )

        if "expect_request_getblocktxn" in v and go_resp.get("request_getblocktxn") != bool(v["expect_request_getblocktxn"]):
            problems.append(f"{gate}/{vid}: expect_request_getblocktxn mismatch")
        if "expect_request_full_block" in v and go_resp.get("request_full_block") != bool(v["expect_request_full_block"]):
            problems.append(f"{gate}/{vid}: expect_request_full_block mismatch")
        if "expect_penalize_peer" in v and go_resp.get("penalize_peer") != bool(v["expect_penalize_peer"]):
            problems.append(f"{gate}/{vid}: expect_penalize_peer mismatch")
        if "expect_roundtrip_ok" in v and go_resp.get("roundtrip_ok") != bool(v["expect_roundtrip_ok"]):
            problems.append(f"{gate}/{vid}: expect_roundtrip_ok mismatch")
        if "expect_wire_bytes" in v and int(go_resp.get("wire_bytes", -1)) != int(v["expect_wire_bytes"]):
            problems.append(f"{gate}/{vid}: expect_wire_bytes mismatch")
        if "expect_batch_ok" in v and go_resp.get("batch_ok") != bool(v["expect_batch_ok"]):
            problems.append(f"{gate}/{vid}: expect_batch_ok mismatch")
        if "expect_fallback" in v and go_resp.get("fallback") != bool(v["expect_fallback"]):
            problems.append(f"{gate}/{vid}: expect_fallback mismatch")
        if "expect_invalid_indices" in v:
            if sorted([int(x) for x in (go_resp.get("invalid_indices") or [])]) != sorted([int(x) for x in v["expect_invalid_indices"]]):
                problems.append(f"{gate}/{vid}: expect_invalid_indices mismatch")
        if "expect_missing_indices" in v:
            if sorted([int(x) for x in (go_resp.get("missing_indices") or [])]) != sorted([int(x) for x in v["expect_missing_indices"]]):
                problems.append(f"{gate}/{vid}: expect_missing_indices mismatch")
        if "expect_reconstructed" in v and go_resp.get("reconstructed") != bool(v["expect_reconstructed"]):
            problems.append(f"{gate}/{vid}: expect_reconstructed mismatch")
        if "expect_final_state" in v and go_resp.get("state") != v["expect_final_state"]:
            problems.append(f"{gate}/{vid}: expect_final_state mismatch")
        if "expect_state" in v and go_resp.get("state") != v["expect_state"]:
            problems.append(f"{gate}/{vid}: expect_state mismatch")
        if "expect_evicted" in v and go_resp.get("evicted") != bool(v["expect_evicted"]):
            problems.append(f"{gate}/{vid}: expect_evicted mismatch")
        if "expect_pinned" in v and go_resp.get("pinned") != bool(v["expect_pinned"]):
            problems.append(f"{gate}/{vid}: expect_pinned mismatch")
        if "expect_ttl" in v and int(go_resp.get("ttl", -1)) != int(v["expect_ttl"]):
            problems.append(f"{gate}/{vid}: expect_ttl mismatch")
        if "expect_ttl_reset_count" in v and int(go_resp.get("ttl_reset_count", -1)) != int(v["expect_ttl_reset_count"]):
            problems.append(f"{gate}/{vid}: expect_ttl_reset_count mismatch")
        if "expect_checkblock_results" in v and list(go_resp.get("checkblock_results") or []) != [bool(x) for x in v["expect_checkblock_results"]]:
            problems.append(f"{gate}/{vid}: expect_checkblock_results mismatch")
        if "expect_admit" in v and go_resp.get("admit") != bool(v["expect_admit"]):
            problems.append(f"{gate}/{vid}: expect_admit mismatch")
        if "expect_fill_pct" in v:
            if abs(float(go_resp.get("fill_pct", 0.0)) - float(v["expect_fill_pct"])) > 1e-9:
                problems.append(f"{gate}/{vid}: expect_fill_pct mismatch")
        if "expect_storm_mode" in v and go_resp.get("storm_mode") != bool(v["expect_storm_mode"]):
            problems.append(f"{gate}/{vid}: expect_storm_mode mismatch")
        if "expect_modes" in v and list(go_resp.get("invalid_indices") or []) != [int(x) for x in v["expect_modes"]]:
            problems.append(f"{gate}/{vid}: expect_modes mismatch")
        if "expect_mode" in v and int(go_resp.get("mode", -1)) != int(v["expect_mode"]):
            problems.append(f"{gate}/{vid}: expect_mode mismatch")
        if "expect_score" in v and int(go_resp.get("score", -1)) != int(v["expect_score"]):
            problems.append(f"{gate}/{vid}: expect_score mismatch")
        if "expect_peer_exceeded" in v and go_resp.get("peer_exceeded") != bool(v["expect_peer_exceeded"]):
            problems.append(f"{gate}/{vid}: expect_peer_exceeded mismatch")
        if "expect_global_exceeded" in v and go_resp.get("global_exceeded") != bool(v["expect_global_exceeded"]):
            problems.append(f"{gate}/{vid}: expect_global_exceeded mismatch")
        if "expect_quality_penalty" in v and go_resp.get("quality_penalty") != bool(v["expect_quality_penalty"]):
            problems.append(f"{gate}/{vid}: expect_quality_penalty mismatch")
        if "expect_disconnect" in v and go_resp.get("disconnect") != bool(v["expect_disconnect"]):
            problems.append(f"{gate}/{vid}: expect_disconnect mismatch")
        if "expect_rate" in v:
            if abs(float(go_resp.get("rate", 0.0)) - float(v["expect_rate"])) > 1e-9:
                problems.append(f"{gate}/{vid}: expect_rate mismatch")
        if "expect_missing_fields" in v:
            if sorted([str(x) for x in (go_resp.get("missing_fields") or [])]) != sorted([str(x) for x in v["expect_missing_fields"]]):
                problems.append(f"{gate}/{vid}: expect_missing_fields mismatch")
        if "expect_grace_active" in v and go_resp.get("storm_mode") != bool(v["expect_grace_active"]):
            problems.append(f"{gate}/{vid}: expect_grace_active mismatch")
        if "expect_evict_order" in v and list(go_resp.get("evict_order") or []) != [str(x) for x in v["expect_evict_order"]]:
            problems.append(f"{gate}/{vid}: expect_evict_order mismatch")
        if "expect_retained_chunks" in v:
            if sorted([int(x) for x in (go_resp.get("retained_chunks") or [])]) != sorted([int(x) for x in v["expect_retained_chunks"]]):
                problems.append(f"{gate}/{vid}: expect_retained_chunks mismatch")
        if "expect_prefetch_targets" in v:
            if sorted([int(x) for x in (go_resp.get("prefetch_targets") or [])]) != sorted([int(x) for x in v["expect_prefetch_targets"]]):
                problems.append(f"{gate}/{vid}: expect_prefetch_targets mismatch")
        if "expect_discarded_chunks" in v:
            if sorted([int(x) for x in (go_resp.get("discarded_chunks") or [])]) != sorted([int(x) for x in v["expect_discarded_chunks"]]):
                problems.append(f"{gate}/{vid}: expect_discarded_chunks mismatch")
        if "expect_retained_peer" in v and go_resp.get("retained_peer") != str(v["expect_retained_peer"]):
            problems.append(f"{gate}/{vid}: expect_retained_peer mismatch")
        if "expect_duplicates_dropped" in v and int(go_resp.get("duplicates_dropped", -1)) != int(v["expect_duplicates_dropped"]):
            problems.append(f"{gate}/{vid}: expect_duplicates_dropped mismatch")
        if "expect_penalized_peers" in v:
            if sorted([str(x) for x in (go_resp.get("penalized_peers") or [])]) != sorted([str(x) for x in v["expect_penalized_peers"]]):
                problems.append(f"{gate}/{vid}: expect_penalized_peers mismatch")
        if "expect_replaced" in v and go_resp.get("replaced") != bool(v["expect_replaced"]):
            problems.append(f"{gate}/{vid}: expect_replaced mismatch")
        if "expect_total_fee" in v and int(go_resp.get("total_fee", -1)) != int(v["expect_total_fee"]):
            problems.append(f"{gate}/{vid}: expect_total_fee mismatch")
        if "expect_counted_bytes" in v and int(go_resp.get("counted_bytes", -1)) != int(v["expect_counted_bytes"]):
            problems.append(f"{gate}/{vid}: expect_counted_bytes mismatch")
        if "expect_ignored_overhead_bytes" in v and int(go_resp.get("ignored_overhead_bytes", -1)) != int(v["expect_ignored_overhead_bytes"]):
            problems.append(f"{gate}/{vid}: expect_ignored_overhead_bytes mismatch")
        if "expect_commit_bearing" in v and go_resp.get("commit_bearing") != bool(v["expect_commit_bearing"]):
            problems.append(f"{gate}/{vid}: expect_commit_bearing mismatch")
        if "expect_prioritize" in v and go_resp.get("prioritize") != bool(v["expect_prioritize"]):
            problems.append(f"{gate}/{vid}: expect_prioritize mismatch")
    elif op == "nonce_replay_intrablock":
        go_dup = sorted([int(x) for x in (go_resp.get("duplicates") or [])])
        rust_dup = sorted([int(x) for x in (rust_resp.get("duplicates") or [])])
        if go_dup != rust_dup:
            problems.append(f"{gate}/{vid}: duplicates mismatch go={go_dup} rust={rust_dup}")
        if "expect_duplicates" in v:
            exp_dup = sorted([int(x) for x in v["expect_duplicates"]])
            if go_dup != exp_dup:
                problems.append(f"{gate}/{vid}: expect_duplicates mismatch")
    elif op == "timestamp_bounds":
        # ok/err parity is already checked above.
        pass
    elif op == "determinism_order":
        go_sorted = go_resp.get("sorted_keys") or []
        rust_sorted = rust_resp.get("sorted_keys") or []
        if go_sorted != rust_sorted:
            problems.append(
                f"{gate}/{vid}: sorted_keys mismatch go={go_sorted} rust={rust_sorted}"
            )
        if "expect_sorted_keys" in v and go_sorted != v["expect_sorted_keys"]:
            problems.append(f"{gate}/{vid}: expect_sorted_keys mismatch")
    elif op == "validation_order":
        go_first = go_resp.get("first_err")
        rust_first = rust_resp.get("first_err")
        if go_first != rust_first:
            problems.append(
                f"{gate}/{vid}: first_err mismatch go={go_first} rust={rust_first}"
            )
        go_eval = go_resp.get("evaluated") or []
        rust_eval = rust_resp.get("evaluated") or []
        if go_eval != rust_eval:
            problems.append(
                f"{gate}/{vid}: evaluated mismatch go={go_eval} rust={rust_eval}"
            )
        if "expect_first_err" in v and go_first != v["expect_first_err"]:
            problems.append(f"{gate}/{vid}: expect_first_err mismatch")
        if "expect_evaluated" in v and go_eval != v["expect_evaluated"]:
            problems.append(f"{gate}/{vid}: expect_evaluated mismatch")
    elif op == "htlc_ordering_policy":
        go_called = bool(go_resp.get("verify_called", False))
        rust_called = bool(rust_resp.get("verify_called", False))
        if go_called != rust_called:
            problems.append(
                f"{gate}/{vid}: verify_called mismatch go={go_called} rust={rust_called}"
            )
        if "expect_verify_called" in v and go_called != bool(v["expect_verify_called"]):
            problems.append(f"{gate}/{vid}: expect_verify_called mismatch")
    elif op == "vault_policy_rules":
        # ok/err parity is already checked above.
        pass

    return problems, False


def normalize_validation_result(
    result: Union[List[str], Tuple[List[str], bool]]
) -> Tuple[List[str], bool]:
    if isinstance(result, tuple):
        return result
    return result, False


class LoadedFixture(NamedTuple):
    filename: str
    sha256: str
    data: Dict[str, Any]


class GoFieldSpec(NamedTuple):
    key: str
    kind: str
    expected: Any
    presence: str
    alias_key: Optional[str] = None
    not_equal: Optional[Any] = None


class GoExpectation(NamedTuple):
    ok: bool
    err: Optional[str]
    fields: Tuple[GoFieldSpec, ...]
    allow_diagnostics: bool = False


class GoRunContext(NamedTuple):
    source_file: str
    source_sha256: str
    dispatched: List[Tuple[str, str]]
    completed: List[Tuple[str, str]]
    expectation: Optional[GoExpectation] = None


GO_UNCONDITIONAL_ZERO_KEYS = frozenset({"weight", "anchor_bytes", "da_bytes"})
_INPUT_EXPECTED_KEYS = frozenset({"expected_prev_hash", "expected_target"})
_SCALAR_TYPES: Dict[str, type] = {"bool": bool, "int": int, "str": str}
_LIST_ELEM_TYPES: Dict[str, type] = {
    "list_int_sorted": int, "list_int_ordered": int, "list_str_sorted": str,
    "list_str_ordered": str, "list_bool_ordered": bool, "b64_u8_ordered": int,
}

GO_REVIEW_INVENTORY_SHA256: Dict[str, str] = {
    "CV-BLOCK-BASIC.json": "5d1d76b21dbc6054d7cc1a09646ec001c9a833d399eb40ca7bc135fd9b673631", "CV-CANONICAL-INVARIANT.json": "453476138c6b54ee999dd91187585531969951216b95f7269eeaefea80418646",
    "CV-COMPACT.json": "06b70f90da4329da1e6d421eccc0bdb5dfa3e5f12e6e7fb58d58516d21ba65ab", "CV-COVENANT-GENESIS.json": "5743b39d94daca0bb035ea6a85fc6a0ced39b6251ae050555f806f851dd5e1ee",
    "CV-DA-FEE-FLOOR.json": "39ee0fb7f3913b0fe940d1017d99456938e3cad427e5c85980a413a2d22bd1cf", "CV-DA-INTEGRITY.json": "7bd16377a08fb47f4a4ecef027796ac942b99c310ccc714b6d5d532f6484338d",
    "CV-DA-STRESS.json": "60fef07be0b895a82fdd080bc74af11a526034477200c6eabfe4b55622d5a2af", "CV-DETERMINISM.json": "4c41bca307e30d4afcaf3b519abbeb98a9212f2903f6158f28dd469b5636d22a",
    "CV-DEVNET-CHAIN.json": "afd53f60a7757493fe30045bbcf5b5bd39db13512e5741c865b6695269ed08d9", "CV-DEVNET-GENESIS.json": "e70b4873ba2a6a98381f84872abab813571adb7bc37e47455ba9ee4cbcc678ed",
    "CV-DEVNET-MATURITY.json": "7d6d16adf033383b999f36c9aa4f6002c7fc8c16e2f1455d0d8f11932aefb901", "CV-DEVNET-SIGHASH-CHAINID.json": "417d6e485eabbf4bd0467d375b6c79ca6f87051f67716198c5d8a4ce7e2d0b14",
    "CV-DEVNET-SUBSIDY.json": "a6788b9f5b73d6a160d30d89fb793d52d7b724b503307b84025e46f006c84e22", "CV-FEATUREBITS.json": "812e2715ad2053253bf4991fa1697631a843bd96e2ee3147ff00199956486876",
    "CV-FLAGDAY.json": "8d4fd5e3df373d0f378c794383b76c6f6105bb7d0baf5964d927d8d91072622a", "CV-FORK-CHOICE.json": "c85619d859d73c97985c8e577ea72ae9017d148d6668e4a819e2174000376652",
    "CV-HTLC-ORDERING.json": "f1d100e5eec61efac133171613bc7fadc1878bc7e99cb796e1c0acdb7e17c4da", "CV-HTLC.json": "3c29f53c89b74f430e3d78de1a95e738367ead505766356c0870854456b3f807",
    "CV-MEMPOOL.json": "edf6bcb981466754ac6a15ab47f25118292babb31bf59430b18d8c87f4a93b5c", "CV-MERKLE.json": "422c2007e8f1920c1cbc0118af14ef2da897499dfd21470e1165808ca7e0ecb6",
    "CV-MULTISIG.json": "32aecfc21578e99584b45d077440e5235403f8b6f468fb1cd4c8b6fd88cdcf53", "CV-NATIVE-ROTATION-CREATE.json": "ff95c153921885a69bd3c5b699ee1c3d27fa51a00aed0d27d2d34cfceb3397a7",
    "CV-NATIVE-ROTATION-CUTOFF.json": "1e4ee2ca3c2ae1e652059b0ce740b07ac4e778011223caa05ca03c8f6f9492d8", "CV-NATIVE-ROTATION-DESCRIPTOR.json": "e36d79455f49b7c5ebd80c298be0193976acfe5e9ea460a436144c79d66a6803",
    "CV-NATIVE-ROTATION-SPEND.json": "d2bb1dd94df489f2423ca56de6c3c4a3264d714b092400c8ec02ffccd4e594b7", "CV-NATIVE-ROTATION-SUNSET.json": "f0c485eb98625a974eeb542570ee04dfc60c3fa32dc3ebfc30986a9d832e5a21",
    "CV-NATIVE-ROTATION-WEIGHT.json": "7f0b130eea8ccc257570c174a536ffe1cd67e3fdcd5eef55ac73376d837fb75c", "CV-OUTPUT-DESCRIPTOR.json": "4bec26209c3bcf93a0aff32b587d0bc8969d198c3a32dcd1b88bdbadc9fc72f7",
    "CV-PARSE.json": "dd2a640175e0ff6d222a457af4772ad124287125286fe9f5398b4660af7c403e", "CV-POW.json": "97438211cba94d5b4dada4967e9f1defd446c46df2ffeb69f75dc23824544979",
    "CV-PV-CACHE.json": "52f403ef229f95d3ff388fb9759872e1a52df00d2100ccbca248f4ead245ae9a", "CV-PV-CURSOR.json": "ddd7c0a83a27bd783cbfd060e17fc47576c2511adf959990adf034de8dac5335",
    "CV-PV-DA.json": "d6674b863ac491ac30d6ce586ccc56a16a20ce3dde415b58028831616a72670b", "CV-PV-DAG.json": "fa61429ae79341fc394f59d6176b76695d6887a8114efba18490df04b2aec69e",
    "CV-PV-ERR.json": "e402682e3247245ea2adfbaa630a88f1b939eb52d6298a31413a70e2fc22d553", "CV-PV-MIXED.json": "cd8b8819cb60047acb604cd2f30eafcbb9fbe475f71de453b610b188717d238e",
    "CV-PV-STRESS.json": "645663b96d807a943462a3b268c17ebcf08572860751e24765b2b31796d526ea", "CV-REPLAY.json": "8e262635ed6cd804ce1f1db38bb8a5f0c038dfcc8edb25db283076ecd583a64a",
    "CV-SIG.json": "e6619d7af5983e595b369c664ec32ecaeb04f191a4fd25c03606289457b46307", "CV-SIGHASH.json": "c793fffb3fea766ab010d39623d0980e6623a431a4519b98b3495e37a3ab19fc",
    "CV-SIMPLICITY-EXEC.json": "83ade83a6416f2ea1f8457fe854e4daaab418bd8227f2344fe06e57cc0270226", "CV-SUBSIDY.json": "6c26944af883f16a8f2c851908abfd43cedbd9866965085cc04e106de61b7ccc",
    "CV-TIMESTAMP.json": "d29074fac6031f0a27fb420485430cd98cee3ec1fe8e6294a490434aff40bb59", "CV-UTXO-BASIC.json": "78711f521cd3f3733465f0232fbac89f0af1073acaad256311a774993e93cf96",
    "CV-VALIDATION-ORDER.json": "944752b22db81ff93fcfb8165f50083081ff39909eedd6e025a29dbaa7f65fce", "CV-VAULT-POLICY.json": "5bfae7ae4ddcaa1ef85446dca29c56c3b9a7ce4411be6681b7ab0c8036a123a9",
    "CV-VAULT.json": "e36ca1392aee4f91938cce5f827de621401ed08c3be818d4391458a952e65406", "CV-WEIGHT.json": "9f20f97e6470c238170a6cdb0ce1f9dce1ddebb84ad825d4bcf56254d320c7eb",
}

GO_DEVNET_SUBSIDY_DIGESTS: Tuple[str, ...] = tuple((
    "a26ade4263f7659ef250d13c05a05137c61e223d1fdd585d0c70a5165a94bb5e e3b45b94fc9e0784d8265ceab6dfe3c34362b0997cbe2df89e6b9843d8c6cc97 0e0e309656dce49ea15010693e30941ace15596a64e7fb56fee43d11e95ca100 3de11e7ce9a04cef022ec7bc80186b04205a0fec035d022859715c1138af1436 43a070c3c8db16920c37a37153b7c5e64b54018c2d6fdb5e5f64b0ee644c6d68 "
    "70aeb2c10a9061d8d98b63321177d3bc76b0d0c863d2d715570e0d9f214e28e7 3e6adb9573e99da83fe31e8a9c732bef302ef8d63f3d879af84a9055ab77ed98 0e6619912808a705625e990c078ccff22ef933929b828d9d95ce8f006a6e41c5 0a5b908ec32852cab96ef9eb6ca0e4fdc65590d027cd6240040d9bd7e21a2eba fe633d0468a0fd01f7e0cf23f4fbeede2b29dc4a9c3b2eaaa41c1f84dd869d4a "
    "24e40a5948b0187ea70e87d7451ff41f248a1b48b1ba54d5e85f259fd534764b 1f584c93bc87ffe68ee7950f3a34b6ff2a2998c960abb05ec3bf71f07aaee077 6f3c48bcf00169ebfce6b0906ac9c8431acf9b2944dbe3560a55b496e2b96cfd fe906c2eb978570ae8c922549cc61f694b2a058557e80b0286b98fdbcb9e35e0 c61e6d409ca2d8ed5b0b6f47abc151ada0be0b41a28166f784ddfcdb028ee5c6 "
    "d52120464cda41fdcb4afa6ce95ed9c8bd8fa049ab4d8c4cefde1d00f598d4ea f33b7baa7127c3b9cf695d3c3491ccfb6af3d9965888264d8bd3e97f67fb76d5 574ea15678d50f177a78bc63ebe212a0c8148d9d7d04ae45fcbb436b8318bf6f 54a80d476b2fb23ebaa26826b7e5fc849266dc9e49aa54332c80cb3dcb223951 63cfe93d1208977649cfdfe495044904c6ad784d363982a16784a0cc359ace54 "
    "0e488fe1ea5c3fb8c7013682cf4a9ae35cc684a0690acc8f253ce634908b0f86 0ff9dcd83b5a98313d20846d377a1876bacf030c586b84ecfffb7474b8f3ded5 cc4e017c508ea71d6cc6e76c58faa12089bade3cfff597e24fb5c26bb895dd4e 1e81398e90c0c73588c6d9a7d1d4a941a4685e916f5fada36c73051f20421987 65dd6902b547c061872907eae0011e37bfc6bb3cd9dff4ef0e6ada611f47c2c3 "
    "564b1e165cfcb5d4f00f179bf1f786b1d8a9cc1258d20de8afbadd543822fa3c 5cbef7831a24e524194d6fb50dffea87940c4f6edccb993c9b73fefae18db632 2a7d9d7cac138b4b5bc054c9d42614e47e19d53d51d1e792a38ac41f315fe0b0 99fa50706ef5cc003b0022f51e24315429db9319c1076079bf406d645aa3f0a0 881f274bb1ed1e4f857813f6272a066db2dbfbaa281959452ce1b5b0c314406b "
    "41048031c9dc7bcc3881bb455397a0f19d2ae4d636fb2a2e03ebfe04850777f9 8cb87e51189d33905e51413a042bc9c28132d4f9f88dc2693c25eb5ec1359e53 911018f957cdf3de4b1981b01b47b73fb76ae0537ed7cecc1066bb491ffa6c19 0e0f08727030becec1a9a9862cf41f9e90ce3f8448cc77f0b18e05f164ee44d6 5c63fb4ee0d2eedb8880941b72fc8f05761bb7c3f1899190ce91fc0df01f7b96 "
    "efb8ded8a08099f079b4aca1f0124fc83cde8b48676cb629ec3c75fb4b71653b 5497df1dc8edf19c79bd66aced4a2bfd4d5ae8bc5ef36fca0acb2744b9c84975 96973f69a6fa6707067395ed7c2e76e81a4d5caa30b90b633c662893f83160c8 daf6d4d097947b4c3ae569266e7809e28b1046118a165ff3f159e9037ae5cefd 342998d6ada0737a681dc36fb979cf54f4f347c145c5795345fa9835b7e0f9eb "
    "653aa20dc324b71f48ef35f5e5775013e789447a5d1fe2a63c28df1af222567d faa8518ee3c8d61b362963cb14050a291f9334bd9bda9739a40be36c97a21031 37cb7233440a417426f021cc54388a6ab93434049e66e7178fd4d9394ed1df71 56182a9cb63dec30b2d50221e682ee3ad731b443f7e7fea9543fa81e50a0cfd4 a24aa4b89b6c11d9e1e668e01d7b98ef089cd9f29bc77f37e61c1921352e64db "
    "d3a515e5dd92c36fedda6b0977cc12496b210f5bd98643be9faced2f4a60cb9e 28330e47f642d594463ef254b9960a6e3b6418af60e1d563b409c5deb10fbc20 56dc0199376cc633dd8540bb5e1f4ba6f5f922f835b3dd4c0380e69472ad50aa 26b7f2ed1c9e15b075da64891e109f548b16fccefd66a3b8e880254fe1b7d6ec c8ca6c99bc9b1d5685da1490faaba820e4b8d20b19f4c2149043759891e29957 "
    "b975881e86519f80f57130baf21000c19810a2520088a492d489d20d5fef150c 4ed4d8910c049456838cd01e44928405399c8a86d6edb77677cdf533b41b8e02 4edd053bc80a33c87a08646e28fc709f1749254643f33beb1790837342b83e54 d5b782f6acea88c2cb9f36e1d6572ec2529e462164e9f409109c8b0b08f90f03 0248cc55cf883e23dab1693e53a22f6b6add086bd9aa28857eea7f7ac39561c7 "
    "cfc4694f25f2602280ab608ac7efb69b1657d472b31c439de205a7a6259187f8 667fc34342a41d375161d040194887be2dc2dc6cf95078c1126060f2731c7a67 7601eb8485dc0f3dec500d53fe23bc5a15410e0ec374b7398f415752f8fbb4ae 05d9a17d12c16b6aa7cc72bf8fa05005891a8fa7fdf15c0fcd862173b6d53357 322f6acc1b32ae4aeafaa174864bf8696795e2b178193712827116f9903c8e09 "
    "ee96708083cf68943978bcea5d569d4e7e8fcf9d16fea3350998a603a4aa84b6 c84808530f6a9d5afc5b58ae209859737d988bcb575ee0b815529bdd0c516ea0 a27cf6d5e7a28f046d4664728b4e7d01c47dc96c272419b571b4c35cf8127379 55419aa8f76ce4d33bace09624972048cd57ae3890759a5ab6c2f50db2640991 db85622601e2be7161fcdbb8ff54e0c1e355c6c6d1ae4bc947fcc52ee4e19c7d "
    "2ed7de892074750b225055433a06804446a6097dca43ec9be32d3e94124b8639 c4c8847ecd95e7dd06fea54e20a344aadae8a98bb6f019c5fd27f660965b36e4 405ee6e3c9d824e35ea4132bd0e09c1ff46c9e144a3d2d069f25966bf9f8fffc e405aa68b29db5890831cd84362fe878fe1af350b4e2a367a460fdb8732aedc4 a3f60079cf3477b9afc4215b26ac6f7b758b1b9f059332925e1015321c7e8aac "
    "2005027d53025428e2a476f2d8f13fa3a154063732bc985939dcab7f03e5a455 9edf8ff046248ce039e09a6d4c709c6c275c6ebe7e0eebe40695e25f209c91c9 6685439a8d269015f53f3edbbfbbf579342236c4ea2609079442f50360c38a63 2e08c339f745e780a25b70e985d60a9d4f071959d7a50b0505f11bf0313cab40 ff5f074070b381df8fa29e77d05369d2dae7db131f7c0267d3840590f4af38dc "
    "2eb57718cf1e4232166d5a74d3dac9709ddeb9b3a927a1c6daa1cb0b28e948c4 09269c6a03a13ebd67b61994c0682e5199c5ac8da43971e5c1925b29e8582976 20d80eed5a891cab4bb1598e00a4e4f4e8c2ae2aafe9b6b49b29473957a22bb3 17620f65da8f55049c59f1d9ceb2aac811edccb20700cff736e08f9ad1449277 27ccbeb86b2519dae5d76b217d5acbb38e9e8177de5959e3dcc9c691a6e486e5 "
    "2f1a3f99aa18c03e4f369204c37638870c2506df22e7ad7ab4e0c29d2f0a618c adc669308f2d9fe3d0264f44315292708cd5dffd9d0e38489536b577ebfd604e 5f24f1d866fa510e9093c7d791ae730696c52890d8d95bbb03eecd3e8c747b3e 52ca18cf92b4a00a9d058f41043f00e289219ff0721656e12a724be766ea3e03 cda5588c55170290a69d4be2a25574280f92cde6e986930c18d4d1a52636d01f "
    "12c71359c5b9776f7b8da2bbd711ced79232b7c76dd2a8e20a3d46993e9ad6df bf747563ef40e7b041751786c714601351e65d2d94227f62a87d2c86ac960152 d7c2ae5d0fc8daed31e5da61e1785054816b81aa5ec93fdb2d0afd92647b6b0a 253c43babec19dc2aa6527b0f53123ef3624d0ced49a6d1d0e3d1a2e4d6d8a49 8b9fe80a9f08de27716490d1e113e3cb1f25f806d6fc1fbf8758b84c15355448 "
    "6f7789e82439e14c4ae5def42eb47d46d660b660769fb42bcf42b70cce36bbd0 47f9598aad610c363ee07a7279578efa341f77ffcb4ffa5c20d40dc87f3e2980 7483033352bb1297a5d0264d6c03a0beedd900dc65ac41319fb4635e26ddb5d8 fd0dd3947081bdd9d5f6327de8aeb521765a6531edaac4390407050101d1c776 afe16be5e3241f2d49786efb6be41cf2507c433b15526fe941cd05b17d57d1ca "
    "77f7efd61e42bca599da7e0ec6ad2e05f28b4db5651497db3cd5eb2f057d6a5b a05da96aad922f4044627e86f93bcd200774fe12a1610b3d71b9154f2aa5eff7 c8102b5f883f8342557ae7b5cd250b86f1136589d0d4249e0850fe99eebfb34e d5d23325ae75fb21c83823524f8975b08ba2adb13b1e1a6e80a246cafcfa3281 5f4259b60f2f78279716e5f584ef047ab6bf523391e3d6744c1c2b309051d201"
).split())

_FB_WIN = {"signal_window": 2016, "signal_threshold": 1815}
_FB_LOCK = {**_FB_WIN, "estimated_activation_height": 4032}
_PARSE_BIG = {"consumed": 50022, "txid": "d205b2f6296a4cc1e4ec65d1b80309ed98d3a1c03d241c675ff761c6a4502bc0", "wtxid": "1f212a9c463bc752002a1e31c7a78a11882780744b5e602157b14d222c403ebe"}
_FD_S0 = {"state": "STARTED", "boundary_height": 0, "prev_window_signal_count": 0, **_FB_WIN}
_FD_S2 = {"state": "STARTED", "boundary_height": 2016, "prev_window_signal_count": 0, **_FB_WIN}
_FD_L2 = {"state": "LOCKED_IN", "boundary_height": 2016, "prev_window_signal_count": 1815, **_FB_LOCK}
_FD_D2 = {"state": "DEFINED", "boundary_height": 2016, "prev_window_signal_count": 0, **_FB_WIN}
_SUB_U128_DIG = "49904aaf64f94e37e897596a6f41684f7d1e64b85c71787cf29a55cb10b2aa12"

_GO_SUPPLEMENT_GROUPS: Tuple[Tuple[str, Dict[str, Dict[str, Any]]], ...] = (
    ("CV-CANONICAL-INVARIANT", {"CV-CI-01": {"consumed": 21}, "CV-CI-02": {"consumed": 279}, "CV-CI-03": {"consumed": 129}, "CV-CI-04": _PARSE_BIG}),
    ("CV-COMPACT", {"CV-C-03": {"consumed": 21}, "CV-C-04": {"consumed": 21}, "CV-C-09": {"checkblock_results": []}, "CV-C-10": {"ttl_reset_count": 1, "checkblock_results": []}, "CV-C-11": {"ttl": 3, "ttl_reset_count": 1}, "CV-C-14": {"pinned": False, "checkblock_results": []}, "CV-C-23": {"err": "missing telemetry fields"}, "CV-C-24": {"fill_pct": 93.75, "admit": True}, "CV-C-25": {"fill_pct": 93.75}}),
    ("CV-DA-INTEGRITY", {"CV-DA-01": {"block_hash": "ed8fcb744b285b0706f0bddba0da726234cbaa7b69d720d8ad96b2584cc4d987"}}),
    ("CV-DA-STRESS", {"CV-DA-STRESS-05": {"admit": True}}),
    ("CV-DEVNET-GENESIS", {"DEVNET-GENESIS-01": {"digest": "8b172fb3a5e70b56de9ae78ce750c04eccbc4dd8b3be55751252e5a1b4f2e752"}}),
    ("CV-FEATUREBITS", {**{k: _FB_WIN for k in ("CV-FB-02-started-at-first-boundary", "CV-FB-03-single-step-no-double-transition", "CV-FB-04-lock-in", "CV-FB-05-locked-in-to-active", "CV-FB-06-timeout-to-failed")}, "CV-FB-07-lock-in-wins-over-timeout": _FB_LOCK, "CV-FB-08-non-boundary-height-rule": _FB_LOCK}),
    ("CV-FLAGDAY", {"CV-FD-01-pre-activation": _FD_S0, "CV-FD-02-at-activation": _FD_S0, "NEG-FD-PRE-ACTIVATION-ZERO-HEIGHT": _FD_S0, "CV-FD-03-signaling-ignored-low": _FD_S2, "CV-FD-07-non-boundary-height-rule": _FD_S2, "CV-FD-04-signaling-ignored-high": _FD_L2, "CV-FD-05-pre-activation-even-if-locked-in": _FD_L2, "CV-FD-06-consensus-active-even-if-defined": _FD_D2}),
    ("CV-FORK-CHOICE", {"CV-FC-03": {"chainwork": "0x3"}, "CV-FC-EQUAL-WORK-TIE-BREAK": {"chainwork": "0x2"}, "CV-FC-EQUAL-WORK-TIE-BREAK-REVERSED": {"chainwork": "0x2"}, "CV-FC-HEAVIER-WINS-DISTINCT-TIPS": {"chainwork": "0x2"}, "CV-FC-THREE-CHAIN-HEAVIEST": {"chainwork": "0x200"}, "CV-FC-SHORT-HEAVY-BEATS-LONG-LIGHT": {"chainwork": "0x10"}}),
    ("CV-PARSE", {"PARSE-01": {"consumed": 21}, "PARSE-16": _PARSE_BIG}),
    ("CV-REPLAY", {"CV-RP-04": {"block_hash": "b6c6d4e0cd9c2906ec6a3d42a4fb9d1adbf1abc7456ab9b7b20e939cba7404ed"}}),
    ("CV-SUBSIDY", {"CV-SUB-01": {"digest": "388ee6d92f583a8bdfd1cfb7b878f3cb10e2f6a6d1325cab385a459d60b7c5ca"}, "CV-SUB-U128-01": {"already_generated": "0", "already_generated_n1": "4673004150", "digest": "748809b8d830a69d8c3b3a07e164d2c4c6f8dccfc3c89a333e02b3d62a8682cc"}, "CV-SUB-SUPPLY-U128-01": {"digest": _SUB_U128_DIG}, "CV-SUB-SUPPLY-U128-02": {"digest": _SUB_U128_DIG}, "CV-SUB-U128-03": {"block_hash": "50fff8d8308d0113b1f20d5e20e653c26af564ed2389fc04c94674f34a4264f0"}}),
    ("CV-TIMESTAMP", {"CV-TS-05": {"block_hash": "fe52935e40dd0905d586cee7dfcf61cef2af01ec6b3786eb53b390878bdb5aa4"}}),
    ("CV-VALIDATION-ORDER", {"CV-VO-01": {"err": "BLOCK_ERR_PARSE"}, "CV-VO-02": {"err": "BLOCK_ERR_TARGET_INVALID"}, "CV-VO-03": {"err": "BLOCK_ERR_WEIGHT_EXCEEDED"}, "CV-VO-04": {"err": "TX_ERR_SIG_INVALID"}, "CV-VO-05": {"err": "BLOCK_ERR_WEIGHT_EXCEEDED"}}),
)

_SIG02_STALE = ("CV-SIG.json", {"expect_fee": 10, "expect_utxo_count": 1})
GO_STALE_NEGATIVE_METADATA: Dict[Tuple[str, str], Tuple[str, Dict[str, Any]]] = {
    ("CV-SIG", "CV-SIG-01"): ("CV-SIG.json", {"expect_consumed": 7247, "expect_txid": "d205b2f6296a4cc1e4ec65d1b80309ed98d3a1c03d241c675ff761c6a4502bc0", "expect_wtxid": "7adab61dc9b6d4c0ee6e576da8eca499747a75353d54255485dc890f03a0acf6"}),
    ("CV-SIG", "CV-SIG-02a"): _SIG02_STALE, ("CV-SIG", "CV-SIG-02b"): _SIG02_STALE, ("CV-SIG", "CV-SIG-02d"): _SIG02_STALE,
    ("CV-SUBSIDY", "CV-SUB-04"): ("CV-SUBSIDY.json", {"expect_block_hash": "d2b7fac1efd0cf0f964e75703ef67d9591015e7bbc194453c4e6d72884859e61"}),
    ("CV-UTXO-BASIC", "CV-U-COINBASE-IMMATURE-02"): ("CV-UTXO-BASIC.json", {"expect_fee": 100, "expect_utxo_count": 0}),
    ("CV-WEIGHT", "WEIGHT-02"): ("CV-WEIGHT.json", {"expect_anchor_bytes": 0, "expect_da_bytes": 0, "expect_weight": 7476}),
}


def _build_go_supplements() -> Dict[Tuple[str, str], Tuple[str, Dict[str, Any]]]:
    out = {(g, vid): (f"{g}.json", vals) for g, rows in _GO_SUPPLEMENT_GROUPS for vid, vals in rows.items()}
    for idx, digest in enumerate(GO_DEVNET_SUBSIDY_DIGESTS, start=1):
        out[("CV-DEVNET-SUBSIDY", f"DEVNET-SUBSIDY-{idx:03d}")] = ("CV-DEVNET-SUBSIDY.json", {"digest": digest})
        if idx <= 10:
            out[("CV-DEVNET-CHAIN", f"DEVNET-CHAIN-{idx:02d}")] = ("CV-DEVNET-CHAIN.json", {"digest": digest})
    return out


GO_SUPPLEMENTS = _build_go_supplements()
GO_REFUSAL_PAYLOAD_OPS = frozenset({"htlc_ordering_policy", "nonce_replay_intrablock"})

_OP_EXPECT_KEY_OVERRIDES: Dict[Tuple[str, str], Tuple[str, ...]] = {
    ("compact_a_to_b_retention", "missing_indices"): ("expect_missing_chunks", "expect_missing_indices"),
    ("compact_grace_period", "storm_mode"): ("expect_grace_active", "expect_storm_mode"),
    ("compact_sendcmpct_modes", "invalid_indices"): ("expect_modes", "expect_invalid_indices"),
    ("compact_state_machine", "state"): ("expect_final_state", "expect_state"),
    ("output_descriptor_bytes", "descriptor_hex"): ("expected_hex", "expect_descriptor_hex"),
    ("output_descriptor_hash", "digest"): ("expected_hash", "expect_digest"),
}
_OP_RESP_ALIAS: Dict[Tuple[str, str], str] = {("compact_shortid", "short_id"): "digest", ("output_descriptor_bytes", "descriptor_hex"): "digest"}

GO_SIMPLE_OP_RULES: Dict[str, Tuple[Tuple[str, str, str], ...]] = {
    "block_basic_check": (("block_hash", "str", "omit_zero"),), "block_basic_check_with_fees": (("block_hash", "str", "omit_zero"),),
    "block_hash": (("block_hash", "str", "omit_zero"),), "compact_orphan_limits": (("admit", "bool", "omit_zero"),),
    "compact_a_to_b_retention": (("state", "str", "omit_zero"), ("retained_chunks", "list_int_sorted", "omit_zero"), ("missing_indices", "list_int_sorted", "omit_zero"), ("prefetch_targets", "list_int_sorted", "omit_zero"), ("discarded_chunks", "list_int_sorted", "omit_zero")),
    "compact_batch_verify": (("batch_ok", "bool", "omit_zero"), ("fallback", "bool", "omit_zero"), ("invalid_indices", "list_int_sorted", "omit_zero")),
    "compact_collision_fallback": (("request_getblocktxn", "bool", "omit_zero"), ("request_full_block", "bool", "omit_zero"), ("penalize_peer", "bool", "omit_zero")),
    "compact_duplicate_commit": (("retained_peer", "str", "omit_zero"), ("duplicates_dropped", "int", "omit_zero"), ("penalized_peers", "list_str_sorted", "omit_zero"), ("replaced", "bool", "omit_zero")),
    "compact_eviction_tiebreak": (("evict_order", "list_str_ordered", "omit_zero"),), "compact_shortid": (("short_id", "str", "omit_zero"),),
    "compact_grace_period": (("storm_mode", "bool", "omit_zero"), ("score", "int", "omit_zero"), ("disconnect", "bool", "omit_zero")),
    "compact_orphan_storm": (("fill_pct", "float", "omit_zero"), ("storm_mode", "bool", "omit_zero"), ("admit", "bool", "omit_zero")),
    "compact_peer_quality": (("score", "int", "omit_zero"), ("mode", "int", "omit_zero")),
    "compact_pinned_accounting": (("counted_bytes", "int", "omit_zero"), ("admit", "bool", "omit_zero"), ("ignored_overhead_bytes", "int", "omit_zero")),
    "compact_prefetch_caps": (("peer_exceeded", "bool", "omit_zero"), ("global_exceeded", "bool", "omit_zero"), ("quality_penalty", "bool", "omit_zero"), ("disconnect", "bool", "omit_zero")),
    "compact_prefill_roundtrip": (("missing_indices", "list_int_sorted", "omit_zero"), ("reconstructed", "bool", "omit_zero"), ("request_full_block", "bool", "omit_zero")),
    "compact_state_machine": (("state", "str", "omit_zero"), ("evicted", "bool", "omit_zero"), ("pinned", "bool", "omit_zero"), ("ttl", "int", "omit_zero"), ("ttl_reset_count", "int", "omit_zero"), ("checkblock_results", "list_bool_ordered", "omit_zero")),
    "compact_storm_commit_bearing": (("storm_mode", "bool", "omit_zero"), ("commit_bearing", "bool", "omit_zero"), ("prioritize", "bool", "omit_zero")),
    "compact_telemetry_rate": (("rate", "float", "omit_zero"),), "compact_total_fee": (("total_fee", "int", "omit_zero"),),
    "compact_witness_roundtrip": (("roundtrip_ok", "bool", "omit_zero"), ("wire_bytes", "int", "omit_zero")),
    "connect_block_basic": (("sum_fees", "u128_str", "omit_zero"), ("utxo_count", "u64", "omit_zero"), ("already_generated", "u128_str", "required"), ("already_generated_n1", "u128_str", "required"), ("digest", "str", "omit_zero")),
    "determinism_order": (("sorted_keys", "list_str_ordered", "omit_zero"),), "fork_work": (("work", "str", "omit_zero"),),
    "fork_choice_select": (("winner", "str", "omit_zero"), ("chainwork", "str", "omit_zero")),
    "htlc_ordering_policy": (("verify_called", "bool", "omit_zero"),), "nonce_replay_intrablock": (("duplicates", "list_int_sorted", "omit_zero"),),
    "output_descriptor_bytes": (("descriptor_hex", "str", "omit_zero"),), "output_descriptor_hash": (("digest", "str", "omit_zero"),),
    "parse_tx": (("txid", "str", "omit_zero"), ("wtxid", "str", "omit_zero"), ("consumed", "int", "omit_zero")),
    "retarget_v1": (("target_new", "str", "omit_zero"),), "rotation_native_create_suites": (("suite_ids", "b64_u8_ordered", "omit_zero"),),
    "sighash_v1": (("digest", "str", "omit_zero"),), "witness_merkle_root": (("witness_merkle_root", "str", "omit_zero"),),
    "utxo_apply_basic": (("fee", "u128_str", "omit_zero"), ("utxo_count", "u64", "omit_zero")),
    "compact_chunk_count_cap": (), "covenant_genesis_check": (), "pow_check": (), "timestamp_bounds": (),
    "rotation_create_suite_check": (), "rotation_descriptor_check": (), "rotation_spend_suite_check": (), "vault_policy_rules": (),
}


def _is_valid_go_ident(val: Any) -> bool:
    if not isinstance(val, str) or not val or any(ch in val for ch in "\t\n\r\x00"):
        return False
    try:
        val.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def inventory_pairs_sha256(pairs: List[Tuple[str, str]]) -> str:
    parts: List[str] = []
    for gate, vid in pairs:
        if not _is_valid_go_ident(gate) or not _is_valid_go_ident(vid):
            raise ValueError(f"invalid identity pair ({ascii(gate)}, {ascii(vid)})")
        parts.append(f"{gate}\t{vid}\n")
    return hashlib.sha256("".join(parts).encode("utf-8")).hexdigest()


def load_go_fixtures(fixtures_dir: Optional[pathlib.Path] = None) -> List[LoadedFixture]:
    base_dir = FIXTURES_DIR if fixtures_dir is None else fixtures_dir
    loaded: List[LoadedFixture] = []
    for path in sorted(base_dir.glob("CV-*.json")):
        raw = path.read_bytes()
        parsed = _loads_strict_json(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError(f"{_safe_text(path.name)}: fixture root must be JSON object")
        if "gate" in parsed and not isinstance(parsed["gate"], str):
            raise ValueError(f"{_safe_text(path.name)}: fixture gate must be string")
        loaded.append(LoadedFixture(path.name, hashlib.sha256(raw).hexdigest(), parsed))
    return loaded


def check_review_inventory_manifest(loaded: List[LoadedFixture]) -> List[str]:
    seen = {item.filename: item.sha256 for item in loaded}
    problems = [f"inventory {fn}: expected sha256={sha} got={seen.get(fn)}" for fn, sha in sorted(GO_REVIEW_INVENTORY_SHA256.items()) if seen.get(fn) != sha]
    problems.extend(f"inventory {_safe_text(fn)}: unlisted fixture file" for fn in sorted(set(seen) - set(GO_REVIEW_INVENTORY_SHA256)))
    return problems


def _verify_covered_source(source_file: str, source_sha256: str, expected_file: str, prefix: str) -> Optional[str]:
    pinned = GO_REVIEW_INVENTORY_SHA256.get(expected_file)
    if not pinned or source_file != expected_file or source_sha256 != pinned:
        return f"{prefix}: source binding mismatch expected={expected_file}@{pinned} got={_safe_text(source_file)}@{_safe_text(source_sha256)}"
    return None


def _verify_stale_negative_row(gate: str, vid: str, v: Dict[str, Any], source_file: str, source_sha256: str) -> Tuple[Set[str], List[str]]:
    entry = GO_STALE_NEGATIVE_METADATA.get((gate, vid))
    if entry is None:
        return set(), []
    expected_file, pinned_fields = entry
    prefix = f"{_safe_text(gate)}/{_safe_text(vid)}"
    err = _verify_covered_source(source_file, source_sha256, expected_file, prefix)
    if err is not None:
        return set(), [err]
    problems = [f"{prefix}: stale metadata pin mismatch for {k}" for k, ev in pinned_fields.items() if k not in v or type(v[k]) is not type(ev) or v[k] != ev]
    return set(pinned_fields), problems


def _lookup_go_supplement(gate: str, vid: str, source_file: str, source_sha256: str, problems: List[str]) -> Dict[str, Any]:
    entry = GO_SUPPLEMENTS.get((gate, vid))
    if entry is None:
        return {}
    err = _verify_covered_source(source_file, source_sha256, entry[0], f"{_safe_text(gate)}/{_safe_text(vid)}")
    if err is not None:
        problems.append(err)
        return {}
    return entry[1]


def _is_typed_list(got: Any, elem_type: type) -> bool:
    return isinstance(got, list) and all(type(x) is elem_type for x in got)


def _as_finite_float(val: Any) -> Optional[float]:
    if type(val) not in (int, float):
        return None
    try:
        num = float(val)
    except OverflowError:
        return None
    return num if math.isfinite(num) else None


def _exp_numeric(kind: str, raw: Any, prefix: str, field: str, problems: List[str]) -> Any:
    if kind == "u128_str":
        return exact_uint(raw, problems, f"{prefix}: {field}")
    if kind == "u64":
        if type(raw) is int and 0 <= raw <= MAX_U64:
            return raw
        problems.append(f"{prefix}: {field} expected uint64 int, got {_safe_repr(raw)}")
        return None
    num = _as_finite_float(raw)
    if num is not None:
        return num
    problems.append(f"{prefix}: {field} expected finite number, got {_safe_repr(raw)}")
    return None


def _exp_list(kind: str, raw: Any, prefix: str, field: str, problems: List[str]) -> Any:
    elem_type = _LIST_ELEM_TYPES[kind]
    if not _is_typed_list(raw, elem_type):
        problems.append(f"{prefix}: {field} expected {elem_type.__name__} list, got {_safe_repr(raw)}")
        return None
    if kind == "b64_u8_ordered" and any(x < 0 or x > 255 for x in raw):
        problems.append(f"{prefix}: {field} byte out of range: {_safe_repr(raw)}")
        return None
    return list(raw)


def _parse_expected(kind: str, raw: Any, prefix: str, field: str, problems: List[str]) -> Any:
    if kind in ("u128_str", "u64", "float"):
        return _exp_numeric(kind, raw, prefix, field, problems)
    if kind in _SCALAR_TYPES:
        if type(raw) is _SCALAR_TYPES[kind]:
            return raw
        problems.append(f"{prefix}: {field} expected {kind}, got {_safe_repr(raw)}")
        return None
    return _exp_list(kind, raw, prefix, field, problems)


def _extract_field_source(v: Dict[str, Any], supp: Dict[str, Any], resp_key: str, expect_keys: Tuple[str, ...], prefix: str, problems: List[str]) -> Tuple[Any, Set[str]]:
    present = [k for k in expect_keys if k in v]
    if len(present) > 1:
        problems.append(f"{prefix}: conflicting alias keys {', '.join(map(_safe_text, present))}")
        return ABSENT, set(present)
    if present:
        key = present[0]
        if resp_key in supp:
            problems.append(f"{prefix}: conflicting fixture and supplement key {_safe_text(resp_key)}")
            return ABSENT, {key}
        return v[key], {key}
    return (supp[resp_key], set()) if resp_key in supp else (ABSENT, set())


def _parse_op_rule(op: str, rule: Tuple[str, str, str], v: Dict[str, Any], supp: Dict[str, Any], prefix: str, problems: List[str]) -> Tuple[Optional[GoFieldSpec], Set[str]]:
    resp_key, kind, presence = rule
    raw, used = _extract_field_source(v, supp, resp_key, _OP_EXPECT_KEY_OVERRIDES.get((op, resp_key), (f"expect_{resp_key}",)), prefix, problems)
    if raw is ABSENT:
        problems.append(f"{prefix}: missing expected authority for {resp_key}")
        return None, used
    parsed = _parse_expected(kind, raw, prefix, resp_key, problems)
    return (None, used) if parsed is None else (GoFieldSpec(resp_key, kind, parsed, presence, _OP_RESP_ALIAS.get((op, resp_key))), used)


def _parse_rule_seq(op: str, rules: Tuple[Tuple[str, str, str], ...], v: Dict[str, Any], supp: Dict[str, Any], prefix: str, problems: List[str]) -> Tuple[List[GoFieldSpec], Set[str]]:
    fields, consumed = [], set()
    for rule in rules:
        spec, used = _parse_op_rule(op, rule, v, supp, prefix, problems)
        consumed.update(used)
        if spec is not None:
            fields.append(spec)
    return fields, consumed


def _build_simple_op_fields(op: str, v: Dict[str, Any], supp: Dict[str, Any], expected_ok: bool, prefix: str, problems: List[str]) -> Tuple[List[GoFieldSpec], Set[str]]:
    rules = GO_SIMPLE_OP_RULES[op]
    if not expected_ok and op not in GO_REFUSAL_PAYLOAD_OPS:
        return [GoFieldSpec(k, kind, None, "absent", _OP_RESP_ALIAS.get((op, k))) for k, kind, _ in rules], set()
    return _parse_rule_seq(op, rules, v, supp, prefix, problems)


def _build_merkle_root_fields(op: str, v: Dict[str, Any], supp: Dict[str, Any], expected_ok: bool, prefix: str, problems: List[str]) -> Tuple[List[GoFieldSpec], Set[str]]:
    if not expected_ok:
        return [GoFieldSpec("merkle_root", "str", None, "absent")], set()
    spec, consumed = _parse_op_rule(op, ("merkle_root", "str", "omit_zero"), v, supp, prefix, problems)
    if spec is None:
        return [], consumed
    if "expect_not_merkle_root" in v:
        consumed.add("expect_not_merkle_root")
        not_eq = _parse_expected("str", v["expect_not_merkle_root"], prefix, "expect_not_merkle_root", problems)
        spec = GoFieldSpec(spec.key, spec.kind, spec.expected, spec.presence, None, not_eq)
    return [spec], consumed


def _build_tx_weight_fields(op: str, v: Dict[str, Any], supp: Dict[str, Any], expected_ok: bool, prefix: str, problems: List[str]) -> Tuple[List[GoFieldSpec], Set[str]]:
    rules = (("weight", "u64", "required"), ("da_bytes", "u64", "required"), ("anchor_bytes", "u64", "required"))
    if not expected_ok:
        return [GoFieldSpec(k, "u64", 0, "required") for k, _, _ in rules], set()
    return _parse_rule_seq(op, rules, v, supp, prefix, problems)


def _build_sendcmpct_fields(op: str, v: Dict[str, Any], supp: Dict[str, Any], expected_ok: bool, prefix: str, problems: List[str]) -> Tuple[List[GoFieldSpec], Set[str]]:
    if not expected_ok:
        return [GoFieldSpec("invalid_indices", "list_int_ordered", None, "absent"), GoFieldSpec("mode", "int", None, "absent")], set()
    list_keys = {"expect_modes", "expect_invalid_indices"} & v.keys()
    if list_keys and "expect_mode" in v:
        problems.append(f"{prefix}: conflicting expect_modes and expect_mode")
        return [], list_keys | {"expect_mode"}
    rule, absent = (("invalid_indices", "list_int_ordered", "omit_zero"), GoFieldSpec("mode", "int", 0, "absent")) if list_keys else (("mode", "int", "omit_zero"), GoFieldSpec("invalid_indices", "list_int_ordered", [], "absent"))
    spec, used = _parse_op_rule(op, rule, v, supp, prefix, problems)
    return ([spec, absent] if spec is not None else [absent]), used


def _build_telemetry_fields(op: str, v: Dict[str, Any], supp: Dict[str, Any], expected_ok: bool, prefix: str, problems: List[str]) -> Tuple[List[GoFieldSpec], Set[str]]:
    if expected_ok and "expect_missing_fields" not in v:
        return [GoFieldSpec("missing_fields", "list_str_sorted", [], "omit_zero")], set()
    spec, used = _parse_op_rule(op, ("missing_fields", "list_str_sorted", "omit_zero"), v, supp, prefix, problems)
    return ([spec] if spec is not None else []), used


def _build_validation_order_fields(op: str, v: Dict[str, Any], supp: Dict[str, Any], expected_ok: bool, prefix: str, problems: List[str]) -> Tuple[List[GoFieldSpec], Set[str]]:
    eval_spec, consumed = _parse_op_rule(op, ("evaluated", "list_str_ordered", "omit_zero"), v, supp, prefix, problems)
    fields: List[GoFieldSpec] = [eval_spec] if eval_spec is not None else []
    if expected_ok:
        return fields + [GoFieldSpec("first_err", "str", None, "absent")], consumed
    first_spec, used = _parse_op_rule(op, ("first_err", "str", "omit_zero"), v, supp, prefix, problems)
    return (([first_spec] if first_spec is not None else []) + fields), consumed | used


def _append_featurebits_optional(op: str, state_val: Optional[str], v: Dict[str, Any], supp: Dict[str, Any], fields: List[GoFieldSpec], consumed: Set[str], prefix: str, problems: List[str]) -> None:
    if state_val == "LOCKED_IN":
        est_f, used = _parse_rule_seq(op, (("estimated_activation_height", "u64", "required"),), v, supp, prefix, problems)
        fields.extend(est_f)
        consumed.update(used)
    else:
        fields.append(GoFieldSpec("estimated_activation_height", "u64", None, "absent"))
    if "activation_height" not in v:
        fields.extend((GoFieldSpec("activation_height", "u64", None, "absent"), GoFieldSpec("consensus_active", "bool", None, "absent")))
        return
    act_f, used = _parse_rule_seq(op, (("activation_height", "u64", "required"), ("consensus_active", "bool", "required")), v, supp, prefix, problems)
    fields.extend(act_f)
    consumed.update(used)


_FB_BASE_RULES = (("state", "str", "omit_zero"), ("boundary_height", "u64", "required"), ("prev_window_signal_count", "u64", "required"), ("signal_window", "u64", "omit_zero"), ("signal_threshold", "u64", "omit_zero"))
_FB_ABSENT_KEYS = ("state", "boundary_height", "prev_window_signal_count", "signal_window", "signal_threshold", "estimated_activation_height", "activation_height", "consensus_active")


def _build_featurebits_fields(op: str, v: Dict[str, Any], supp: Dict[str, Any], expected_ok: bool, prefix: str, problems: List[str]) -> Tuple[List[GoFieldSpec], Set[str]]:
    if not expected_ok:
        return [GoFieldSpec(k, "str", None, "absent") for k in _FB_ABSENT_KEYS], set()
    fields, consumed = _parse_rule_seq(op, _FB_BASE_RULES, v, supp, prefix, problems)
    state_val = next((spec.expected for spec in fields if spec.key == "state"), None)
    _append_featurebits_optional(op, state_val, v, supp, fields, consumed, prefix, problems)
    return fields, consumed


def _build_simplicity_fields(op: str, v: Dict[str, Any], supp: Dict[str, Any], expected_ok: bool, prefix: str, problems: List[str]) -> Tuple[List[GoFieldSpec], Set[str]]:
    if expected_ok:
        return _parse_rule_seq(op, (("accepted", "bool", "required"), ("final_counter", "u64", "required")), v, supp, prefix, problems)
    fields, consumed = [], set()
    for key, expect_key, kind in (("accepted", "expect_accepted", "bool"), ("final_counter", "expect_final_counter", "u64")):
        if expect_key not in v:
            fields.append(GoFieldSpec(key, kind, None, "absent"))
            continue
        consumed.add(expect_key)
        parsed = _parse_expected(kind, v[expect_key], prefix, key, problems)
        if parsed is not None:
            fields.append(GoFieldSpec(key, kind, parsed, "required"))
    return fields, consumed


_RELAY_META_RULES = (("policy_entrypoint", "str", "omit_zero"), ("mutation_checked", "bool", "omit_zero"), ("mutated", "bool", "required"), ("pool_len_before", "int", "required"), ("pool_len_after", "int", "required"), ("duplicate_conflict_capacity_checked", "bool", "required"))
_POLICY_REQUIRED_OK_RULES = (("weight", "u64", "required"), ("da_bytes", "u64", "required"), ("da_fee_floor", "u64", "required"), ("da_surcharge", "u64", "required"), ("da_required_fee", "u64", "required"), ("required_fee", "u64", "required"), ("admit", "bool", "omit_zero"), ("admit_class", "str", "omit_zero"), ("dominant_floor", "str", "omit_zero"))
_POLICY_OPTIONAL_OK_RULES = (("relay_fee_floor", "expect_relay_fee_floor", "u64", "required"), ("fee", "expect_fee", "u128_str", "omit_zero"), ("reject_reason", "expect_reject_reason", "str", "omit_zero"))
_POLICY_REFUSAL_ABSENT_KEYS = ("admit", "admit_class", "dominant_floor", "reject_reason", "fee", "wire_bytes", "relay_fee_floor", "da_fee_floor", "da_surcharge", "da_required_fee", "required_fee")


def _check_no_mutation_consistency(v: Dict[str, Any], fields: List[GoFieldSpec], prefix: str, problems: List[str]) -> None:
    no_mut = _parse_expected("bool", v["expect_no_mutation"], prefix, "expect_no_mutation", problems)
    if no_mut is None:
        return
    by_key = {spec.key: spec.expected for spec in fields}
    if by_key.get("mutated") is not (not no_mut):
        problems.append(f"{prefix}: expect_no_mutation conflicts with expect_mutated")
    if not no_mut:
        return
    if by_key.get("mutation_checked") is not True:
        problems.append(f"{prefix}: expect_no_mutation requires expect_mutation_checked=true")
    if (by_key.get("pool_len_before"), by_key.get("pool_len_after")) != (0, 0):
        problems.append(f"{prefix}: expect_no_mutation requires zero pool lengths")


def _build_relay_meta_fields(v: Dict[str, Any], prefix: str, problems: List[str]) -> Tuple[List[GoFieldSpec], Set[str]]:
    fields, consumed = _parse_rule_seq("mempool_relay_metadata_policy", _RELAY_META_RULES, v, {}, prefix, problems)
    if "expect_no_mutation" in v:
        consumed.add("expect_no_mutation")
        _check_no_mutation_consistency(v, fields, prefix, problems)
    return fields, consumed


def _build_policy_ok_fields(op: str, v: Dict[str, Any], prefix: str, problems: List[str]) -> Tuple[List[GoFieldSpec], Set[str]]:
    fields, consumed = _parse_rule_seq(op, _POLICY_REQUIRED_OK_RULES, v, {}, prefix, problems)
    for key, expect_key, kind, presence in _POLICY_OPTIONAL_OK_RULES:
        if expect_key not in v:
            fields.append(GoFieldSpec(key, kind, None, "absent"))
            continue
        consumed.add(expect_key)
        parsed = _parse_expected(kind, v[expect_key], prefix, key, problems)
        if parsed is not None:
            fields.append(GoFieldSpec(key, kind, parsed, presence))
    if op == "mempool_relay_metadata_policy":
        wire_f, used = _parse_rule_seq(op, (("wire_bytes", "int", "omit_zero"),), v, {}, prefix, problems)
        return fields + wire_f, consumed | used
    return fields + [GoFieldSpec("wire_bytes", "int", None, "absent")], consumed


def _build_policy_fields(op: str, v: Dict[str, Any], _supp: Dict[str, Any], expected_ok: bool, prefix: str, problems: List[str]) -> Tuple[List[GoFieldSpec], Set[str]]:
    if op == "mempool_relay_metadata_policy":
        fields, consumed = _build_relay_meta_fields(v, prefix, problems)
    else:
        fields, consumed = [GoFieldSpec(r[0], r[1], None, "absent") for r in _RELAY_META_RULES], set()
    if not expected_ok:
        return fields + [GoFieldSpec(k, "str", None, "absent") for k in _POLICY_REFUSAL_ABSENT_KEYS], consumed
    ok_fields, ok_used = _build_policy_ok_fields(op, v, prefix, problems)
    return fields + ok_fields, consumed | ok_used


_GO_CUSTOM_FIELD_BUILDERS: Dict[str, Callable[..., Tuple[List[GoFieldSpec], Set[str]]]] = {
    "merkle_root": _build_merkle_root_fields, "tx_weight_and_stats": _build_tx_weight_fields, "compact_sendcmpct_modes": _build_sendcmpct_fields,
    "compact_telemetry_fields": _build_telemetry_fields, "validation_order": _build_validation_order_fields, "featurebits_state": _build_featurebits_fields,
    "simplicity_exec_vector": _build_simplicity_fields, "da_fee_floor_policy": _build_policy_fields, "mempool_relay_metadata_policy": _build_policy_fields,
}
_ALL_GO_OPS = frozenset(GO_SIMPLE_OP_RULES) | frozenset(_GO_CUSTOM_FIELD_BUILDERS)


def _resolve_expected_err(op: str, v: Dict[str, Any], supp: Dict[str, Any], expected_ok: bool, prefix: str, problems: List[str]) -> Tuple[Optional[str], Set[str]]:
    if expected_ok:
        if op == "mempool_relay_metadata_policy" and "expect_err" in v:
            return _parse_expected("str", v["expect_err"], prefix, "expect_err", problems), {"expect_err"}
        return None, set()
    raw, used = _extract_field_source(v, supp, "err", ("expect_err",), prefix, problems)
    if raw is ABSENT:
        problems.append(f"{prefix}: missing expect_err for refusal")
        return None, used
    return _parse_expected("str", raw, prefix, "err", problems), used


def _check_unconsumed_expect_keys(v: Dict[str, Any], consumed: Set[str], prefix: str, problems: List[str]) -> None:
    skip = consumed | _INPUT_EXPECTED_KEYS | {"expect_ok"}
    problems.extend(f"{prefix}: unsupported expectation key {_safe_text(k)}" for k in sorted(v) if k not in skip and (k.startswith("expect_") or k.startswith("expected_")))


def resolve_go_expectation(gate: str, v: Dict[str, Any], source_file: str, source_sha256: str) -> Tuple[Optional[GoExpectation], List[str]]:
    vid = str(v.get("id", "?"))
    prefix = f"{_safe_text(gate)}/{_safe_text(vid)}"
    op = normalized_vector_op(gate, v)
    if op not in _ALL_GO_OPS:
        return None, [f"{prefix}: unsupported or missing op {_safe_repr(op)}"]
    problems: List[str] = []
    expected_ok = True if "expect_ok" not in v else _parse_expected("bool", v["expect_ok"], prefix, "expect_ok", problems)
    if expected_ok is None:
        return None, problems
    supp = _lookup_go_supplement(gate, vid, source_file, source_sha256, problems)
    stale_keys: Set[str] = set()
    if not expected_ok:
        stale_keys, stale_problems = _verify_stale_negative_row(gate, vid, v, source_file, source_sha256)
        problems.extend(stale_problems)
    expected_err, err_used = _resolve_expected_err(str(op), v, supp, expected_ok, prefix, problems)
    fields, field_used = _GO_CUSTOM_FIELD_BUILDERS.get(str(op), _build_simple_op_fields)(str(op), v, supp, expected_ok, prefix, problems)
    _check_unconsumed_expect_keys(v, err_used | field_used | stale_keys, prefix, problems)
    if problems:
        return None, problems
    return GoExpectation(expected_ok, expected_err, tuple(fields), op == "rotation_descriptor_check" and not expected_ok), []


def _chk_scalar(kind: str, got: Any, expected: Any, prefix: str, key: str) -> Optional[str]:
    want = int if kind == "u64" else _SCALAR_TYPES[kind]
    if type(got) is not want:
        return f"{prefix}: {key} expected {kind}, got {_safe_repr(got)}"
    if kind == "u64" and (got < 0 or got > MAX_U64):
        return f"{prefix}: {key} out of uint64 range: {_safe_repr(got)}"
    return f"{prefix}: {key} expected={_safe_repr(expected)} got={_safe_repr(got)}" if got != expected else None


def _chk_u128_str(got: Any, expected: int, prefix: str, key: str) -> Optional[str]:
    if not isinstance(got, str):
        return f"{prefix}: {key} expected canonical decimal string, got {_safe_repr(got)}"
    if not CANONICAL_DECIMAL.match(got):
        return f"{prefix}: {key} non-canonical decimal string: {_safe_repr(got)}"
    parsed = _parse_u128_decimal(got)
    if parsed is None:
        return f"{prefix}: {key} exceeds u128: {_safe_repr(got)}"
    return f"{prefix}: {key} expected={expected} got={got}" if parsed != expected else None


def _chk_float(got: Any, expected: float, prefix: str, key: str) -> Optional[str]:
    num = _as_finite_float(got)
    if num is None:
        return f"{prefix}: {key} expected finite number, got {_safe_repr(got)}"
    return f"{prefix}: {key} expected={expected} got={_safe_repr(got)}" if abs(num - expected) > 1e-9 else None


def _chk_list(kind: str, got: Any, expected: Any, prefix: str, key: str) -> Optional[str]:
    elem_type = _LIST_ELEM_TYPES[kind]
    if not _is_typed_list(got, elem_type):
        return f"{prefix}: {key} expected {elem_type.__name__} list, got {_safe_repr(got)}"
    lhs, rhs = (sorted(got), sorted(expected)) if kind.endswith("_sorted") else (got, expected)
    return f"{prefix}: {key} expected={_safe_repr(expected)} got={_safe_repr(got)}" if lhs != rhs else None


def _chk_b64_u8_ordered(got: Any, expected: List[int], prefix: str, key: str) -> Optional[str]:
    if not isinstance(got, str):
        return f"{prefix}: {key} expected base64 string, got {_safe_repr(got)}"
    try:
        decoded = base64.b64decode(got.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return f"{prefix}: {key} invalid base64 string: {_safe_repr(got)}"
    if base64.b64encode(decoded).decode("ascii") != got:
        return f"{prefix}: {key} non-canonical base64 string: {_safe_repr(got)}"
    actual = list(decoded)
    return f"{prefix}: {key} expected={expected} got={actual}" if actual != expected else None


_VALUE_CHECKERS: Dict[str, Callable[..., Optional[str]]] = {"u128_str": _chk_u128_str, "float": _chk_float, "b64_u8_ordered": _chk_b64_u8_ordered}


def _check_value(kind: str, got: Any, expected: Any, prefix: str, key: str) -> Optional[str]:
    if kind in ("bool", "int", "u64", "str"):
        return _chk_scalar(kind, got, expected, prefix, key)
    fn = _VALUE_CHECKERS.get(kind)
    return fn(got, expected, prefix, key) if fn is not None else _chk_list(kind, got, expected, prefix, key)


def _resolve_response_key(resp: Dict[str, Any], spec: GoFieldSpec, prefix: str) -> Tuple[Optional[str], Optional[str]]:
    has_primary, has_alias = spec.key in resp, spec.alias_key is not None and spec.alias_key in resp
    if has_primary and has_alias:
        return None, f"{prefix}: conflicting alias keys {spec.key} and {spec.alias_key}"
    return (spec.key, None) if has_primary else ((spec.alias_key, None) if has_alias else (None, None))


def _check_present_go_field(resp: Dict[str, Any], actual_key: str, spec: GoFieldSpec, prefix: str) -> Optional[str]:
    err = _check_value(spec.kind, resp[actual_key], spec.expected, prefix, actual_key)
    if err is not None:
        return err
    return f"{prefix}: {actual_key} violated inequality with {_safe_repr(spec.not_equal)}" if (spec.not_equal is not None and resp[actual_key] == spec.not_equal) else None


def _check_one_go_field(resp: Dict[str, Any], spec: GoFieldSpec, prefix: str) -> Tuple[Optional[str], Optional[str]]:
    actual_key, alias_err = _resolve_response_key(resp, spec, prefix)
    if alias_err is not None:
        return None, alias_err
    if spec.presence == "absent" or (spec.presence == "omit_zero" and spec.expected in (False, 0, 0.0, "", [])):
        return (actual_key, f"{prefix}: {actual_key} must be absent, got {_safe_repr(resp[actual_key])}") if actual_key is not None else (None, None)
    if actual_key is None:
        return None, f"{prefix}: missing required {spec.key}"
    return actual_key, _check_present_go_field(resp, actual_key, spec, prefix)


def _check_extra_go_key(key: str, val: Any, allow_diagnostics: bool, prefix: str) -> Optional[str]:
    if key == "diagnostics" and allow_diagnostics:
        return None if isinstance(val, dict) else f"{prefix}: diagnostics expected object, got {_safe_repr(val)}"
    if key in GO_UNCONDITIONAL_ZERO_KEYS:
        return None if (type(val) is int and val == 0) else f"{prefix}: unexpected non-zero {key}={_safe_repr(val)}"
    return f"{prefix}: unexpected key {_safe_text(key)}"


def _check_unexpected_go_keys(resp: Dict[str, Any], checked_keys: Set[str], allow_diagnostics: bool, prefix: str) -> List[str]:
    errs = [_check_extra_go_key(k, resp[k], allow_diagnostics, prefix) for k in sorted(resp) if k not in checked_keys]
    return [err for err in errs if err is not None]


def _is_go_boundary_err(err: Any) -> bool:
    return isinstance(err, str) and (err.startswith("bad request:") or err == "unknown op")


def _check_go_ok_and_err(resp: Dict[str, Any], expectation: GoExpectation, prefix: str) -> Optional[str]:
    if "ok" not in resp:
        return f"{prefix}: missing required ok"
    if _is_go_boundary_err(resp.get("err")):
        return f"{prefix}: Go CLI request boundary error: {_safe_repr(resp['err'])}"
    ok_err = _chk_scalar("bool", resp["ok"], expectation.ok, prefix, "ok")
    if ok_err is not None:
        return ok_err
    if expectation.err is None:
        return f"{prefix}: err must be absent, got {_safe_repr(resp['err'])}" if "err" in resp else None
    return f"{prefix}: missing required err" if "err" not in resp else _chk_scalar("str", resp["err"], expectation.err, prefix, "err")


def validate_go_response(gate: str, vid: str, resp: Any, expectation: GoExpectation) -> List[str]:
    prefix = f"{_safe_text(gate)}/{_safe_text(vid)}"
    if not isinstance(resp, dict):
        return [f"{prefix}: response must be JSON object, got {type(resp).__name__}"]
    header_err = _check_go_ok_and_err(resp, expectation, prefix)
    if header_err is not None:
        return [header_err]
    problems, checked_keys = [], {"ok", "err"}
    for spec in expectation.fields:
        used_key, field_err = _check_one_go_field(resp, spec, prefix)
        checked_keys.add(spec.key)
        if used_key is not None:
            checked_keys.add(used_key)
        if field_err is not None:
            problems.append(field_err)
    if not problems:
        problems.extend(_check_unexpected_go_keys(resp, checked_keys, expectation.allow_diagnostics, prefix))
    return problems


def _resolve_ctx_expectation(gate: str, v: Dict[str, Any], ctx: Optional[GoRunContext]) -> Tuple[Optional[GoExpectation], List[str]]:
    if ctx is not None and ctx.expectation is not None:
        return ctx.expectation, []
    return resolve_go_expectation(gate, v, "" if ctx is None else ctx.source_file, "" if ctx is None else ctx.source_sha256)


def _encode_go_request(req: Dict[str, Any]) -> None:
    json.dumps(req, allow_nan=False)
    seen_ci: Dict[str, str] = {}
    for key, val in req.items():
        folded = key.casefold()
        if folded in seen_ci or key != folded:
            raise ValueError(f"non-canonical request key: {_safe_text(key)}")
        seen_ci[folded] = key
        if folded.endswith("_hex") and not isinstance(val, str):
            raise ValueError(f"{_safe_text(key)} must be string, got {type(val).__name__}")


def _dispatch_and_validate_go_vector(gate: str, v: Dict[str, Any], req: Dict[str, Any], go_cli: pathlib.Path, ctx: Optional[GoRunContext]) -> List[str]:
    vid = str(v.get("id", "?"))
    expectation, exp_problems = _resolve_ctx_expectation(gate, v, ctx)
    if exp_problems or expectation is None:
        return exp_problems
    try:
        _encode_go_request(req)
    except (TypeError, ValueError, RecursionError, UnicodeEncodeError) as exc:
        return [f"{_safe_text(gate)}/{_safe_text(vid)}: request build failed: {_safe_text(str(exc))}"]
    if ctx is not None:
        ctx.dispatched.append((gate, vid))
    try:
        go_resp = call_tool(go_cli, req)
    except (RuntimeError, OSError) as exc:
        return [f"{_safe_text(gate)}/{_safe_text(vid)}: dispatch failed: {_safe_text(str(exc))}"]
    problems = validate_go_response(gate, vid, go_resp, expectation)
    if not problems and ctx is not None:
        ctx.completed.append((gate, vid))
    return problems


def _validate_go_only_gates_arg(ap: argparse.ArgumentParser, only_gates: List[str]) -> None:
    if not only_gates or any(not g.strip() for g in only_gates):
        ap.error("--only-gates requires at least one gate name")
    if len(set(only_gates)) != len(only_gates):
        ap.error("duplicate gate name in --only-gates")


_GO_ONLY_FLAGS = ("--go-only", "--only-gates", "--list-gates")


def _validate_go_only_flag_tokens(ap: argparse.ArgumentParser, raw_args: List[str]) -> None:
    seen: Set[str] = set()
    for tok in raw_args:
        if not tok.startswith("-"):
            continue
        flag = tok.split("=", 1)[0]
        if flag not in _GO_ONLY_FLAGS:
            ap.error(f"unrecognized or abbreviated option in --go-only mode: {_safe_stream_text(flag, sys.stderr)}")
        if flag in seen:
            ap.error(f"duplicate {flag} flag")
        seen.add(flag)


def _validate_go_only_cli_args(ap: argparse.ArgumentParser, raw_args: List[str], args: argparse.Namespace) -> None:
    _validate_go_only_flag_tokens(ap, raw_args)
    if args.list_gates and args.only_gates is not None:
        ap.error("--list-gates cannot be combined with --only-gates")
    if args.only_gates is not None:
        _validate_go_only_gates_arg(ap, args.only_gates)


def _parse_cli_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser()
    ap.add_argument("--only-gates", nargs="*", default=None)
    ap.add_argument("--list-gates", action="store_true")
    ap.add_argument("--go-only", action="store_true")
    args = ap.parse_args(raw_args)
    if args.go_only:
        _validate_go_only_cli_args(ap, raw_args, args)
    return args


def _append_fixture_pairs(gate: str, vectors: List[Any], planned: List[Tuple[str, str]], seen: Set[Tuple[str, str]], problems: List[str]) -> None:
    for idx, v in enumerate(vectors):
        vid = v.get("id") if isinstance(v, dict) else None
        if not _is_valid_go_ident(vid):
            problems.append(f"{gate}/#{idx}: missing or invalid vector id ({ascii(vid)})")
            continue
        pair = (gate, vid)
        if pair in seen:
            problems.append(f"{gate}/{vid}: duplicate fixture identity")
            continue
        seen.add(pair)
        planned.append(pair)


def _collect_planned_pairs(selected: List[LoadedFixture]) -> Tuple[List[Tuple[str, str]], List[str]]:
    planned, seen, problems = [], set(), []
    for item in selected:
        gate, vectors = item.data.get("gate"), item.data.get("vectors")
        if not _is_valid_go_ident(gate) or not isinstance(vectors, list):
            problems.append(f"{_safe_text(item.filename)}: invalid fixture structure ({ascii(gate)})")
            continue
        _append_fixture_pairs(gate, vectors, planned, seen, problems)
    return planned, problems


def _find_retired_gates(selected: List[LoadedFixture], retired_req: Set[str]) -> Set[str]:
    return set(retired_req) | {str(item.data.get("gate")) for item in selected if is_retired_gate(str(item.data.get("gate")))}


def _filter_loaded_by_selected(loaded: List[LoadedFixture], selected_raw: List[Dict[str, Any]]) -> List[LoadedFixture]:
    selected_ids = {id(item) for item in selected_raw}
    return [item for item in loaded if id(item.data) in selected_ids]


def _select_go_fixtures(loaded: List[LoadedFixture], requested: Optional[List[str]]) -> Tuple[List[LoadedFixture], List[Tuple[str, str]], List[str]]:
    selected_raw, retired_req, unknown = select_requested_fixtures([item.data for item in loaded], requested)
    if unknown:
        return [], [], [f"unknown gate(s): {', '.join(map(_safe_text, unknown))}"]
    selected = _filter_loaded_by_selected(loaded, selected_raw)
    retired = _find_retired_gates(selected, retired_req)
    if retired:
        return [], [], [f"retired gate(s) not allowed in --go-only mode: {', '.join(map(_safe_text, sorted(retired)))}"]
    planned, pair_problems = _collect_planned_pairs(selected)
    if pair_problems:
        return [], [], pair_problems
    return ([], [], ["empty active gate selection"]) if not planned else (selected, planned, [])


def _preflight_go_expectations(selected: List[LoadedFixture]) -> Tuple[Dict[Tuple[str, str], GoExpectation], List[str]]:
    expectations, problems = {}, []
    for item in selected:
        gate = item.data["gate"]
        for v in item.data["vectors"]:
            exp, exp_problems = resolve_go_expectation(gate, v, item.filename, item.sha256)
            if exp_problems or exp is None:
                problems.extend(exp_problems)
            else:
                expectations[(gate, v["id"])] = exp
    return expectations, problems


def _first_order_mismatch(planned: List[Tuple[str, str]], actual: List[Tuple[str, str]], label: str) -> str:
    for idx, want in enumerate(planned):
        if idx >= len(actual) or actual[idx] != want:
            got = actual[idx] if idx < len(actual) else ("<missing>", "<missing>")
            return f"{want[0]}/{want[1]}: {label} order mismatch at slot {idx} got={got[0]}/{got[1]}"
    extra = actual[len(planned)]
    return f"{extra[0]}/{extra[1]}: trailing {label} identity at slot {len(planned)}"


def _reconcile_go_identities(planned: List[Tuple[str, str]], actual: List[Tuple[str, str]], label: str) -> List[str]:
    actual_set, planned_set = set(actual), set(planned)
    problems = [f"{g}/{v}: missing from {label} identities" for g, v in planned if (g, v) not in actual_set]
    problems.extend(f"{g}/{v}: unexpected {label} identity" for g, v in actual if (g, v) not in planned_set)
    if actual != planned:
        problems.append(_first_order_mismatch(planned, actual, label))
    return problems


def _execute_go_fixture(item: LoadedFixture, expectations: Dict[Tuple[str, str], GoExpectation], go_cli: pathlib.Path, dispatched: List[Tuple[str, str]], completed: List[Tuple[str, str]]) -> List[str]:
    gate, vectors = item.data["gate"], item.data["vectors"]
    vectors_by_id: Dict[str, Any] = {str(x.get("id", "")): x for x in vectors if isinstance(x, dict)}
    vectors_by_id["__fixture_profiles__"] = item.data.get("profiles", {})
    problems: List[str] = []
    for v in vectors:
        vid = v["id"]
        ctx = GoRunContext(item.filename, item.sha256, dispatched, completed, expectations[(gate, vid)])
        dispatched_before = len(dispatched)
        try:
            vec_problems, skipped = normalize_validation_result(validate_vector(gate, v, go_cli, None, vectors_by_id, go_only=True, go_context=ctx))
        except (KeyError, ValueError, TypeError, OverflowError, RecursionError) as exc:
            stage = "response validation" if len(dispatched) > dispatched_before else "request build"
            problems.append(f"{gate}/{vid}: {stage} failed: {_safe_text(str(exc))}")
            continue
        problems.extend(vec_problems)
        if skipped:
            problems.append(f"{gate}/{vid}: skipped vector not allowed in --go-only mode")
    return problems


def _print_go_failures(problems: List[str], total: int) -> int:
    for p in problems:
        print("FAIL", _safe_stream_text(p))
    print(f"FAILED: {len(problems)} problems across {total} vectors")
    return 1


def _prepare_go_run(args: argparse.Namespace) -> Tuple[List[LoadedFixture], List[Tuple[str, str]], Dict[Tuple[str, str], GoExpectation], Optional[int]]:
    if os.getenv("RUBIN_CONFORMANCE_LOCAL_OPS", "") or LOCAL_OPS:
        print("FAIL RUBIN_CONFORMANCE_LOCAL_OPS is forbidden in --go-only mode")
        return [], [], {}, 1
    try:
        loaded = load_go_fixtures()
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        print(f"FAIL fixture load: {_safe_stream_text(str(exc))}")
        return [], [], {}, 1
    selected, planned, sel_problems = _select_go_fixtures(loaded, args.only_gates)
    if sel_problems:
        for p in sel_problems:
            print("FAIL", _safe_stream_text(p))
        return [], [], {}, 1
    expectations, auth_problems = _preflight_go_expectations(selected)
    if auth_problems:
        return [], [], {}, _print_go_failures(auth_problems, len(planned))
    return selected, planned, expectations, None


def _run_go_only_mode(args: argparse.Namespace) -> int:
    selected, planned, expectations, early_rc = _prepare_go_run(args)
    if early_rc is not None:
        return early_rc
    try:
        go_cli = build_go_tool()
    except (RuntimeError, OSError) as exc:
        print(f"FAIL build: {_safe_stream_text(str(exc))}")
        return 1
    dispatched, completed, problems = [], [], []
    for item in selected:
        problems.extend(_execute_go_fixture(item, expectations, go_cli, dispatched, completed))
    problems.extend(_reconcile_go_identities(planned, dispatched, "dispatched"))
    problems.extend(_reconcile_go_identities(planned, completed, "completed"))
    if problems:
        return _print_go_failures(problems, len(planned))
    print(f"PASS: {len(completed)} vectors (go-only, sha256={inventory_pairs_sha256(completed)})")
    return 0


def _list_available_gates() -> int:
    gates = [f["gate"] for f in load_fixtures()]
    for g in gates + sorted(set(RETIRED_GATES) - set(gates)):
        print(g)
    return 0


def _partition_legacy_fixtures(fixtures: List[Dict[str, Any]], requested_retired_gates: Set[str]) -> Tuple[List[Dict[str, Any]], Set[str], int]:
    active_fixtures, retired_vectors, retired_gates = [], 0, set(requested_retired_gates)
    for f in fixtures:
        gate = f["gate"]
        if is_retired_gate(gate):
            retired_gates.add(gate)
            retired_vectors += len(f.get("vectors", []))
            continue
        active_fixtures.append(f)
    return active_fixtures, retired_gates, retired_vectors


def _run_legacy_fixtures(active_fixtures: List[Dict[str, Any]], go_cli: pathlib.Path, rust_cli: pathlib.Path) -> Tuple[int, int, List[str]]:
    total, skipped, problems = 0, 0, []
    for f in active_fixtures:
        gate, vectors = f["gate"], f.get("vectors", [])
        for v in vectors:
            total += 1
            vectors_by_id = {str(x.get("id", "")): x for x in vectors if isinstance(x, dict)}
            vectors_by_id["__fixture_profiles__"] = f.get("profiles", {})
            vector_problems, was_skipped = normalize_validation_result(validate_vector(gate, v, go_cli, rust_cli, vectors_by_id))
            problems.extend(vector_problems)
            if was_skipped:
                skipped += 1
    return total, skipped, problems


def _print_legacy_summary(total: int, skipped: int, retired_gates: Set[str], retired_vectors: int) -> int:
    suffixes: List[str] = []
    if skipped:
        suffixes.append(f"skipped {skipped} vectors")
    if retired_gates:
        suffixes.append(f"retired gates skipped: {', '.join(sorted(retired_gates))} ({retired_vectors} vectors)")
    print(f"PASS: {total - skipped} vectors ({'; '.join(suffixes)})" if suffixes else f"PASS: {total} vectors")
    return 0


def _run_legacy_dual_mode(args: argparse.Namespace) -> int:
    fixtures, requested_retired_gates, unknown_gates = select_requested_fixtures(load_fixtures(), args.only_gates)
    if unknown_gates:
        print(f"FAIL unknown gate(s): {', '.join(unknown_gates)}")
        return 1
    active_fixtures, retired_gates, retired_vectors = _partition_legacy_fixtures(fixtures, requested_retired_gates)
    go_cli, rust_cli = build_tools() if active_fixtures else (pathlib.Path(), pathlib.Path())
    total, skipped, problems = _run_legacy_fixtures(active_fixtures, go_cli, rust_cli)
    if problems:
        return _print_go_failures(problems, total)
    return _print_legacy_summary(total, skipped, retired_gates, retired_vectors)


def main(argv: Optional[List[str]] = None) -> int:
    args = _parse_cli_args(argv)
    if args.list_gates:
        return _list_available_gates()
    return _run_go_only_mode(args) if args.go_only else _run_legacy_dual_mode(args)


if __name__ == "__main__":
    raise SystemExit(main())

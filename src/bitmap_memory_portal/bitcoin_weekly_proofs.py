"""Bitcoin L1 confirmed weekly commitments proof index builder and verifier.

Architectural guarantee (strictly on-chain only):
- Reads ONLY confirmed Bitcoin mainnet transactions (`vin[*].witness` Taproot
  Ordinals envelopes) for explicitly listed inscription IDs.
- NEVER reads local broker archives, private strategy directories, or
  unconfirmed/pending drafts.
- Emits ONLY an explicit minimal allowlist of public fields (inscription IDs,
  block heights/hashes/times, witness payload SHA-256s, parent tags, chain
  pointers, trade counts, strategy_index & return %, and daily Merkle roots).
- Explicitly excludes CNY account balances, cash flows, sampled trade row
  names/tickers (`winner_public_reveal`), holdings, and local filesystem paths,
  enforced by a fail-closed recursive guard (`assert_no_forbidden_public_fields`).
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

INDEX_SCHEMA = "organa-bitcoin-weekly-commitments-index-v0.1"
REGISTRY_SCHEMA = "organa-bitcoin-weekly-inscriptions-registry-v0.1"

PARENT_BITMAP_7187 = "50123b2d404f0ca8d97d07a98bd897d748b2db3d611496fa4eb1288171e8ea61i0"
STRATEGY_PASSPORT_7187 = "399fded9cb7caa4e0d3058d86e22cd5958b2dfd966d3e42f3dc4f36586417122i0"

BITCOIN_TX_ENDPOINTS = (
    "https://blockstream.info/api/tx/{txid}",
    "https://mempool.space/api/tx/{txid}",
)

OTS_CALENDARS = (
    "https://a.pool.opentimestamps.org/digest",
    "https://b.pool.opentimestamps.org/digest",
    "https://alice.btc.calendar.opentimestamps.org/digest",
    "https://bob.btc.calendar.opentimestamps.org/digest",
)
OTS_HEADER_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
OTS_MAJOR_VERSION = b"\x01"
OTS_OP_SHA256 = b"\x08"
OTS_PENDING_ATTESTATION_TAG = bytes.fromhex("83dfe30d2ef90c8e")

_INSCRIPTION_ID_RE = re.compile(r"^[0-9a-f]{64}i\d+$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

FORBIDDEN_KEY_SUBSTRINGS = (
    "cny",
    "total_account_value",
    "deposit_withdrawal",
    "winner_public_reveal",
    "selected_row",
    "holdings",
    "broker",
    "stock_code",
    "stock_name",
    "private_key",
)
FORBIDDEN_VALUE_SUBSTRINGS = (
    "/Users/",
    "total_account_value_cny",
    "deposit_withdrawal_cny",
)


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_bytes(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def is_valid_inscription_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_INSCRIPTION_ID_RE.match(value))


def decode_ord_envelope_from_script(script: bytes) -> Optional[Dict[str, Any]]:
    """Decode an Ordinals Taproot witness envelope (`OP_FALSE OP_IF "ord" ... OP_ENDIF`)."""
    i = 0
    n = len(script)

    def read_push(pos: int) -> Tuple[Optional[bytes], int]:
        op = script[pos]
        if op == 0x00:
            return b"", pos + 1
        if 1 <= op <= 75:
            end = pos + 1 + op
            if end > n:
                raise ValueError("truncated direct push")
            return script[pos + 1 : end], end
        if op == 0x4C:  # OP_PUSHDATA1
            if pos + 2 > n:
                raise ValueError("truncated OP_PUSHDATA1 length")
            ln = script[pos + 1]
            end = pos + 2 + ln
            if end > n:
                raise ValueError("truncated OP_PUSHDATA1 payload")
            return script[pos + 2 : end], end
        if op == 0x4D:  # OP_PUSHDATA2
            if pos + 3 > n:
                raise ValueError("truncated OP_PUSHDATA2 length")
            ln = int.from_bytes(script[pos + 1 : pos + 3], "little")
            end = pos + 3 + ln
            if end > n:
                raise ValueError("truncated OP_PUSHDATA2 payload")
            return script[pos + 3 : end], end
        if op == 0x4E:  # OP_PUSHDATA4
            if pos + 5 > n:
                raise ValueError("truncated OP_PUSHDATA4 length")
            ln = int.from_bytes(script[pos + 1 : pos + 5], "little")
            end = pos + 5 + ln
            if end > n:
                raise ValueError("truncated OP_PUSHDATA4 payload")
            return script[pos + 5 : end], end
        if 0x51 <= op <= 0x60:  # OP_1 .. OP_16
            return bytes([op - 0x50]), pos + 1
        return None, pos + 1

    while i < n:
        if script[i] == 0x00 and i + 1 < n and script[i + 1] == 0x63:  # OP_FALSE OP_IF
            marker, p = read_push(i + 2)
            if marker == b"ord":
                fields: Dict[bytes, List[bytes]] = {}
                body_chunks: List[bytes] = []
                in_body = False
                while p < n and script[p] != 0x68:  # OP_ENDIF
                    if script[p] == 0x00 and not in_body:
                        in_body = True
                        p += 1
                        continue
                    data, p_next = read_push(p)
                    p = p_next
                    if data is None:
                        continue
                    if in_body:
                        body_chunks.append(data)
                    else:
                        if p >= n or script[p] == 0x68:
                            break
                        val, p_next2 = read_push(p)
                        p = p_next2
                        if val is not None:
                            fields.setdefault(data, []).append(val)
                content_type = b"".join(fields.get(b"\x01", [])).decode("utf-8", errors="replace")
                parents: List[str] = []
                for pb in fields.get(b"\x03", []):
                    if len(pb) >= 32:
                        txid_bytes = pb[:32][::-1]
                        idx = int.from_bytes(pb[32:], "little") if len(pb) > 32 else 0
                        parents.append(f"{txid_bytes.hex()}i{idx}")
                return {
                    "content_type": content_type,
                    "parents": parents,
                    "body": b"".join(body_chunks),
                }
        _, i_next = read_push(i)
        i = i_next if i_next > i else i + 1
    return None


def extract_inscription_from_tx(tx: Mapping[str, Any], inscription_id: str) -> Dict[str, Any]:
    """Extract confirmed Bitcoin L1 metadata + decoded Ordinals envelope from a tx JSON."""
    if not is_valid_inscription_id(inscription_id):
        raise ValueError(f"invalid inscription_id: {inscription_id!r}")
    expected_txid = inscription_id.split("i", 1)[0]
    txid = str(tx.get("txid") or expected_txid).lower()
    if txid != expected_txid:
        raise ValueError(f"txid mismatch: expected {expected_txid}, got {txid}")

    status = tx.get("status") or {}
    if status.get("confirmed") is not True:
        raise ValueError(f"inscription {inscription_id} is NOT confirmed on Bitcoin mainnet")

    block_height = status.get("block_height")
    block_hash = status.get("block_hash")
    block_time = status.get("block_time")
    if not isinstance(block_height, int) or block_height <= 0:
        raise ValueError(f"missing/invalid block_height for {inscription_id}")

    envelope = None
    for vin in tx.get("vin") or []:
        for witem in vin.get("witness") or []:
            if not isinstance(witem, str):
                continue
            try:
                raw = bytes.fromhex(witem)
            except ValueError:
                continue
            try:
                cand = decode_ord_envelope_from_script(raw)
            except ValueError:
                cand = None
            if cand is not None:
                envelope = cand
                break
        if envelope is not None:
            break

    if envelope is None:
        raise ValueError(f"no Ordinals envelope found in confirmed witness of {inscription_id}")

    body: bytes = envelope["body"]
    block_time_utc = (
        datetime.fromtimestamp(int(block_time), tz=timezone.utc).isoformat()
        if isinstance(block_time, int)
        else None
    )
    return {
        "inscription_id": inscription_id,
        "txid": txid,
        "confirmed": True,
        "block_height": block_height,
        "block_hash": block_hash,
        "block_time_utc": block_time_utc,
        "content_type": envelope["content_type"],
        "parents": list(envelope["parents"]),
        "byte_length": len(body),
        "payload_sha256": sha256_bytes(body),
        "body": body,
    }


def fetch_tx_from_l1(txid: str, timeout: int = 25, retries: int = 3) -> Dict[str, Any]:
    """Fetch a raw Bitcoin mainnet transaction JSON from public Esplora endpoints."""
    import time

    openers = (
        urllib.request.build_opener(),
        urllib.request.build_opener(urllib.request.ProxyHandler({})),
    )
    last_err: Optional[Exception] = None
    for attempt in range(retries):
        for tmpl in BITCOIN_TX_ENDPOINTS:
            url = tmpl.format(txid=txid)
            for opener in openers:
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "organa-l1-verifier/1.0"})
                    with opener.open(req, timeout=timeout) as resp:
                        return json.loads(resp.read().decode("utf-8"))
                except Exception as exc:
                    last_err = exc
        if attempt + 1 < retries:
            time.sleep(0.5 * (attempt + 1))
    raise RuntimeError(f"failed to fetch Bitcoin tx {txid}: {last_err}")


def assert_no_forbidden_public_fields(obj: Any, path: str = "$") -> None:
    """Fail-closed recursive privacy guard: refuse CNY balances, local paths, or private fields."""
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            kl = str(k).lower()
            for bad in FORBIDDEN_KEY_SUBSTRINGS:
                if bad in kl:
                    raise ValueError(f"forbidden public field {bad!r} at {path}.{k}")
            # Allow documenting policy names only inside the explicit excluded_fields_by_policy list
            if k == "excluded_fields_by_policy":
                continue
            assert_no_forbidden_public_fields(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            assert_no_forbidden_public_fields(item, f"{path}[{idx}]")
    elif isinstance(obj, str):
        for bad in FORBIDDEN_VALUE_SUBSTRINGS:
            if bad in obj:
                raise ValueError(f"forbidden string {bad!r} at {path}")


def _extract_minimal_daily_hashes(days: Any) -> List[Dict[str, Any]]:
    """Keep ONLY dates, counts, strategy_index/return %, and cryptographic hashes (NO CNY)."""
    out: List[Dict[str, Any]] = []
    if not isinstance(days, list):
        return out
    allow_fields = (
        "trade_count",
        "strategy_index",
        "daily_return_pct",
        "daily_child_hash",
        "evidence_hash",
        "public_trade_merkle_root",
        "ordered_trade_merkle_root",
        "position_episode_merkle_root",
        "source_merkle_root",
        "source_manifest_hash",
        "weekly_public_rows_root",
    )
    for row in days:
        if not isinstance(row, Mapping):
            continue
        date_val = row.get("date") or row.get("day")
        entry: Dict[str, Any] = {"date": str(date_val)} if date_val is not None else {}
        for k in allow_fields:
            if row.get(k) is not None:
                entry[k] = row[k]
        if entry:
            out.append(entry)
    return out


def _extract_minimal_index_metrics(doc: Mapping[str, Any], daily_hashes: Sequence[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """Extract strictly non-CNY index/return metrics from an on-chain commitment JSON."""
    nc = doc.get("weekly_nav_change")
    metrics: Dict[str, Any] = {}
    if isinstance(nc, Mapping):
        for k in ("prior_strategy_index", "week_start_strategy_index", "week_end_strategy_index", "weekly_return_pct"):
            if nc.get(k) is not None:
                metrics[k] = str(nc[k])
    if "week_end_strategy_index" not in metrics and daily_hashes:
        last_idx = daily_hashes[-1].get("strategy_index")
        if last_idx is not None:
            metrics["week_end_strategy_index"] = str(last_idx)
        first_idx = daily_hashes[0].get("strategy_index")
        if first_idx is not None and "week_start_strategy_index" not in metrics:
            metrics["week_start_strategy_index"] = str(first_idx)
    return metrics or None


def _parse_int_or_none(val: Any) -> Optional[int]:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, str) and val.strip().isdigit():
        return int(val.strip())
    return None


def build_weekly_proof_index(
    registry: Mapping[str, Any],
    *,
    tx_fetcher: Callable[[str], Mapping[str, Any]] = fetch_tx_from_l1,
    generated_at_utc: Optional[str] = None,
) -> Dict[str, Any]:
    """Build the minimal, strictly Bitcoin-L1-backed weekly proof index from an inscription registry."""
    if registry.get("schema_version") != REGISTRY_SCHEMA:
        raise ValueError(f"unsupported registry schema_version: {registry.get('schema_version')!r}")

    coordinate = str(registry["coordinate"])
    parent_bitmap_id = str(registry["parent_bitmap_inscription_id"])
    passport_id = registry.get("strategy_passport_inscription_id")

    parent_tx = tx_fetcher(parent_bitmap_id.split("i", 1)[0])
    parent_status = parent_tx.get("status") or {}
    if parent_status.get("confirmed") is not True:
        raise ValueError(f"parent bitmap {parent_bitmap_id} is not confirmed on Bitcoin mainnet")

    passport_anchor: Optional[Dict[str, Any]] = None
    if passport_id:
        ptx = tx_fetcher(str(passport_id).split("i", 1)[0])
        pst = ptx.get("status") or {}
        if pst.get("confirmed") is not True:
            raise ValueError(f"strategy passport {passport_id} is not confirmed on Bitcoin mainnet")
        passport_anchor = {
            "inscription_id": str(passport_id),
            "txid": str(passport_id).split("i", 1)[0],
            "confirmed": True,
            "block_height": pst.get("block_height"),
            "block_hash": pst.get("block_hash"),
            "block_time_utc": (
                datetime.fromtimestamp(int(pst["block_time"]), tz=timezone.utc).isoformat()
                if isinstance(pst.get("block_time"), int)
                else None
            ),
        }

    weeks_out: List[Dict[str, Any]] = []
    seen_commit_ids: Dict[str, str] = {}
    seen_reveal_ids: Dict[str, str] = {}
    prev_commit_id_in_order: Optional[str] = None
    prev_week_name: Optional[str] = None

    checked_links = 0
    exact_prev_commit_links = 0
    historical_pointer_notes: List[Dict[str, Any]] = []

    for item in registry.get("weeks") or []:
        week = str(item["week"])
        commit_id = str(item["commitment_inscription_id"])
        reveal_id = item.get("reveal_inscription_id")

        c_tx = tx_fetcher(commit_id.split("i", 1)[0])
        c_info = extract_inscription_from_tx(c_tx, commit_id)
        c_doc = json.loads(c_info["body"].decode("utf-8"))

        if c_doc.get("week") != week:
            raise ValueError(f"on-chain commitment week mismatch: registry={week}, on-chain={c_doc.get('week')}")
        if c_doc.get("bitmap") != coordinate:
            raise ValueError(f"on-chain bitmap mismatch in {week}: {c_doc.get('bitmap')}")

        parent_7187_ok = parent_bitmap_id in c_info["parents"]
        if not parent_7187_ok:
            raise ValueError(f"commitment {commit_id} ({week}) does not declare parent {parent_bitmap_id} in witness")

        onchain_prev = c_doc.get("previous_weekly_commitment_inscription_id")
        pointer_status = "none-in-v1-schema"
        pointer_note: Optional[str] = None
        if onchain_prev is not None:
            checked_links += 1
            if prev_commit_id_in_order and onchain_prev == prev_commit_id_in_order:
                pointer_status = "exact-previous-week-commitment"
                exact_prev_commit_links += 1
            else:
                pointer_status = "historical-pointer-mismatch-preserved-verbatim"
                if onchain_prev in seen_reveal_ids:
                    target_desc = f"{seen_reveal_ids[onchain_prev]} reveal inscription"
                elif onchain_prev in seen_commit_ids:
                    target_desc = f"{seen_commit_ids[onchain_prev]} commitment inscription"
                else:
                    target_desc = "external/unlisted inscription"
                pointer_note = (
                    f"Immutable on-chain payload points to {onchain_prev} ({target_desc}) "
                    f"instead of {prev_week_name} commitment {prev_commit_id_in_order}; "
                    f"preserved verbatim from Bitcoin L1 witness."
                )
                historical_pointer_notes.append(
                    {
                        "week": week,
                        "commitment_inscription_id": commit_id,
                        "recorded_previous_id": onchain_prev,
                        "expected_previous_week": prev_week_name,
                        "expected_previous_commitment_id": prev_commit_id_in_order,
                        "note": pointer_note,
                    }
                )

        daily_hashes = _extract_minimal_daily_hashes(c_doc.get("daily_trade_counts"))
        index_metrics = _extract_minimal_index_metrics(c_doc, daily_hashes)
        weekly_trade_count = _parse_int_or_none(
            c_doc.get("weekly_trade_count")
            if c_doc.get("weekly_trade_count") is not None
            else c_doc.get("daily_trade_count_total")
        )
        regime = "v2-weekly-operating" if onchain_prev is not None or c_doc.get("weekly_nav_change") else "v1-weekly-audit"

        commit_entry: Dict[str, Any] = {
            "inscription_id": commit_id,
            "txid": c_info["txid"],
            "confirmed": True,
            "block_height": c_info["block_height"],
            "block_hash": c_info["block_hash"],
            "block_time_utc": c_info["block_time_utc"],
            "content_type": c_info["content_type"],
            "byte_length": c_info["byte_length"],
            "payload_sha256": c_info["payload_sha256"],
            "onchain_parents": c_info["parents"],
            "parent_7187_verified": parent_7187_ok,
            "schema_version": c_doc.get("schema_version"),
            "weekly_trade_pool_root": c_doc.get("weekly_trade_pool_root"),
            "previous_weekly_commitment_inscription_id": onchain_prev,
            "pointer_status": pointer_status,
        }
        if pointer_note:
            commit_entry["pointer_note"] = pointer_note

        reveal_entry: Optional[Dict[str, Any]] = None
        if reveal_id:
            rid = str(reveal_id)
            r_tx = tx_fetcher(rid.split("i", 1)[0])
            r_info = extract_inscription_from_tx(r_tx, rid)
            r_doc = json.loads(r_info["body"].decode("utf-8"))

            if r_doc.get("week") != week:
                raise ValueError(f"on-chain reveal week mismatch: registry={week}, on-chain={r_doc.get('week')}")
            ref_cid = r_doc.get("weekly_commitment_inscription_id") or r_doc.get("commitment_inscription_id")
            ref_ok = ref_cid == commit_id
            if not ref_ok:
                raise ValueError(f"reveal {rid} references {ref_cid}, expected {commit_id}")

            btc_rand = r_doc.get("btc_randomness") if isinstance(r_doc.get("btc_randomness"), Mapping) else {}
            seed_height = _parse_int_or_none(btc_rand.get("seed_block_height") or r_doc.get("seed_block_height"))
            seed_hash = btc_rand.get("seed_block_hash") or r_doc.get("seed_block_hash")
            seed_delay = (seed_height - c_info["block_height"]) if seed_height is not None else None

            reveal_entry = {
                "inscription_id": rid,
                "txid": r_info["txid"],
                "confirmed": True,
                "block_height": r_info["block_height"],
                "block_hash": r_info["block_hash"],
                "block_time_utc": r_info["block_time_utc"],
                "byte_length": r_info["byte_length"],
                "payload_sha256": r_info["payload_sha256"],
                "onchain_parents": r_info["parents"],
                "parent_7187_verified": parent_bitmap_id in r_info["parents"],
                "commitment_ref_matches": ref_ok,
                "seed_block_height": seed_height,
                "seed_block_hash": seed_hash,
                "seed_delay_blocks": seed_delay,
            }
            seen_reveal_ids[rid] = week

        week_record: Dict[str, Any] = {
            "week": week,
            "regime": regime,
            "week_start": c_doc.get("week_start"),
            "week_end": c_doc.get("week_end"),
            "trading_days": len(daily_hashes),
            "weekly_trade_count": weekly_trade_count,
            "commitment": commit_entry,
            "index_metrics": index_metrics,
            "daily_hashes": daily_hashes,
            "reveal": reveal_entry,
            "reveal_status": "confirmed-on-bitcoin-l1" if reveal_entry else "commit-only-no-confirmed-reveal",
        }
        weeks_out.append(week_record)
        seen_commit_ids[commit_id] = week
        prev_commit_id_in_order = commit_id
        prev_week_name = week

    confirmed_reveals = sum(1 for w in weeks_out if w["reveal"] is not None)
    total_trades = sum(w["weekly_trade_count"] or 0 for w in weeks_out)
    all_heights = [w["commitment"]["block_height"] for w in weeks_out] + [
        w["reveal"]["block_height"] for w in weeks_out if w["reveal"] is not None
    ]
    latest_metrics = next((w["index_metrics"] for w in reversed(weeks_out) if w["index_metrics"]), None)

    result: Dict[str, Any] = {
        "schema_version": INDEX_SCHEMA,
        "coordinate": coordinate,
        "generated_at_utc": generated_at_utc or datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "source_policy": "bitcoin-l1-confirmed-witness-only",
        "disclosure_level": "L1_PUBLIC_CHAIN_PROOF_MINIMAL",
        "excluded_fields_by_policy": [
            "account_balance_amounts",
            "cash_flow_amounts",
            "sampled_trade_row_details",
            "holdings",
            "strategy_code",
            "broker_evidence",
            "local_unpublished_weeks",
        ],
        "root_anchors": {
            "parent_bitmap": {
                "coordinate": coordinate,
                "inscription_id": parent_bitmap_id,
                "txid": parent_bitmap_id.split("i", 1)[0],
                "confirmed": True,
                "block_height": parent_status.get("block_height"),
                "block_hash": parent_status.get("block_hash"),
                "block_time_utc": (
                    datetime.fromtimestamp(int(parent_status["block_time"]), tz=timezone.utc).isoformat()
                    if isinstance(parent_status.get("block_time"), int)
                    else None
                ),
            },
            "strategy_passport": passport_anchor,
        },
        "summary": {
            "total_confirmed_weeks": len(weeks_out),
            "total_confirmed_reveals": confirmed_reveals,
            "first_week": weeks_out[0]["week"] if weeks_out else None,
            "last_week": weeks_out[-1]["week"] if weeks_out else None,
            "first_block_height": min(all_heights) if all_heights else None,
            "latest_block_height": max(all_heights) if all_heights else None,
            "total_committed_trades": total_trades,
            "latest_strategy_index": (latest_metrics or {}).get("week_end_strategy_index"),
            "latest_weekly_return_pct": (latest_metrics or {}).get("weekly_return_pct"),
            "skipped_weeks": list(registry.get("skipped_weeks") or []),
        },
        "chain_continuity_audit": {
            "checked_links": checked_links,
            "exact_prev_commit_links": exact_prev_commit_links,
            "historical_pointer_notes": historical_pointer_notes,
        },
        "weeks": weeks_out,
        "verification_boundary": {
            "what_this_proves": (
                "Each listed commitment and reveal inscription exists in a confirmed Bitcoin mainnet "
                "transaction witness, declares 7187.bitmap as parent, matches its reported SHA-256 "
                "and byte length, and binds each reveal to its week's commitment with a post-commit "
                "Bitcoin seed block."
            ),
            "what_this_does_not_prove": (
                "It does not expose private holdings, stock selection models, broker statements, or "
                "fiat account balances, and it does not by itself verify broker-to-chain accounting "
                "without private/selective-reveal audit material or prove future performance."
            ),
            "reproduce_command": "PYTHONPATH=src python3 scripts/publish_bitcoin_weekly_proofs.py",
        },
    }

    assert_no_forbidden_public_fields(result)
    return result


def verify_weekly_proof_index(doc: Any) -> Dict[str, Any]:
    """Read-only structural, privacy-boundary, and chain-consistency verifier for the weekly index."""
    errors: List[Dict[str, str]] = []
    warnings: List[str] = [
        "Structural and hash checks do not verify private broker statements or future economic performance."
    ]

    def fail(code: str, message: str) -> None:
        errors.append({"code": code, "message": message})

    if not isinstance(doc, Mapping):
        return {
            "ok": False,
            "status": "invalid-input",
            "errors": [{"code": "not-object", "message": "payload must be a JSON object"}],
            "warnings": warnings,
            "hashes": {},
            "integrity_valid": False,
            "business_content_verified": False,
        }

    if doc.get("schema_version") != INDEX_SCHEMA:
        return {
            "ok": False,
            "status": "weekly-index-invalid",
            "errors": [{"code": "unsupported-schema", "message": f"schema_version must be {INDEX_SCHEMA}"}],
            "warnings": warnings,
            "hashes": {},
            "integrity_valid": False,
            "business_content_verified": False,
        }

    try:
        assert_no_forbidden_public_fields(doc)
    except ValueError as exc:
        fail("privacy-boundary-violation", str(exc))

    weeks = doc.get("weeks")
    if not isinstance(weeks, list) or not weeks:
        fail("missing-weeks", "weeks must be a non-empty list")
        weeks = []

    parent_id = ((doc.get("root_anchors") or {}).get("parent_bitmap") or {}).get("inscription_id")
    if not is_valid_inscription_id(parent_id):
        fail("invalid-parent-bitmap", "root_anchors.parent_bitmap.inscription_id is missing or invalid")

    confirmed_weeks = 0
    confirmed_reveals = 0
    total_trades = 0
    prev_height = 0
    seen_weeks = set()
    pointer_notes_count = 0

    for idx, w in enumerate(weeks):
        if not isinstance(w, Mapping):
            fail("invalid-week-entry", f"weeks[{idx}] must be an object")
            continue
        wname = w.get("week")
        if not isinstance(wname, str) or not re.match(r"^\d{4}-W\d{2}$", wname):
            fail("invalid-week-name", f"weeks[{idx}].week invalid: {wname!r}")
        elif wname in seen_weeks:
            fail("duplicate-week", f"duplicate week entry: {wname}")
        else:
            seen_weeks.add(wname)

        c = w.get("commitment")
        if not isinstance(c, Mapping):
            fail("missing-commitment", f"{wname}: missing commitment")
            continue
        if not is_valid_inscription_id(c.get("inscription_id")):
            fail("invalid-commitment-id", f"{wname}: invalid commitment inscription_id")
        if c.get("confirmed") is not True:
            fail("unconfirmed-commitment", f"{wname}: commitment must be confirmed on Bitcoin mainnet")
        if c.get("parent_7187_verified") is not True:
            fail("unverified-parent", f"{wname}: commitment parent_7187_verified must be true")
        if not isinstance(c.get("payload_sha256"), str) or not _SHA256_RE.match(c["payload_sha256"]):
            fail("invalid-commitment-sha256", f"{wname}: invalid commitment payload_sha256")
        bh = c.get("block_height")
        if not isinstance(bh, int) or bh <= 0:
            fail("invalid-block-height", f"{wname}: invalid commitment block_height")
        else:
            if bh < prev_height:
                fail("non-monotonic-block-height", f"{wname}: block_height {bh} < previous {prev_height}")
            prev_height = bh

        if c.get("pointer_status") == "historical-pointer-mismatch-preserved-verbatim":
            pointer_notes_count += 1

        confirmed_weeks += 1
        total_trades += _parse_int_or_none(w.get("weekly_trade_count")) or 0

        r = w.get("reveal")
        if r is not None:
            if not isinstance(r, Mapping):
                fail("invalid-reveal", f"{wname}: reveal must be object or null")
            else:
                if not is_valid_inscription_id(r.get("inscription_id")):
                    fail("invalid-reveal-id", f"{wname}: invalid reveal inscription_id")
                if r.get("confirmed") is not True:
                    fail("unconfirmed-reveal", f"{wname}: reveal must be confirmed on Bitcoin mainnet")
                if r.get("commitment_ref_matches") is not True:
                    fail("reveal-ref-mismatch", f"{wname}: reveal commitment_ref_matches must be true")
                if not isinstance(r.get("payload_sha256"), str) or not _SHA256_RE.match(r["payload_sha256"]):
                    fail("invalid-reveal-sha256", f"{wname}: invalid reveal payload_sha256")
                rbh = r.get("block_height")
                if isinstance(bh, int) and isinstance(rbh, int) and rbh < bh:
                    fail("reveal-before-commitment", f"{wname}: reveal height {rbh} < commitment height {bh}")
                delay = r.get("seed_delay_blocks")
                if isinstance(delay, int) and delay < 6:
                    fail("seed-delay-too-short", f"{wname}: seed_delay_blocks {delay} < 6")
                confirmed_reveals += 1

    summary = doc.get("summary") or {}
    if summary.get("total_confirmed_weeks") != confirmed_weeks:
        fail("summary-weeks-mismatch", f"summary.total_confirmed_weeks={summary.get('total_confirmed_weeks')} != {confirmed_weeks}")
    if summary.get("total_confirmed_reveals") != confirmed_reveals:
        fail("summary-reveals-mismatch", f"summary.total_confirmed_reveals={summary.get('total_confirmed_reveals')} != {confirmed_reveals}")
    if summary.get("total_committed_trades") != total_trades:
        fail("summary-trades-mismatch", f"summary.total_committed_trades={summary.get('total_committed_trades')} != {total_trades}")

    index_sha256 = sha256_bytes(canonical_json_bytes(doc))
    ok = len(errors) == 0
    return {
        "ok": ok,
        "status": "weekly-index-valid" if ok else "weekly-index-invalid",
        "errors": errors,
        "warnings": warnings,
        "hashes": {"canonical_index_sha256": index_sha256},
        "integrity_valid": ok,
        "business_content_verified": False,
        "audit": {
            "coordinate": doc.get("coordinate"),
            "disclosure_level": doc.get("disclosure_level"),
            "confirmed_weeks": confirmed_weeks,
            "confirmed_reveals": confirmed_reveals,
            "total_committed_trades": total_trades,
            "historical_pointer_notes_count": pointer_notes_count,
        },
    }


def stamp_bytes_opentimestamps(
    raw_bytes: bytes,
    *,
    calendars: Sequence[str] = OTS_CALENDARS,
    timeout: int = 15,
) -> Tuple[bytes, List[str]]:
    """Submit raw SHA-256 digest to official OpenTimestamps calendars and build an .ots proof."""
    digest = hashlib.sha256(raw_bytes).digest()
    branches: List[bytes] = []
    accepted_calendars: List[str] = []
    openers = (
        urllib.request.build_opener(),
        urllib.request.build_opener(urllib.request.ProxyHandler({})),
    )

    for url in calendars:
        for opener in openers:
            try:
                req = urllib.request.Request(
                    url,
                    data=digest,
                    headers={
                        "Accept": "application/vnd.opentimestamps.v1",
                        "Content-Type": "application/x-www-form-urlencoded",
                        "User-Agent": "organa-ots-stamper/1.0",
                    },
                    method="POST",
                )
                with opener.open(req, timeout=timeout) as resp:
                    chunk = resp.read()
                if chunk and OTS_PENDING_ATTESTATION_TAG in chunk:
                    branches.append(chunk)
                    accepted_calendars.append(url)
                    break
            except Exception:
                continue

    if not branches:
        raise RuntimeError("no OpenTimestamps calendar accepted the digest")

    # Standard OTS v1 binary format: magic + version + op_sha256 + 32B digest + forked branches
    parts = [OTS_HEADER_MAGIC, OTS_MAJOR_VERSION, OTS_OP_SHA256, digest]
    for idx, br in enumerate(branches):
        if idx < len(branches) - 1:
            parts.append(b"\xff")
        parts.append(br)
    return b"".join(parts), accepted_calendars


def verify_ots_bytes(ots_bytes: bytes, expected_sha256_hex: str) -> Dict[str, Any]:
    """Verify OTS v1 header magic, SHA-256 digest binding, and embedded calendar URIs."""
    expected_digest = bytes.fromhex(expected_sha256_hex.replace("sha256:", ""))
    header_len = len(OTS_HEADER_MAGIC) + 1 + 1 + 32
    if len(ots_bytes) <= header_len:
        return {"ok": False, "error": "ots payload too short"}
    if not ots_bytes.startswith(OTS_HEADER_MAGIC):
        return {"ok": False, "error": "invalid OTS header magic"}
    if ots_bytes[len(OTS_HEADER_MAGIC) : len(OTS_HEADER_MAGIC) + 2] != OTS_MAJOR_VERSION + OTS_OP_SHA256:
        return {"ok": False, "error": "unsupported OTS version or hash op"}
    actual_digest = ots_bytes[len(OTS_HEADER_MAGIC) + 2 : header_len]
    if actual_digest != expected_digest:
        return {"ok": False, "error": f"digest mismatch: {actual_digest.hex()} != {expected_digest.hex()}"}
    uris = re.findall(rb"https://[a-zA-Z0-9._:/-]+", ots_bytes[header_len:])
    decoded_uris = sorted({u.decode("ascii", errors="ignore") for u in uris})
    return {
        "ok": bool(decoded_uris),
        "digest_sha256": "sha256:" + actual_digest.hex(),
        "calendar_uris": decoded_uris,
        "byte_length": len(ots_bytes),
    }

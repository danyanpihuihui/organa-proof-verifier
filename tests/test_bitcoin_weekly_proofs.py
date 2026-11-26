"""Tests for strictly Bitcoin-L1-backed weekly commitments proof index, privacy boundary, and OTS."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from bitmap_memory_portal.bitcoin_weekly_proofs import (
    INDEX_SCHEMA,
    OTS_HEADER_MAGIC,
    OTS_MAJOR_VERSION,
    OTS_OP_SHA256,
    OTS_PENDING_ATTESTATION_TAG,
    PARENT_BITMAP_7187,
    REGISTRY_SCHEMA,
    assert_no_forbidden_public_fields,
    build_weekly_proof_index,
    decode_ord_envelope_from_script,
    verify_ots_bytes,
    verify_weekly_proof_index,
)
from bitmap_memory_portal.verifier_http import create_server


def _push(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b"\x00"
    if n <= 75:
        return bytes([n]) + data
    if n <= 255:
        return b"\x4c" + bytes([n]) + data
    return b"\x4d" + n.to_bytes(2, "little") + data


def _build_ord_script(payload: bytes, parent_id: str, content_type: str = "text/plain;charset=utf-8") -> bytes:
    parent_txid_le = bytes.fromhex(parent_id.split("i")[0])[::-1]
    chunks = [payload[i : i + 200] for i in range(0, len(payload), 200)] or [b""]
    body_ops = b"".join(_push(c) for c in chunks)
    return (
        b"\x00\x63"
        + _push(b"ord")
        + _push(b"\x01")
        + _push(content_type.encode("utf-8"))
        + _push(b"\x03")
        + _push(parent_txid_le)
        + b"\x00"
        + body_ops
        + b"\x68"
    )


def _mock_tx(txid: str, height: int, script: bytes | None = None, confirmed: bool = True) -> dict:
    tx = {
        "txid": txid,
        "status": {
            "confirmed": confirmed,
            "block_height": height if confirmed else None,
            "block_hash": "0" * 64 if confirmed else None,
            "block_time": 1790000000 + height if confirmed else None,
        },
        "vin": [],
    }
    if script is not None:
        tx["vin"].append({"witness": ["00", script.hex()]})
    return tx


def test_decode_ord_envelope_roundtrip():
    payload = json.dumps({"week": "2026-W47", "bitmap": "7187.bitmap"}).encode("utf-8")
    script = _build_ord_script(payload, PARENT_BITMAP_7187)
    decoded = decode_ord_envelope_from_script(script)
    assert decoded is not None
    assert decoded["content_type"] == "text/plain;charset=utf-8"
    assert decoded["parents"] == [PARENT_BITMAP_7187]
    assert decoded["body"] == payload


def test_build_strips_cny_and_winner_reveal_fields_and_verifies():
    parent_txid = PARENT_BITMAP_7187.split("i")[0]
    c1_txid = "11" * 32
    r1_txid = "22" * 32
    c2_txid = "33" * 32

    # Deliberately include sensitive CNY balances & winner_public_reveal in raw on-chain payload
    c1_payload = json.dumps(
        {
            "bitmap": "7187.bitmap",
            "week": "2026-W46",
            "week_start": "2026-11-09",
            "week_end": "2026-11-13",
            "weekly_trade_count": 10,
            "weekly_trade_pool_root": "sha256:" + "a" * 64,
            "previous_weekly_commitment_inscription_id": None,
            "weekly_nav_change": {
                "prior_nav_cny": "700000.00",
                "week_end_nav_cny": "695000.00",
                "weekly_cash_flow_cny": "0.00",
                "prior_strategy_index": "100.0000",
                "week_end_strategy_index": "99.2857",
                "weekly_return_pct": "-0.7143",
            },
            "daily_trade_counts": [
                {
                    "date": "2026-11-09",
                    "trade_count": 10,
                    "total_account_value_cny": "695000.00",
                    "deposit_withdrawal_cny": "0.00",
                    "strategy_index": "99.2857",
                    "daily_return_pct": "-0.7143",
                    "evidence_hash": "sha256:" + "b" * 64,
                }
            ],
        }
    ).encode("utf-8")

    r1_payload = json.dumps(
        {
            "bitmap": "7187.bitmap",
            "week": "2026-W46",
            "weekly_commitment_inscription_id": f"{c1_txid}i0",
            "btc_randomness": {"seed_block_height": "975679", "seed_block_hash": "0" * 64},
            "winner_public_reveal": {"stock_code": "600000", "stock_name": "ACME_CORP_SECRET"},
        }
    ).encode("utf-8")

    # c2 deliberately points to r1 (reveal) to test honest pointer mismatch note
    c2_payload = json.dumps(
        {
            "bitmap": "7187.bitmap",
            "week": "2026-W47",
            "week_start": "2026-11-16",
            "week_end": "2026-11-20",
            "weekly_trade_count": 5,
            "weekly_trade_pool_root": "sha256:" + "c" * 64,
            "previous_weekly_commitment_inscription_id": f"{r1_txid}i0",
            "daily_trade_counts": [{"date": "2026-11-16", "trade_count": 5, "strategy_index": "98.0000"}],
        }
    ).encode("utf-8")

    txs = {
        parent_txid: _mock_tx(parent_txid, 794524),
        c1_txid: _mock_tx(c1_txid, 975673, _build_ord_script(c1_payload, PARENT_BITMAP_7187)),
        r1_txid: _mock_tx(r1_txid, 975682, _build_ord_script(r1_payload, PARENT_BITMAP_7187)),
        c2_txid: _mock_tx(c2_txid, 976833, _build_ord_script(c2_payload, PARENT_BITMAP_7187)),
    }

    registry = {
        "schema_version": REGISTRY_SCHEMA,
        "coordinate": "7187.bitmap",
        "parent_bitmap_inscription_id": PARENT_BITMAP_7187,
        "skipped_weeks": ["2026-W35"],
        "weeks": [
            {"week": "2026-W46", "commitment_inscription_id": f"{c1_txid}i0", "reveal_inscription_id": f"{r1_txid}i0"},
            {"week": "2026-W47", "commitment_inscription_id": f"{c2_txid}i0", "reveal_inscription_id": None},
        ],
    }

    index = build_weekly_proof_index(registry, tx_fetcher=lambda tid: txs[tid], generated_at_utc="2026-11-26T12:00:00+00:00")
    serialized = json.dumps(index, ensure_ascii=False)
    for forbidden in ("695000", "700000", "cny", "winner_public_reveal", "600000", "ACME_CORP_SECRET"):
        assert forbidden.lower() not in serialized.lower()

    assert index["summary"]["total_confirmed_weeks"] == 2
    assert index["summary"]["total_confirmed_reveals"] == 1
    assert index["summary"]["total_committed_trades"] == 15
    assert len(index["chain_continuity_audit"]["historical_pointer_notes"]) == 1
    assert index["weeks"][1]["commitment"]["pointer_status"] == "historical-pointer-mismatch-preserved-verbatim"

    ver = verify_weekly_proof_index(index)
    assert ver["ok"] is True
    assert ver["status"] == "weekly-index-valid"


def test_unconfirmed_tx_fails_closed():
    parent_txid = PARENT_BITMAP_7187.split("i")[0]
    c1_txid = "44" * 32
    txs = {
        parent_txid: _mock_tx(parent_txid, 794524),
        c1_txid: _mock_tx(c1_txid, 976833, confirmed=False),
    }
    registry = {
        "schema_version": REGISTRY_SCHEMA,
        "coordinate": "7187.bitmap",
        "parent_bitmap_inscription_id": PARENT_BITMAP_7187,
        "weeks": [{"week": "2026-W48", "commitment_inscription_id": f"{c1_txid}i0", "reveal_inscription_id": None}],
    }
    with pytest.raises(ValueError, match="NOT confirmed"):
        build_weekly_proof_index(registry, tx_fetcher=lambda tid: txs[tid])


def test_verifier_rejects_privacy_leak_and_http_route_works():
    leaked = {
        "schema_version": INDEX_SCHEMA,
        "coordinate": "7187.bitmap",
        "root_anchors": {"parent_bitmap": {"inscription_id": PARENT_BITMAP_7187}},
        "summary": {"total_confirmed_weeks": 1, "total_confirmed_reveals": 0, "total_committed_trades": 1},
        "weeks": [
            {
                "week": "2026-W47",
                "weekly_trade_count": 1,
                "total_account_value_cny": "999999.00",
                "commitment": {
                    "inscription_id": "11" * 32 + "i0",
                    "confirmed": True,
                    "parent_7187_verified": True,
                    "payload_sha256": "sha256:" + "a" * 64,
                    "block_height": 976833,
                },
                "reveal": None,
            }
        ],
    }
    res = verify_weekly_proof_index(leaked)
    assert res["ok"] is False
    assert any(e["code"] == "privacy-boundary-violation" for e in res["errors"])

    # Exercise HTTP endpoint end-to-end
    server = create_server("127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/verify/bitcoin-weekly-index",
            data=json.dumps(leaked).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req, timeout=5)
        assert exc_info.value.code == 422
    finally:
        server.shutdown()
        server.server_close()


def test_ots_header_verification():
    sample = b'{"hello":"bitcoin"}'
    digest = hashlib.sha256(sample).digest()
    fake_branch = b"\xf0" + OTS_PENDING_ATTESTATION_TAG + b"\x28https://a.pool.opentimestamps.org/digest"
    ots = OTS_HEADER_MAGIC + OTS_MAJOR_VERSION + OTS_OP_SHA256 + digest + fake_branch
    checked = verify_ots_bytes(ots, "sha256:" + digest.hex())
    assert checked["ok"] is True
    assert "https://a.pool.opentimestamps.org/digest" in checked["calendar_uris"]
    bad = verify_ots_bytes(ots, "sha256:" + "0" * 64)
    assert bad["ok"] is False


def test_published_bitcoin_weekly_proofs_artifacts_if_present():
    proofs_dir = (
        Path(__file__).resolve().parents[1]
        / "output"
        / "organa-cell-7187-github-pages"
        / "proofs"
        / "bitcoin-weekly-commitments"
    )
    index_path = proofs_dir / "index.json"
    if not index_path.is_file():
        pytest.skip("published bitcoin weekly proofs index not present")

    raw = index_path.read_bytes()
    text = raw.decode("utf-8")
    for pat in (r"cny", r"total_account_value", r"deposit_withdrawal", r"winner_public_reveal", r"/Users/"):
        assert not re.search(pat, text, re.IGNORECASE), f"forbidden pattern {pat} leaked into index.json"

    doc = json.loads(text)
    assert_no_forbidden_public_fields(doc)
    ver = verify_weekly_proof_index(doc)
    assert ver["ok"] is True, ver["errors"]
    assert ver["audit"]["confirmed_weeks"] >= 19

    ots_path = proofs_dir / "index.json.ots"
    if ots_path.is_file():
        ots_ver = verify_ots_bytes(ots_path.read_bytes(), "sha256:" + hashlib.sha256(raw).hexdigest())
        assert ots_ver["ok"] is True, ots_ver

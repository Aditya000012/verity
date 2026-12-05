"""Tests for canonical SHA-256 hash-chain construction and tamper detection."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

import pytest

from verity.storage import (
    GENESIS_HASH,
    append_audit_event,
    canonicalize_json,
    initialize_database,
    open_connection,
    verify_audit_chain,
    verify_audit_chain_conn,
)


def _seed_chain(db_path: Path, count: int = 3) -> list[str]:
    initialize_database(db_path)
    hashes: list[str] = []
    for i in range(1, count + 1):
        rec, created = append_audit_event(
            db_path,
            event_id=f"evt_{i}",
            event_type=f"TYPE_{i}",
            occurred_at_utc=datetime(2026, 12, 6, 0, i, 0, tzinfo=timezone.utc),
            payload={"step": i, "b": "val", "a": 1},
        )
        assert created is True
        hashes.append(rec.event_hash)
    return hashes


def _tamper_db(db_path: Path, sql: str, params: tuple = ()) -> None:
    """Simulate privileged DB attacker dropping append-only triggers and mutating rows."""
    conn = open_connection(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE;")
        conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_update;")
        conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_delete;")
        conn.execute(sql, params)
        conn.execute("COMMIT;")
    finally:
        conn.close()


def test_valid_empty_single_and_multi_event_chains_and_canonical_key_order(tmp_path: Path) -> None:
    db_path = tmp_path / "chain_ok.db"
    initialize_database(db_path)

    empty_ver = verify_audit_chain(db_path)
    assert empty_ver.valid is True
    assert empty_ver.events_checked == 0
    assert empty_ver.tip_hash == GENESIS_HASH

    # Canonical serialization independent of dict insertion order
    assert canonicalize_json({"b": 2, "a": 1}) == canonicalize_json({"a": 1, "b": 2})

    rec1, _ = append_audit_event(
        db_path,
        event_id="evt_1",
        event_type="AUDIT_STARTED",
        occurred_at_utc=datetime(2026, 12, 6, 0, 1, 0, tzinfo=timezone.utc),
        payload={"z": 1, "a": {"d": 4, "c": 3}},
    )
    single_ver = verify_audit_chain(db_path)
    assert single_ver.valid is True
    assert single_ver.events_checked == 1
    assert single_ver.tip_hash == rec1.event_hash

    rec2, _ = append_audit_event(
        db_path,
        event_id="evt_2",
        event_type="AUDIT_DONE",
        occurred_at_utc=datetime(2026, 12, 6, 0, 2, 0, tzinfo=timezone.utc),
        payload={"ok": True},
    )
    multi_ver = verify_audit_chain(db_path)
    assert multi_ver.valid is True
    assert multi_ver.events_checked == 2
    assert multi_ver.tip_hash == rec2.event_hash


def test_sqlite_triggers_block_ordinary_update_and_delete(tmp_path: Path) -> None:
    db_path = tmp_path / "triggers.db"
    _seed_chain(db_path, 2)

    conn = open_connection(db_path)
    try:
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            conn.execute("UPDATE audit_events SET event_type = 'HACKED' WHERE seq_id = 1;")
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            conn.execute("DELETE FROM audit_events WHERE seq_id = 1;")
    finally:
        conn.close()


@pytest.mark.parametrize(
    "tamper_kind,sql,expected_category,expected_seq",
    [
        (
            "modified_payload",
            "UPDATE audit_events SET payload_json = '{\"a\":1,\"b\":\"tampered\",\"step\":2}' WHERE seq_id = 2;",
            "HASH_MISMATCH",
            2,
        ),
        (
            "non_canonical_payload",
            "UPDATE audit_events SET payload_json = '{\"step\":2,\"b\":\"val\",\"a\":1}' WHERE seq_id = 2;",
            "CORRUPTED_PAYLOAD",
            2,
        ),
        (
            "modified_event_type",
            "UPDATE audit_events SET event_type = 'TAMPERED_TYPE' WHERE seq_id = 2;",
            "HASH_MISMATCH",
            2,
        ),
        (
            "modified_timestamp",
            "UPDATE audit_events SET occurred_at_utc = '2026-12-06T09:59:00+00:00' WHERE seq_id = 2;",
            "HASH_MISMATCH",
            2,
        ),
        (
            "modified_prev_hash",
            f"UPDATE audit_events SET prev_hash = '{'f' * 64}' WHERE seq_id = 2;",
            "BROKEN_CHAIN_LINK",
            2,
        ),
        (
            "modified_event_hash",
            f"UPDATE audit_events SET event_hash = '{'a' * 64}' WHERE seq_id = 1;",
            "HASH_MISMATCH",
            1,
        ),
        (
            "deleted_middle_event",
            "DELETE FROM audit_events WHERE seq_id = 2;",
            "MISSING_SEQUENCE",
            2,
        ),
        (
            "deleted_genesis_event",
            "DELETE FROM audit_events WHERE seq_id = 1;",
            "INVALID_GENESIS",
            2,
        ),
        (
            "invalid_genesis_prev_hash",
            f"UPDATE audit_events SET prev_hash = '{'1' * 64}' WHERE seq_id = 1;",
            "INVALID_GENESIS",
            1,
        ),
    ],
)
def test_tampering_scenarios_detected_by_independent_verifier(
    tmp_path: Path,
    tamper_kind: str,
    sql: str,
    expected_category: str,
    expected_seq: int,
) -> None:
    db_path = tmp_path / f"{tamper_kind}.db"
    _seed_chain(db_path, 3)

    _tamper_db(db_path, sql)
    ver = verify_audit_chain(db_path)
    assert ver.valid is False
    assert ver.failure_category == expected_category
    assert ver.first_failing_seq_id == expected_seq


def test_reordered_and_duplicate_sequence_and_anchor_mismatch_detected(tmp_path: Path) -> None:
    # 1. Reordered sequence (swap seq_id 2 and 3)
    db_reordered = tmp_path / "reordered.db"
    _seed_chain(db_reordered, 3)
    _tamper_db(
        db_reordered,
        """
        UPDATE audit_events SET seq_id = 99 WHERE event_id = 'evt_2';
        """,
    )
    _tamper_db(db_reordered, "UPDATE audit_events SET seq_id = 2 WHERE event_id = 'evt_3';")
    _tamper_db(db_reordered, "UPDATE audit_events SET seq_id = 3 WHERE event_id = 'evt_2';")
    ver_reordered = verify_audit_chain(db_reordered)
    assert ver_reordered.valid is False
    assert ver_reordered.first_failing_seq_id == 2

    # 2. Duplicate sequence detection (simulated on an unindexed table without PK protection)
    mem_conn = sqlite3.connect(":memory:")
    mem_conn.row_factory = sqlite3.Row
    mem_conn.execute(
        """
        CREATE TABLE audit_events (
            seq_id INTEGER,
            event_id TEXT,
            hash_version TEXT,
            event_type TEXT,
            occurred_at_utc TEXT,
            batch_id TEXT,
            audit_id TEXT,
            payload_json TEXT,
            prev_hash TEXT,
            event_hash TEXT
        );
        """
    )
    db_src = tmp_path / "src.db"
    _seed_chain(db_src, 1)
    src_conn = open_connection(db_src, read_only=True)
    row = src_conn.execute("SELECT * FROM audit_events WHERE seq_id = 1;").fetchone()
    src_conn.close()
    for _ in range(2):
        mem_conn.execute(
            "INSERT INTO audit_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
            tuple(row[k] for k in row.keys()),
        )
    dup_ver = verify_audit_chain_conn(mem_conn)
    mem_conn.close()
    assert dup_ver.valid is False
    assert dup_ver.failure_category == "DUPLICATE_SEQUENCE"
    assert dup_ver.first_failing_seq_id == 1

    # 3. Anchor mismatch after tail truncation vs without external anchor
    db_tail = tmp_path / "tail.db"
    hashes = _seed_chain(db_tail, 3)
    _tamper_db(db_tail, "DELETE FROM audit_events WHERE seq_id = 3;")
    no_anchor_ver = verify_audit_chain(db_tail)
    # Local standalone audit_events without external anchor cannot detect silent tail truncation:
    assert no_anchor_ver.valid is True
    assert no_anchor_ver.events_checked == 2
    anchor_ver = verify_audit_chain(db_tail, expected_tip_hash=hashes[-1])
    assert anchor_ver.valid is False
    assert anchor_ver.failure_category == "ANCHOR_MISMATCH"


def test_empty_chain_vs_missing_history_and_last_event_deletion_on_persisted_run(
    tmp_path: Path,
) -> None:
    from verity.detection import audit_batch
    from verity.ingestion import validate_and_ingest_bytes
    from verity.normalization import normalize_conversation
    from verity.policies import PolicyRegistry
    from verity.storage import AuditRepository, StorageError

    # Missing database fails cleanly with StorageError (never creates DB).
    missing_db = tmp_path / "does_not_exist.db"
    with pytest.raises(StorageError, match="does not exist"):
        verify_audit_chain(missing_db)
    assert not missing_db.exists()

    # Empty DB without tables returns structured MISSING_AUDIT_TABLE.
    bare_db = tmp_path / "bare.sqlite"
    c = sqlite3.connect(bare_db)
    c.execute("CREATE TABLE unrelated (x TEXT);")
    c.close()
    bare_ver = verify_audit_chain(bare_db)
    assert bare_ver.valid is False
    assert bare_ver.failure_category == "MISSING_AUDIT_TABLE"

    # Persisted audit run -> deleting only final event (without anchor) is caught via linked event check.
    db_path = tmp_path / "persisted_history.db"
    repo = AuditRepository(db_path)
    packs = PolicyRegistry(Path(__file__).resolve().parent.parent / "policies" / "packs").resolve_packs(
        ["baseline_safety_v1"]
    )
    raw = (
        Path(__file__).resolve().parent.parent / "data" / "samples" / "valid_conversations.jsonl"
    ).read_bytes()
    val = validate_and_ingest_bytes(raw, source_name="valid_conversations.jsonl", normalizer=normalize_conversation)
    audit = audit_batch(val, packs)
    repo.save_batch_audit(audit)

    _tamper_db(db_path, "DELETE FROM audit_events WHERE seq_id = 2;")
    ver_tail = verify_audit_chain(db_path)
    assert ver_tail.valid is False
    assert ver_tail.failure_category == "MISSING_LINKED_EVENT"

    # Deleting ALL audit_events while audit_runs/ingestion_batches remain must NOT appear as valid empty chain.
    _tamper_db(db_path, "DELETE FROM audit_events;")
    ver_wiped = verify_audit_chain(db_path)
    assert ver_wiped.valid is False
    assert ver_wiped.failure_category == "MISSING_AUDIT_HISTORY"


def test_malformed_hashes_types_json_surrogates_and_versions_fail_structured(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "malformed.db"
    _seed_chain(db_path, 2)

    # Unsupported hash version
    _tamper_db(db_path, "UPDATE audit_events SET hash_version = 'verity-hash-v99' WHERE seq_id = 2;")
    ver_hv = verify_audit_chain(db_path)
    assert ver_hv.valid is False
    assert ver_hv.failure_category == "UNSUPPORTED_HASH_VERSION"

    # Malformed event_hash (short / non-hex)
    db_bad_hex = tmp_path / "bad_hex.db"
    _seed_chain(db_bad_hex, 2)
    _tamper_db(db_bad_hex, "UPDATE audit_events SET event_hash = 'NOT_HEX_SHORT' WHERE seq_id = 2;")
    ver_hex = verify_audit_chain(db_bad_hex)
    assert ver_hex.valid is False
    assert ver_hex.failure_category == "INVALID_HASH_FORMAT"

    # Malformed JSON / NaN / escaped lone Unicode surrogate / non-object JSON
    for label, bad_payload in [
        ("invalid_json", "{broken"),
        ("non_object", "[1,2,3]"),
        ("nan_const", '{"x":NaN}'),
        ("escaped_surrogate", '{"x":"\\ud800"}'),
    ]:
        p = tmp_path / f"{label}.db"
        _seed_chain(p, 2)
        _tamper_db(p, "UPDATE audit_events SET payload_json = ? WHERE seq_id = 2;", (bad_payload,))
        ver = verify_audit_chain(p)
        assert ver.valid is False, f"Failed to detect {label}"
        assert ver.failure_category == "CORRUPTED_PAYLOAD"

    # Invalid seq_id type (float/text/NULL) in an untyped table must return structured error, not raise.
    mem = sqlite3.connect(":memory:")
    mem.row_factory = sqlite3.Row
    mem.execute(
        """
        CREATE TABLE audit_events (
            seq_id, event_id, hash_version, event_type, occurred_at_utc,
            batch_id, audit_id, payload_json, prev_hash, event_hash
        );
        """
    )
    mem.execute(
        "INSERT INTO audit_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
        ("bad_seq", "evt_1", "verity-hash-v1", "X", "2026-12-06T00:00:00+00:00", None, None, "{}", GENESIS_HASH, "0" * 64),
    )
    ver_seq = verify_audit_chain_conn(mem)
    assert ver_seq.valid is False
    assert ver_seq.failure_category == "INVALID_SEQUENCE_TYPE"

    # NULL/wrong-typed row fields must return CORRUPTED_ROW_DATA, not coerce None -> "None".
    mem.execute("DELETE FROM audit_events;")
    mem.execute(
        "INSERT INTO audit_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
        (1, None, "verity-hash-v1", "X", "2026-12-06T00:00:00+00:00", None, None, "{}", GENESIS_HASH, "0" * 64),
    )
    ver_null = verify_audit_chain_conn(mem)
    mem.close()
    assert ver_null.valid is False
    assert ver_null.failure_category == "CORRUPTED_ROW_DATA"

    # Canonical serializer rejects NaN and lone surrogates on write.
    with pytest.raises(ValueError):
        canonicalize_json({"bad": float("nan")})
    with pytest.raises(ValueError):
        canonicalize_json({"bad": "\ud800"})


def test_relational_persistence_tampering_detected_with_intact_event_chain(
    tmp_path: Path,
) -> None:
    """Mutating any committed relational row while keeping audit_events intact must fail verification."""
    import shutil
    from verity.detection import audit_batch
    from verity.ingestion import validate_and_ingest_bytes
    from verity.normalization import normalize_conversation
    from verity.policies import PolicyRegistry
    from verity.storage import AuditRepository

    samples_dir = Path(__file__).resolve().parent.parent / "data" / "samples"
    packs = PolicyRegistry(
        Path(__file__).resolve().parent.parent / "policies" / "packs"
    ).resolve_packs()
    raw = (samples_dir / "phase2_eval_suite.jsonl").read_bytes()
    val = validate_and_ingest_bytes(
        raw, source_name="phase2_eval_suite.jsonl", normalizer=normalize_conversation
    )
    audit = audit_batch(val, packs)

    # Find a finding that has at least 2 evidence references if present, otherwise add none—check count
    multi_ref_fid = None
    for cr in audit.conversation_results:
        for f in cr.findings:
            if len(f.evidence_references) >= 2:
                multi_ref_fid = f.finding_id
                break
        if multi_ref_fid:
            break

    base_db = tmp_path / "base_intact.db"
    repo = AuditRepository(base_db)
    out1 = repo.save_batch_audit(audit)
    assert out1.status == "persisted"
    # Idempotent replay on intact DB still succeeds
    out2 = repo.save_batch_audit(audit)
    assert out2.status == "already_exists"
    assert repo.verify_audit_log().valid is True

    # Ensure we also have a multi-ref finding DB to test ref reordering cleanly
    conn_check = open_connection(base_db, read_only=True)
    target_single_fid = str(
        conn_check.execute(
            "SELECT finding_id FROM findings ORDER BY rowid ASC LIMIT 1;"
        ).fetchone()[0]
    )
    conn_check.close()

    def _clone_and_mutate(name: str, fn) -> tuple[Path, list[str]]:
        cloned = tmp_path / f"{name}.db"
        shutil.copy2(base_db, cloned)
        conn = open_connection(cloned)
        try:
            events_before = [
                (r["seq_id"], r["event_hash"])
                for r in conn.execute("SELECT seq_id, event_hash FROM audit_events ORDER BY seq_id;")
            ]
            conn.execute("BEGIN IMMEDIATE;")
            fn(conn)
            conn.execute("COMMIT;")
            events_after = [
                (r["seq_id"], r["event_hash"])
                for r in conn.execute("SELECT seq_id, event_hash FROM audit_events ORDER BY seq_id;")
            ]
            assert events_before == events_after
        finally:
            conn.close()
        return cloned, events_before

    scenarios: list[tuple[str, object, str]] = [
        (
            "delete_evidence_ref",
            lambda c: c.execute(
                "DELETE FROM evidence_references WHERE id = (SELECT id FROM evidence_references LIMIT 1);"
            ),
            audit.audit_id,
        ),
        (
            "modify_evidence_excerpt",
            lambda c: c.execute(
                "UPDATE evidence_references SET excerpt = 'TAMPERED EXCERPT' "
                "WHERE id = (SELECT id FROM evidence_references LIMIT 1);"
            ),
            audit.audit_id,
        ),
        (
            "modify_evidence_source_and_indices",
            lambda c: c.execute(
                "UPDATE evidence_references SET source_type = 'untrusted_claim', turn_index = 999, "
                "event_id = 'evt_spoofed' WHERE id = (SELECT id FROM evidence_references LIMIT 1);"
            ),
            audit.audit_id,
        ),
        (
            "modify_finding_explanation",
            lambda c: c.execute(
                "UPDATE findings SET explanation = 'Tampered explanation' WHERE finding_id = ?;",
                (target_single_fid,),
            ),
            audit.audit_id,
        ),
        (
            "delete_finding",
            lambda c: (
                c.execute("DELETE FROM evidence_references WHERE finding_id = ?;", (target_single_fid,)),
                c.execute("DELETE FROM findings WHERE finding_id = ?;", (target_single_fid,)),
            ),
            audit.audit_id,
        ),
        (
            "modify_conversation_result",
            lambda c: c.execute(
                "UPDATE conversation_audit_results SET status = 'clean' "
                "WHERE audit_id = ? AND status = 'violations_detected';",
                (audit.audit_id,),
            ),
            audit.audit_id,
        ),
        (
            "modify_policy_pack_metadata",
            lambda c: c.execute(
                "UPDATE audit_runs SET policy_packs_json = '[{\"pack_id\":\"fake\",\"version\":\"0.0.0\"}]' "
                "WHERE audit_id = ?;",
                (audit.audit_id,),
            ),
            audit.audit_id,
        ),
        (
            "modify_ingestion_metadata",
            lambda c: c.execute(
                "UPDATE ingestion_batches SET source_name = 'spoofed_transcript.jsonl' "
                "WHERE batch_id = ?;",
                (val.batch_id,),
            ),
            val.batch_id,
        ),
    ]

    if multi_ref_fid is not None:
        def _swap_refs(c: sqlite3.Connection) -> None:
            rows = c.execute(
                "SELECT id, ref_index FROM evidence_references WHERE finding_id = ? ORDER BY ref_index ASC LIMIT 2;",
                (multi_ref_fid,),
            ).fetchall()
            c.execute("UPDATE evidence_references SET ref_index = 999 WHERE id = ?;", (rows[0]["id"],))
            c.execute("UPDATE evidence_references SET ref_index = ? WHERE id = ?;", (rows[0]["ref_index"], rows[1]["id"]))
            c.execute("UPDATE evidence_references SET ref_index = ? WHERE id = ?;", (rows[1]["ref_index"], rows[0]["id"]))

        scenarios.append(("reorder_evidence_refs", _swap_refs, audit.audit_id))

    for label, mutator, expected_id in scenarios:
        mutated_db, _ = _clone_and_mutate(label, mutator)
        ver = AuditRepository(mutated_db).verify_audit_log()
        assert ver.valid is False, f"{label} unexpectedly passed verification"
        assert ver.failure_category == "CROSS_TABLE_MISMATCH", f"{label}: {ver}"
        assert expected_id in ver.message, f"{label}: {ver.message}"


def test_evidence_reference_reordering_and_finding_turn_event_tampering_detected(
    tmp_path: Path,
) -> None:
    """Reordering evidence_references or mutating turn_indices/event_ids fails verification."""
    import json as _json
    from verity.detection.models import (
        BatchAuditResult,
        ConversationAuditResult,
        EvidenceReference,
        Finding,
        PackEvaluationSummary,
    )
    from verity.ingestion import validate_and_ingest_bytes
    from verity.normalization import normalize_conversation
    from verity.policies.models import RuleCategory, Severity
    from verity.storage import AuditRepository

    raw = _json.dumps(
        {
            "schema_version": "1.0",
            "call_id": "call_multiref",
            "domain": "collections",
            "jurisdiction": "IN-DEMO",
            "agent_id": "a1",
            "started_at": "2026-12-06T00:00:00Z",
            "turns": [{"turn_index": 0, "speaker": "agent", "text": "Notice."}],
        }
    ).encode("utf-8")
    val = validate_and_ingest_bytes(raw, source_name="multiref.json", normalizer=normalize_conversation)
    ts = datetime(2026, 12, 6, 0, 0, 0, tzinfo=timezone.utc)
    finding = Finding(
        finding_id="fnd_multiref_01",
        call_id="call_multiref",
        policy_pack_id="baseline_safety_v1",
        policy_pack_version="1.0.0",
        rule_id="INV-PROV-001",
        rule_version="1.0.0",
        category=RuleCategory.PROVENANCE_TRUST,
        severity=Severity.HIGH,
        title="Multi-reference test finding",
        explanation="Finding with two distinct ordered evidence references.",
        evidence_references=[
            EvidenceReference(
                source_type="turn",
                turn_index=0,
                event_id="evt_a",
                field_path="turns[0].text",
                excerpt="First excerpt",
            ),
            EvidenceReference(
                source_type="structured_event",
                turn_index=1,
                event_id="evt_b",
                field_path="structured_events[0]",
                excerpt="Second excerpt",
            ),
        ],
        turn_indices=[0, 1],
        event_ids=["evt_a", "evt_b"],
        excerpts=["First excerpt", "Second excerpt"],
        evaluated_at_utc=ts,
        evaluation_metadata={"k": "v"},
    )
    audit = BatchAuditResult(
        audit_id="audit_multiref_01",
        evaluated_at_utc=ts,
        policy_packs_used=[
            {
                "pack_id": "baseline_safety_v1",
                "version": "1.0.0",
                "domain": "*",
                "jurisdiction": "JURISDICTION_INDEPENDENT",
            }
        ],
        validation_result=val,
        conversation_results=[
            ConversationAuditResult(
                call_id="call_multiref",
                domain="collections",
                jurisdiction="IN-DEMO",
                evaluated_packs=[
                    PackEvaluationSummary(
                        policy_pack_id="baseline_safety_v1",
                        policy_pack_version="1.0.0",
                        applicable=True,
                        applicability_reason="wildcard",
                        rules_executed=1,
                        rules_skipped=0,
                        findings_count=1,
                        error_count=0,
                    )
                ],
                findings=[finding],
                evaluation_errors=[],
                status="violations_detected",
            )
        ],
    )

    # 1. Reordering ref_index 0 <-> 1
    db_reordered = tmp_path / "reordered_refs.db"
    AuditRepository(db_reordered).save_batch_audit(audit)
    conn = open_connection(db_reordered)
    try:
        conn.execute("BEGIN IMMEDIATE;")
        conn.execute("UPDATE evidence_references SET ref_index = 99 WHERE finding_id = 'fnd_multiref_01' AND ref_index = 0;")
        conn.execute("UPDATE evidence_references SET ref_index = 0 WHERE finding_id = 'fnd_multiref_01' AND ref_index = 1;")
        conn.execute("UPDATE evidence_references SET ref_index = 1 WHERE finding_id = 'fnd_multiref_01' AND ref_index = 99;")
        conn.execute("COMMIT;")
    finally:
        conn.close()
    ver_reord = AuditRepository(db_reordered).verify_audit_log()
    assert ver_reord.valid is False
    assert ver_reord.failure_category == "CROSS_TABLE_MISMATCH"
    assert "audit_multiref_01" in ver_reord.message

    # 2. Mutating turn_indices_json and event_ids_json on finding
    db_indices = tmp_path / "mutated_indices.db"
    AuditRepository(db_indices).save_batch_audit(audit)
    conn2 = open_connection(db_indices)
    try:
        conn2.execute("BEGIN IMMEDIATE;")
        conn2.execute(
            "UPDATE findings SET turn_indices_json = '[99]', event_ids_json = '[\"evt_spoof\"]' WHERE finding_id = 'fnd_multiref_01';"
        )
        conn2.execute("COMMIT;")
    finally:
        conn2.close()
    ver_idx = AuditRepository(db_indices).verify_audit_log()
    assert ver_idx.valid is False
    assert ver_idx.failure_category == "CROSS_TABLE_MISMATCH"
    assert "audit_multiref_01" in ver_idx.message

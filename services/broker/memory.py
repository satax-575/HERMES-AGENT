"""Part 3 Memory, Knowledge, Embeddings, Conflicts, Tombstones & Deletion Cascade Engine."""

from __future__ import annotations

import array
import hashlib
import hmac
import json
import math
import re
import sqlite3
import uuid
from typing import Any, Callable

from audit import append_audit
from schema import utc_now_iso
from validation import canonical_json, sanitize_header_text

# Hard cap on brute-force cosine scan vectors (benchmarked at 1K/5K/20K in Phase B)
MAX_EMBEDDING_VECTORS = 20000
ACTIVE_EMBED_MODEL = "qwen3-embedding:0.6b"
ACTIVE_EMBED_DIGEST = "ac6da0dfba84"
ACTIVE_EMBED_DIMS = 1024


def keyed_hmac(key: str, text: str) -> str:
    """Keyed HMAC-SHA256 so short deleted facts cannot be brute-forced from bare hashes."""
    return hmac.new(key.encode("utf-8"), (text or "").encode("utf-8"), hashlib.sha256).hexdigest()


def pack_vector(vec: list[float]) -> bytes:
    """L2-normalizes and packs float32[] little-endian bytes for compact SQLite BLOB storage."""
    norm = math.sqrt(sum(float(x) * float(x) for x in vec))
    if norm <= 0.0:
        raise ValueError("Cannot normalize zero-length embedding vector.")
    arr = array.array("f", (float(x) / norm for x in vec))
    return arr.tobytes()


def unpack_vector(blob: bytes) -> array.array:
    arr = array.array("f")
    arr.frombytes(blob)
    return arr


def cosine_dot(a: array.array, b: array.array) -> float:
    return float(sum(x * y for x, y in zip(a, b)))


def append_fact_history(
    conn: sqlite3.Connection,
    *,
    fact_id: str,
    version: int,
    previous_value_json: str | None,
    new_value_json: str | None,
    change_type: str,
    changed_by: str,
    reason: str = "",
    source_ref: str = "",
) -> str:
    hid = str(uuid.uuid4())
    conn.execute(
        """
        INSERT INTO fact_history
            (history_id, fact_id, version, previous_value_json, new_value_json, change_type, changed_by, reason, source_ref, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (hid, fact_id, int(version), previous_value_json, new_value_json, change_type, changed_by, reason[:300], source_ref[:256], utc_now_iso()),
    )
    return hid


def scrub_fact_history(
    conn: sqlite3.Connection,
    *,
    fact_id: str,
    actor: str,
    tombstone_key: str,
    extra_secrets: list[str] | None = None,
) -> dict[str, Any]:
    """Single audited exception path to NULL out deleted plaintext across all versions of fact_history."""
    rows = conn.execute(
        "SELECT history_id, previous_value_json, new_value_json FROM fact_history WHERE fact_id = ?",
        (fact_id,),
    ).fetchall()
    combined = "|".join(f"{r['previous_value_json'] or ''}:{r['new_value_json'] or ''}" for r in rows)
    val_hmac = keyed_hmac(tombstone_key, combined)

    conn.execute("UPDATE scrub_control SET allow_scrub = 1 WHERE id = 1")
    try:
        conn.execute(
            "UPDATE fact_history SET previous_value_json = NULL, new_value_json = NULL, change_type = 'scrubbed' WHERE fact_id = ?",
            (fact_id,),
        )
    finally:
        # Always restore trigger lock even on error!
        conn.execute("UPDATE scrub_control SET allow_scrub = 0 WHERE id = 1")

    tid = str(uuid.uuid4())
    now = utc_now_iso()
    conn.execute(
        "INSERT INTO memory_deletion_tombstones (tombstone_id, entity_type, entity_id, value_hmac, deleted_by, cascaded_targets_json, deleted_at) VALUES (?, 'fact_history', ?, ?, ?, ?, ?)",
        (tid, fact_id, val_hmac, actor, canonical_json(["fact_history"]), now),
    )
    append_audit(
        conn,
        actor=actor,
        event_type="fact_history_scrubbed",
        entity_type="fact",
        entity_id=fact_id,
        payload={"rows_scrubbed": len(rows), "value_hmac": val_hmac, "tombstone_id": tid},
        extra_secrets=extra_secrets,
    )
    return {"rows_scrubbed": len(rows), "tombstone_id": tid, "value_hmac": val_hmac}


def detect_conflicts(conn: sqlite3.Connection, fact_id: str, fact_key: str, value_json: str) -> list[str]:
    """If another approved fact with the same fact_key holds a different value, open a conflict."""
    existing = conn.execute(
        "SELECT fact_id, value_json FROM profile_facts WHERE fact_key = ? AND status = 'approved' AND fact_id != ? AND deleted_at IS NULL",
        (fact_key, fact_id),
    ).fetchall()
    created: list[str] = []
    for row in existing:
        if row["value_json"] != value_json:
            cid = str(uuid.uuid4())
            conn.execute(
                "INSERT INTO fact_conflicts (conflict_id, fact_key, fact_id_a, fact_id_b, status, detected_at) VALUES (?, ?, ?, ?, 'open', ?)",
                (cid, fact_key, row["fact_id"], fact_id, utc_now_iso()),
            )
            created.append(cid)
    return created


def upsert_embedding(
    conn: sqlite3.Connection,
    *,
    entity_type: str,
    entity_id: str,
    model_name: str,
    model_digest: str,
    dimensions: int,
    vector: list[float],
    source_sha256: str,
    chunk_index: int = 0,
) -> str:
    cnt = conn.execute("SELECT COUNT(*) FROM embeddings").fetchone()[0]
    if cnt >= MAX_EMBEDDING_VECTORS:
        raise ValueError(f"Embedding store cap reached ({MAX_EMBEDDING_VECTORS} vectors).")
    blob = pack_vector(vector)
    eid = str(uuid.uuid4())
    conn.execute("DELETE FROM embeddings WHERE entity_type = ? AND entity_id = ? AND chunk_index = ?", (entity_type, entity_id, chunk_index))
    conn.execute(
        """
        INSERT INTO embeddings
            (emb_id, entity_type, entity_id, model_name, model_digest, dimensions, normalization, vector_blob, chunk_index, source_sha256, created_at)
        VALUES (?, ?, ?, ?, ?, ?, 'l2', ?, ?, ?, ?)
        """,
        (eid, entity_type, entity_id, model_name, model_digest, int(dimensions), blob, int(chunk_index), source_sha256, utc_now_iso()),
    )
    return eid


def hybrid_search(
    conn: sqlite3.Connection,
    *,
    query: str,
    query_vector: list[float] | None,
    limit: int = 10,
    rrf_k: int = 60,
) -> list[dict[str, Any]]:
    """Reciprocal Rank Fusion (RRF) combining SQLite FTS5 lexical hits + brute-force cosine vectors."""
    scores: dict[tuple[str, str], float] = {}
    meta: dict[tuple[str, str], dict[str, Any]] = {}

    # 1. FTS5 lexical ranking
    safe_q = re.sub(r"[^A-Za-z0-9@._\-\s]", " ", query or "").strip()
    if safe_q:
        terms = " OR ".join(t for t in safe_q.split() if len(t) >= 2)
        if terms:
            fts_rows = conn.execute(
                "SELECT entity_type, entity_id, title, content_text, source_trust, bm25(knowledge_fts) AS rank "
                "FROM knowledge_fts WHERE knowledge_fts MATCH ? ORDER BY rank LIMIT 30",
                (terms,),
            ).fetchall()
            for rank_i, r in enumerate(fts_rows, 1):
                key = (r["entity_type"], r["entity_id"])
                scores[key] = scores.get(key, 0.0) + 1.0 / (rrf_k + rank_i)
                meta[key] = {
                    "entity_type": r["entity_type"],
                    "entity_id": r["entity_id"],
                    "title": r["title"],
                    "content": r["content_text"][:400],
                    "source_trust": r["source_trust"],
                    "fts_rank": rank_i,
                }

    # 2. Brute-force cosine similarity over SQLite BLOBs
    if query_vector:
        qv = unpack_vector(pack_vector(query_vector))
        q_dim = len(qv)
        emb_rows = conn.execute(
            "SELECT entity_type, entity_id, dimensions, vector_blob FROM embeddings LIMIT ?",
            (MAX_EMBEDDING_VECTORS,),
        ).fetchall()
        scored_vec: list[tuple[float, str, str]] = []
        for r in emb_rows:
            if int(r["dimensions"]) != q_dim:
                continue
            sim = cosine_dot(qv, unpack_vector(r["vector_blob"]))
            scored_vec.append((sim, r["entity_type"], r["entity_id"]))
        scored_vec.sort(key=lambda x: x[0], reverse=True)
        for rank_i, (sim, et, eid) in enumerate(scored_vec[:30], 1):
            key = (et, eid)
            scores[key] = scores.get(key, 0.0) + 1.0 / (rrf_k + rank_i)
            if key not in meta:
                meta[key] = _lookup_entity_preview(conn, et, eid)
            meta[key]["vec_rank"] = rank_i
            meta[key]["cosine"] = round(sim, 4)

    ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)[:limit]
    out: list[dict[str, Any]] = []
    for key, sc in ranked:
        item = dict(meta[key])
        item["rrf_score"] = round(sc, 6)
        out.append(item)
    return out


def _lookup_entity_preview(conn: sqlite3.Connection, et: str, eid: str) -> dict[str, Any]:
    if et == "fact":
        r = conn.execute("SELECT fact_key, value_json, source_trust FROM profile_facts WHERE fact_id = ? AND status = 'approved' AND deleted_at IS NULL", (eid,)).fetchone()
        if r:
            return {"entity_type": et, "entity_id": eid, "title": r["fact_key"], "content": r["value_json"][:400], "source_trust": r["source_trust"]}
    elif et == "knowledge":
        r = conn.execute("SELECT title_sanitized, body_normalized, source_trust FROM knowledge_items WHERE item_id = ? AND deleted_at IS NULL", (eid,)).fetchone()
        if r:
            return {"entity_type": et, "entity_id": eid, "title": r["title_sanitized"], "content": r["body_normalized"][:400], "source_trust": r["source_trust"]}
    return {"entity_type": et, "entity_id": eid, "title": "", "content": "", "source_trust": "untrusted"}


def cascade_delete_fact(
    conn: sqlite3.Connection,
    *,
    fact_id: str,
    actor: str,
    reason: str,
    tombstone_key: str,
    extra_secrets: list[str] | None = None,
) -> dict[str, Any]:
    row = conn.execute("SELECT fact_id, fact_key, value_json FROM profile_facts WHERE fact_id = ?", (fact_id,)).fetchone()
    if not row:
        raise KeyError("Fact not found.")
    val_hmac = keyed_hmac(tombstone_key, row["value_json"] or "")
    now = utc_now_iso()

    # 1. Replace plaintext in profile_facts with empty JSON object + mark deleted
    conn.execute(
        "UPDATE profile_facts SET status = 'deleted', value_json = '{}', deleted_at = ?, deleted_reason = ?, updated_at = ? WHERE fact_id = ?",
        (now, sanitize_header_text(reason, 200), now, fact_id),
    )
    # 2. Scrub ALL versions of fact_history via explicit audited exception path
    scrub_res = scrub_fact_history(conn, fact_id=fact_id, actor=actor, tombstone_key=tombstone_key, extra_secrets=extra_secrets)
    # 3. Delete FTS5, embeddings, and mark conflicts dismissed
    conn.execute("DELETE FROM knowledge_fts WHERE entity_type = 'fact' AND entity_id = ?", (fact_id,))
    conn.execute("DELETE FROM embeddings WHERE entity_type = 'fact' AND entity_id = ?", (fact_id,))
    conn.execute("UPDATE fact_conflicts SET status = 'dismissed', resolved_at = ?, resolved_by = ? WHERE fact_id_a = ? OR fact_id_b = ?", (now, actor, fact_id, fact_id))
    # 4. Write keyed HMAC tombstone + cascade tracker (db_done -> hermes_pending)
    tid = str(uuid.uuid4())
    cid = str(uuid.uuid4())
    targets = ["profile_facts", "fact_history", "knowledge_fts", "embeddings", "hermes_sessions"]
    conn.execute(
        "INSERT INTO memory_deletion_tombstones (tombstone_id, entity_type, entity_id, value_hmac, deleted_by, cascaded_targets_json, deleted_at) VALUES (?, 'fact', ?, ?, ?, ?, ?)",
        (tid, fact_id, val_hmac, actor, canonical_json(targets), now),
    )
    conn.execute(
        "INSERT INTO deletion_cascades (cascade_id, entity_type, entity_id, state, created_at) VALUES (?, 'fact', ?, 'hermes_pending', ?)",
        (cid, fact_id, now),
    )
    append_audit(
        conn,
        actor=actor,
        event_type="fact_deleted_cascade",
        entity_type="fact",
        entity_id=fact_id,
        payload={"fact_key": row["fact_key"], "value_hmac": val_hmac, "tombstone_id": tid, "cascade_id": cid, "state": "hermes_pending"},
        extra_secrets=extra_secrets,
    )
    return {"fact_id": fact_id, "tombstone_id": tid, "cascade_id": cid, "state": "hermes_pending", "scrub": scrub_res}


def cascade_delete_knowledge(
    conn: sqlite3.Connection,
    *,
    item_id: str,
    actor: str,
    tombstone_key: str,
    extra_secrets: list[str] | None = None,
) -> dict[str, Any]:
    row = conn.execute("SELECT item_id, title_sanitized, body_normalized FROM knowledge_items WHERE item_id = ?", (item_id,)).fetchone()
    if not row:
        raise KeyError("Knowledge item not found.")
    val_hmac = keyed_hmac(tombstone_key, row["body_normalized"] or "")
    now = utc_now_iso()
    conn.execute(
        "UPDATE knowledge_items SET title_sanitized = '[deleted]', body_normalized = '', body_sha256 = ?, deleted_at = ?, updated_at = ? WHERE item_id = ?",
        (val_hmac, now, now, item_id),
    )
    conn.execute("DELETE FROM knowledge_fts WHERE entity_type = 'knowledge' AND entity_id = ?", (item_id,))
    conn.execute("DELETE FROM embeddings WHERE entity_type = 'knowledge' AND entity_id = ?", (item_id,))
    tid = str(uuid.uuid4())
    cid = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO memory_deletion_tombstones (tombstone_id, entity_type, entity_id, value_hmac, deleted_by, cascaded_targets_json, deleted_at) VALUES (?, 'knowledge', ?, ?, ?, ?, ?)",
        (tid, item_id, val_hmac, actor, canonical_json(["knowledge_items", "knowledge_fts", "embeddings", "hermes_sessions"]), now),
    )
    conn.execute(
        "INSERT INTO deletion_cascades (cascade_id, entity_type, entity_id, state, created_at) VALUES (?, 'knowledge', ?, 'hermes_pending', ?)",
        (cid, item_id, now),
    )
    append_audit(
        conn,
        actor=actor,
        event_type="knowledge_deleted_cascade",
        entity_type="knowledge",
        entity_id=item_id,
        payload={"value_hmac": val_hmac, "tombstone_id": tid, "cascade_id": cid, "state": "hermes_pending"},
        extra_secrets=extra_secrets,
    )
    return {"item_id": item_id, "tombstone_id": tid, "cascade_id": cid, "state": "hermes_pending"}


def secure_vacuum(conn: sqlite3.Connection) -> None:
    """Rebuilds FTS5, truncates WAL, and VACUUMs so zero plaintext bytes linger in DB/WAL."""
    conn.execute("INSERT INTO knowledge_fts(knowledge_fts) VALUES('rebuild')")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    conn.execute("VACUUM;")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")


def reindex_memory(
    conn: sqlite3.Connection,
    *,
    embed_fn: Callable[[str], dict[str, Any]] | None,
    active_model: str = ACTIVE_EMBED_MODEL,
    active_digest: str = ACTIVE_EMBED_DIGEST,
) -> dict[str, Any]:
    """Rebuilds knowledge_fts and replaces embeddings whenever digest/model/dims change."""
    stale_dropped = conn.execute(
        "DELETE FROM embeddings WHERE model_name != ? OR model_digest != ?",
        (active_model, active_digest),
    ).rowcount
    conn.execute("DELETE FROM knowledge_fts")
    facts = conn.execute(
        "SELECT fact_id, fact_key, value_json, source_trust FROM profile_facts WHERE status = 'approved' AND deleted_at IS NULL"
    ).fetchall()
    items = conn.execute(
        "SELECT item_id, title_sanitized, body_normalized, body_sha256, source_trust FROM knowledge_items WHERE deleted_at IS NULL"
    ).fetchall()
    embedded = 0
    for f in facts:
        txt = f"{f['fact_key']}: {f['value_json']}"
        conn.execute(
            "INSERT INTO knowledge_fts (entity_type, entity_id, title, content_text, source_trust) VALUES ('fact', ?, ?, ?, ?)",
            (f["fact_id"], f["fact_key"], f["value_json"], f["source_trust"]),
        )
        if embed_fn:
            er = embed_fn(txt)
            upsert_embedding(
                conn, entity_type="fact", entity_id=f["fact_id"],
                model_name=er["model_name"], model_digest=er["model_digest"],
                dimensions=int(er["dimensions"]), vector=er["vector"],
                source_sha256=hashlib.sha256(txt.encode("utf-8")).hexdigest(),
            )
            embedded += 1
    for it in items:
        txt = f"{it['title_sanitized']}\n{it['body_normalized']}"
        conn.execute(
            "INSERT INTO knowledge_fts (entity_type, entity_id, title, content_text, source_trust) VALUES ('knowledge', ?, ?, ?, ?)",
            (it["item_id"], it["title_sanitized"], it["body_normalized"], it["source_trust"]),
        )
        if embed_fn:
            er = embed_fn(txt[:4000])
            upsert_embedding(
                conn, entity_type="knowledge", entity_id=it["item_id"],
                model_name=er["model_name"], model_digest=er["model_digest"],
                dimensions=int(er["dimensions"]), vector=er["vector"],
                source_sha256=it["body_sha256"],
            )
            embedded += 1
    return {"facts_indexed": len(facts), "knowledge_indexed": len(items), "embeddings_written": embedded, "stale_dropped": stale_dropped}
